package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"kael/internal/ctxkeys"
	"kael/internal/httpx"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

const maxInspectBodyBytes = 1 << 20 // 1 MiB cap for rate-limit key extraction

var (
	rlRedisMu     sync.RWMutex
	rlRedisClient *redis.Client
)

// SetRateLimitRedis configures a shared Redis client for distributed rate limiting.
// When unset (e.g., in unit tests), RateLimit falls back to an in-memory token bucket.
func SetRateLimitRedis(client *redis.Client) {
	rlRedisMu.Lock()
	rlRedisClient = client
	rlRedisMu.Unlock()
}

func getRateLimitRedis() *redis.Client {
	rlRedisMu.RLock()
	defer rlRedisMu.RUnlock()
	return rlRedisClient
}

// RateLimitDecision holds the result of a token bucket check or consumption.
type RateLimitDecision struct {
	Allowed            bool
	Limit              int
	Remaining          int
	RetryAfterSec      int
	ServiceUnavailable bool
}

// redisTokenBucketScript atomically refills and consumes 1 token from a Redis-backed token bucket.
// Returns {allowed (0|1), remaining_tokens, retry_after_sec}.
var redisTokenBucketScript = redis.NewScript(`
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local now_ms = tonumber(ARGV[3])
local ttl_sec = tonumber(ARGV[4])
local consume = tonumber(ARGV[5])

local data = redis.call("HMGET", key, "tokens", "last_ms")
local tokens = tonumber(data[1])
local last_ms = tonumber(data[2])

if tokens == nil or last_ms == nil then
	tokens = capacity
	last_ms = now_ms
else
	local elapsed = math.max(0, (now_ms - last_ms) / 1000.0)
	tokens = math.min(capacity, tokens + (elapsed * rate))
	last_ms = now_ms
end

local allowed = 0
local retry_after = 0
if tokens >= 1.0 then
	allowed = 1
	if consume == 1 then
		tokens = tokens - 1.0
	end
else
	retry_after = math.max(1, math.ceil((1.0 - tokens) / rate))
end

if consume == 1 then
	redis.call("HSET", key, "tokens", tokens, "last_ms", last_ms)
	redis.call("EXPIRE", key, ttl_sec)
end

return {allowed, math.floor(tokens), retry_after}
`)

// KeyExtractor defines a function that extracts a rate limiting key from the context.
// It returns the key and a boolean indicating if the key was found.
type KeyExtractor func(c *gin.Context) (string, bool)

// TokenBucket implements a token bucket rate limiter.
type TokenBucket struct {
	tokens     float64
	capacity   float64
	refillRate float64 // tokens per second
	lastRefill time.Time
	mu         sync.Mutex
}

func (tb *TokenBucket) eval(consume bool) RateLimitDecision {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	now := time.Now()
	elapsed := math.Max(0, now.Sub(tb.lastRefill).Seconds())

	tb.tokens = math.Min(tb.capacity, tb.tokens+(elapsed*tb.refillRate))
	tb.lastRefill = now

	if tb.tokens >= 1.0 {
		if consume {
			tb.tokens -= 1.0
		}
		return RateLimitDecision{
			Allowed:   true,
			Limit:     int(tb.capacity),
			Remaining: int(math.Floor(tb.tokens)),
		}
	}

	retryAfter := int(math.Ceil((1.0 - tb.tokens) / tb.refillRate))
	if retryAfter < 1 {
		retryAfter = 1
	}
	return RateLimitDecision{
		Allowed:       false,
		Limit:         int(tb.capacity),
		Remaining:     0,
		RetryAfterSec: retryAfter,
	}
}

// Take attempts to take a token from the bucket. Returns true if successful.
func (tb *TokenBucket) Take() bool {
	return tb.eval(true).Allowed
}

type limiterEntry struct {
	bucket   *TokenBucket
	lastUsed time.Time
}

type limiterStore struct {
	mu       sync.Mutex
	entries  map[string]*limiterEntry
	capacity float64
	rate     float64
}

func newLimiterStore(capacity, rate float64) *limiterStore {
	s := &limiterStore{
		entries:  make(map[string]*limiterEntry),
		capacity: capacity,
		rate:     rate,
	}
	go func() {
		ticker := time.NewTicker(2 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			s.evict(15 * time.Minute)
		}
	}()
	return s
}

func (s *limiterStore) eval(key string, consume bool) RateLimitDecision {
	s.mu.Lock()
	entry, ok := s.entries[key]
	if !ok {
		if !consume {
			s.mu.Unlock()
			return RateLimitDecision{
				Allowed:   true,
				Limit:     int(s.capacity),
				Remaining: int(s.capacity),
			}
		}
		entry = &limiterEntry{
			bucket: &TokenBucket{
				tokens:     s.capacity,
				capacity:   s.capacity,
				refillRate: s.rate,
				lastRefill: time.Now(),
			},
		}
		s.entries[key] = entry
	}
	entry.lastUsed = time.Now()
	bucket := entry.bucket
	s.mu.Unlock()

	return bucket.eval(consume)
}

func (s *limiterStore) evict(idleTimeout time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := time.Now().Add(-idleTimeout)
	for k, e := range s.entries {
		if e.lastUsed.Before(cutoff) {
			delete(s.entries, k)
		}
	}
}

var (
	storesMu sync.Mutex
	stores   = make(map[string]*limiterStore)
)

func getStore(name string, capacity, rate float64) *limiterStore {
	storesMu.Lock()
	defer storesMu.Unlock()
	if s, ok := stores[name]; ok {
		return s
	}
	s := newLimiterStore(capacity, rate)
	stores[name] = s
	return s
}

func evalBucket(ctx context.Context, name string, key string, limit int, window time.Duration, consume bool) RateLimitDecision {
	if limit <= 0 || window <= 0 {
		return RateLimitDecision{Allowed: true}
	}

	capacity := float64(limit)
	rate := float64(limit) / window.Seconds()

	if rc := getRateLimitRedis(); rc != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		ttlSec := int(math.Ceil(window.Seconds())) * 2
		if ttlSec < 60 {
			ttlSec = 60
		}
		consumeFlag := 0
		if consume {
			consumeFlag = 1
		}
		res, err := redisTokenBucketScript.Run(
			ctx,
			rc,
			[]string{name + ":" + key},
			capacity,
			rate,
			time.Now().UnixMilli(),
			ttlSec,
			consumeFlag,
		).Int64Slice()
		if err != nil || len(res) != 3 {
			// Fail closed when Redis is configured but unreachable/erroring
			return RateLimitDecision{Allowed: false, ServiceUnavailable: true}
		}
		return RateLimitDecision{
			Allowed:       res[0] == 1,
			Limit:         limit,
			Remaining:     int(res[1]),
			RetryAfterSec: int(res[2]),
		}
	}

	// In-memory store is only used when Redis is not configured (e.g. unit tests).
	store := getStore(name, capacity, rate)
	return store.eval(key, consume)
}

// AllowKey consumes 1 token from a named bucket for the given key and returns the decision.
// Useful for post-authentication rate limiting inside handlers (e.g. after verifying client_secret).
func AllowKey(name string, key string, limit int, window time.Duration) RateLimitDecision {
	return evalBucket(context.Background(), name, key, limit, window, true)
}

// PeekKey checks whether a named bucket for the given key currently has >= 1 token without consuming.
func PeekKey(name string, key string, limit int, window time.Duration) RateLimitDecision {
	return evalBucket(context.Background(), name, key, limit, window, false)
}

// WriteRateLimitHeaders writes standard rate-limit headers to the HTTP response.
func WriteRateLimitHeaders(c *gin.Context, d RateLimitDecision) {
	if d.Limit <= 0 {
		return
	}
	c.Header("X-RateLimit-Limit", strconv.Itoa(d.Limit))
	c.Header("X-RateLimit-Remaining", strconv.Itoa(d.Remaining))
	if !d.Allowed && d.RetryAfterSec > 0 {
		c.Header("Retry-After", strconv.Itoa(d.RetryAfterSec))
		c.Header("X-RateLimit-Reset", strconv.FormatInt(time.Now().Unix()+int64(d.RetryAfterSec), 10))
	}
}

// NormalizeIP normalizes IPv4-mapped IPv6 addresses to IPv4 and masks IPv6 addresses to /64
// so a single attacker cannot bypass IP rate limits by rotating addresses inside their /64 prefix.
func NormalizeIP(ipStr string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return ipStr
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

// ExtractIP extracts the normalized client IP address (IPv4 exact, IPv6 /64).
func ExtractIP() KeyExtractor {
	return func(c *gin.Context) (string, bool) {
		return "ip:" + NormalizeIP(c.ClientIP()), true
	}
}

func readBoundedBody(c *gin.Context) ([]byte, bool) {
	if c.Request.Body == nil {
		return nil, false
	}
	limited := io.LimitReader(c.Request.Body, maxInspectBodyBytes+1)
	bodyBytes, err := io.ReadAll(limited)
	if err != nil {
		return nil, false
	}
	if int64(len(bodyBytes)) > maxInspectBodyBytes {
		// Restore full unread stream without buffering unbounded data
		c.Request.Body = io.NopCloser(io.MultiReader(bytes.NewReader(bodyBytes), c.Request.Body))
		return nil, false
	}
	c.Request.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
	return bodyBytes, true
}

// ExtractEmail extracts and lowercases the email from the JSON request body.
func ExtractEmail() KeyExtractor {
	return func(c *gin.Context) (string, bool) {
		bodyBytes, ok := readBoundedBody(c)
		if !ok {
			return "", false
		}

		var payload struct {
			Email string `json:"email"`
		}
		if err := json.Unmarshal(bodyBytes, &payload); err == nil {
			email := strings.ToLower(strings.TrimSpace(payload.Email))
			if email != "" {
				return "email:" + email, true
			}
		}
		return "", false
	}
}

// ExtractClientID extracts the client ID from Context, query params, Basic Auth,
// form-urlencoded body, or JSON body.
func ExtractClientID() KeyExtractor {
	return func(c *gin.Context) (string, bool) {
		if val, exists := c.Get(ctxkeys.ClientIDKey); exists {
			return "client:" + val.(string), true
		}

		if qid := c.Query("client_id"); qid != "" {
			return "client:" + qid, true
		}

		if id, _, ok := c.Request.BasicAuth(); ok && id != "" {
			return "client:" + id, true
		}

		bodyBytes, ok := readBoundedBody(c)
		if !ok || len(bodyBytes) == 0 {
			return "", false
		}

		ct := strings.ToLower(c.ContentType())
		if strings.Contains(ct, "application/x-www-form-urlencoded") {
			if vals, err := url.ParseQuery(string(bodyBytes)); err == nil {
				if cid := vals.Get("client_id"); cid != "" {
					return "client:" + cid, true
				}
			}
			return "", false
		}

		var payload struct {
			ClientID string `json:"client_id"`
		}
		if err := json.Unmarshal(bodyBytes, &payload); err == nil && payload.ClientID != "" {
			return "client:" + payload.ClientID, true
		}
		return "", false
	}
}

// ExtractUser extracts the User ID from the context.
func ExtractUser() KeyExtractor {
	return func(c *gin.Context) (string, bool) {
		if val, exists := c.Get(ctxkeys.UserIDKey); exists {
			return "user:" + val.(string), true
		}
		return "", false
	}
}

// ExtractComposite combines multiple extractors into a single composite key (e.g. ip + email).
// Returns ("", false) if any component extractor fails to find a value.
func ExtractComposite(extractors ...KeyExtractor) KeyExtractor {
	return func(c *gin.Context) (string, bool) {
		parts := make([]string, 0, len(extractors))
		for _, ext := range extractors {
			k, ok := ext(c)
			if !ok || k == "" {
				return "", false
			}
			parts = append(parts, k)
		}
		if len(parts) == 0 {
			return "", false
		}
		return strings.Join(parts, "|"), true
	}
}

// RateLimit returns a Gin middleware that enforces a token bucket rate limit.
// The first extractor to return a key is used. If none return a key, it falls back to normalized IP.
func RateLimit(name string, limit int, window time.Duration, extractors ...KeyExtractor) gin.HandlerFunc {
	if limit <= 0 || window <= 0 {
		return func(c *gin.Context) { c.Next() }
	}

	return func(c *gin.Context) {
		var key string
		found := false

		for _, ext := range extractors {
			if k, ok := ext(c); ok {
				key = k
				found = true
				break
			}
		}

		if !found {
			key = "ip:" + NormalizeIP(c.ClientIP())
		}

		decision := evalBucket(c.Request.Context(), name, key, limit, window, true)
		if decision.ServiceUnavailable {
			httpx.RespondError(c, http.StatusServiceUnavailable, "service_unavailable", "service temporarily unavailable", nil)
			c.Abort()
			return
		}
		WriteRateLimitHeaders(c, decision)

		if !decision.Allowed {
			httpx.RespondError(c, http.StatusTooManyRequests, "rate_limited", "too many requests, please slow down", nil)
			c.Abort()
			return
		}
		c.Next()
	}
}

// RateLimitIfKey works like RateLimit but skips limiting if none of the extractors match,
// instead of falling back to IP. Use this for secondary actor/composite buckets when a
// dedicated IP flood backstop is already applied.
func RateLimitIfKey(name string, limit int, window time.Duration, extractors ...KeyExtractor) gin.HandlerFunc {
	if limit <= 0 || window <= 0 {
		return func(c *gin.Context) { c.Next() }
	}

	return func(c *gin.Context) {
		var key string
		found := false
		for _, ext := range extractors {
			if k, ok := ext(c); ok {
				key = k
				found = true
				break
			}
		}
		if !found {
			c.Next()
			return
		}

		decision := evalBucket(c.Request.Context(), name, key, limit, window, true)
		if decision.ServiceUnavailable {
			httpx.RespondError(c, http.StatusServiceUnavailable, "service_unavailable", "service temporarily unavailable", nil)
			c.Abort()
			return
		}
		WriteRateLimitHeaders(c, decision)

		if !decision.Allowed {
			httpx.RespondError(c, http.StatusTooManyRequests, "rate_limited", "too many requests, please slow down", nil)
			c.Abort()
			return
		}
		c.Next()
	}
}

// FailureRateLimit enforces an outcome-based token bucket:
//   - Before the handler runs, it checks whether the bucket is exhausted (without consuming a token).
//   - After the handler runs, it consumes a token ONLY if isFailure(c) returns true.
//
// Successful requests never burn the failure quota, making this NAT-safe while still blocking
// credential stuffing and brute-force attacks.
func FailureRateLimit(name string, limit int, window time.Duration, isFailure func(*gin.Context) bool, extractors ...KeyExtractor) gin.HandlerFunc {
	if limit <= 0 || window <= 0 {
		return func(c *gin.Context) { c.Next() }
	}

	return func(c *gin.Context) {
		var key string
		found := false
		for _, ext := range extractors {
			if k, ok := ext(c); ok {
				key = k
				found = true
				break
			}
		}
		if !found {
			c.Next()
			return
		}

		peek := evalBucket(c.Request.Context(), name, key, limit, window, false)
		if peek.ServiceUnavailable {
			httpx.RespondError(c, http.StatusServiceUnavailable, "service_unavailable", "service temporarily unavailable", nil)
			c.Abort()
			return
		}
		if !peek.Allowed {
			WriteRateLimitHeaders(c, peek)
			httpx.RespondError(c, http.StatusTooManyRequests, "rate_limited", "too many failed attempts, please try again later", nil)
			c.Abort()
			return
		}

		c.Next()

		if isFailure != nil && isFailure(c) {
			decision := evalBucket(c.Request.Context(), name, key, limit, window, true)
			if !decision.ServiceUnavailable {
				WriteRateLimitHeaders(c, decision)
			}
		}
	}
}

// IsAuthFailure returns true for failed authentication/credential attempts (400/401/403).
func IsAuthFailure(c *gin.Context) bool {
	status := c.Writer.Status()
	return status == http.StatusUnauthorized || status == http.StatusBadRequest || status == http.StatusForbidden
}
