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

// RateLimiter enforces distributed Redis-backed token buckets (failing closed
// when Redis is configured and unreachable), or an isolated per-instance
// in-memory store when Redis is nil (e.g. unit tests).
type RateLimiter struct {
	redis    *redis.Client
	storesMu sync.Mutex
	stores   map[string]*limiterStore
}

func NewRateLimiter(redisClient *redis.Client) *RateLimiter {
	return &RateLimiter{
		redis:  redisClient,
		stores: make(map[string]*limiterStore),
	}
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

var redisTokenBucketRefundScript = redis.NewScript(`
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local now_ms = tonumber(ARGV[3])
local ttl_sec = tonumber(ARGV[4])

local data = redis.call("HMGET", key, "tokens", "last_ms")
local tokens = tonumber(data[1])
local last_ms = tonumber(data[2])

if tokens == nil or last_ms == nil then
	tokens = capacity
	last_ms = now_ms
else
	local elapsed = math.max(0, (now_ms - last_ms) / 1000.0)
	tokens = math.min(capacity, tokens + (elapsed * rate) + 1.0)
	last_ms = now_ms
end

redis.call("HSET", key, "tokens", tokens, "last_ms", last_ms)
redis.call("EXPIRE", key, ttl_sec)
return math.floor(tokens)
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

func (tb *TokenBucket) refund() {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	now := time.Now()
	elapsed := math.Max(0, now.Sub(tb.lastRefill).Seconds())
	tb.tokens = math.Min(tb.capacity, tb.tokens+(elapsed*tb.refillRate)+1.0)
	tb.lastRefill = now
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

func (rl *RateLimiter) getStore(name string, capacity, rate float64) *limiterStore {
	rl.storesMu.Lock()
	defer rl.storesMu.Unlock()
	if s, ok := rl.stores[name]; ok {
		return s
	}
	s := newLimiterStore(capacity, rate)
	rl.stores[name] = s
	return s
}

func (rl *RateLimiter) evalBucket(ctx context.Context, name string, key string, limit int, window time.Duration, consume bool) RateLimitDecision {
	if rl == nil || limit <= 0 || window <= 0 {
		return RateLimitDecision{Allowed: true}
	}

	capacity := float64(limit)
	rate := float64(limit) / window.Seconds()

	if rl.redis != nil {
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
			rl.redis,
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
	store := rl.getStore(name, capacity, rate)
	return store.eval(key, consume)
}

// Allow consumes 1 token from a named bucket for the given key and returns the decision.
func (rl *RateLimiter) Allow(ctx context.Context, name string, key string, limit int, window time.Duration) RateLimitDecision {
	return rl.evalBucket(ctx, name, key, limit, window, true)
}

// Peek checks whether a named bucket for the given key currently has >= 1 token without consuming.
func (rl *RateLimiter) Peek(ctx context.Context, name string, key string, limit int, window time.Duration) RateLimitDecision {
	return rl.evalBucket(ctx, name, key, limit, window, false)
}

// Refund returns 1 previously reserved token (capped at capacity) when a request succeeds.
func (rl *RateLimiter) Refund(ctx context.Context, name string, key string, limit int, window time.Duration) {
	if rl == nil || limit <= 0 || window <= 0 {
		return
	}
	capacity := float64(limit)
	rate := float64(limit) / window.Seconds()
	if rl.redis != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		ttlSec := int(math.Ceil(window.Seconds())) * 2
		if ttlSec < 60 {
			ttlSec = 60
		}
		_ = redisTokenBucketRefundScript.Run(
			ctx,
			rl.redis,
			[]string{name + ":" + key},
			capacity,
			rate,
			time.Now().UnixMilli(),
			ttlSec,
		).Err()
		return
	}
	store := rl.getStore(name, capacity, rate)
	store.mu.Lock()
	if entry, ok := store.entries[key]; ok {
		entry.lastUsed = time.Now()
		entry.bucket.refund()
	}
	store.mu.Unlock()
}

// MaxBodyBytes enforces a global upper bound on incoming HTTP request bodies.
func MaxBodyBytes(limit int64) gin.HandlerFunc {
	if limit <= 0 {
		limit = maxInspectBodyBytes
	}
	return func(c *gin.Context) {
		if c.Request.Body != nil {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		}
		c.Next()
	}
}

// AbortIfDenied writes a consistent 503 (Redis unavailable) or 429 (rate limited)
// response and aborts the Gin context when the decision is not allowed.
func AbortIfDenied(c *gin.Context, d RateLimitDecision, rateLimitMsg string) bool {
	if d.ServiceUnavailable {
		httpx.RespondError(c, http.StatusServiceUnavailable, "service_unavailable", "service temporarily unavailable", nil)
		c.Abort()
		return true
	}
	if !d.Allowed {
		WriteRateLimitHeaders(c, d)
		if rateLimitMsg == "" {
			rateLimitMsg = "too many requests, please slow down"
		}
		httpx.RespondError(c, http.StatusTooManyRequests, "rate_limited", rateLimitMsg, nil)
		c.Abort()
		return true
	}
	return false
}

// AbortIfDeniedOAuth2 writes a consistent OAuth2/OIDC JSON error (503 temporarily_unavailable
// or 429 rate_limited) and aborts the Gin context when the decision is not allowed.
func AbortIfDeniedOAuth2(c *gin.Context, d RateLimitDecision, rateLimitDesc string) bool {
	if d.ServiceUnavailable {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":             "temporarily_unavailable",
			"error_description": "service temporarily unavailable",
		})
		c.Abort()
		return true
	}
	if !d.Allowed {
		WriteRateLimitHeaders(c, d)
		if rateLimitDesc == "" {
			rateLimitDesc = "rate limit exceeded"
		}
		c.JSON(http.StatusTooManyRequests, gin.H{
			"error":             "rate_limited",
			"error_description": rateLimitDesc,
		})
		c.Abort()
		return true
	}
	return false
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
		httpx.RespondError(c, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large", nil)
		c.Abort()
		return nil, false
	}
	if int64(len(bodyBytes)) > maxInspectBodyBytes {
		httpx.RespondError(c, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large", nil)
		c.Abort()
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
func (rl *RateLimiter) RateLimit(name string, limit int, window time.Duration, extractors ...KeyExtractor) gin.HandlerFunc {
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

		decision := rl.Allow(c.Request.Context(), name, key, limit, window)
		if AbortIfDenied(c, decision, "too many requests, please slow down") {
			return
		}
		WriteRateLimitHeaders(c, decision)
		c.Next()
	}
}

// RateLimitIfKey works like RateLimit but skips limiting if none of the extractors match,
// instead of falling back to IP. Use this for secondary actor/composite buckets when a
// dedicated IP flood backstop is already applied.
func (rl *RateLimiter) RateLimitIfKey(name string, limit int, window time.Duration, extractors ...KeyExtractor) gin.HandlerFunc {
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
			if c.IsAborted() {
				return
			}
		}
		if !found {
			c.Next()
			return
		}

		decision := rl.Allow(c.Request.Context(), name, key, limit, window)
		if AbortIfDenied(c, decision, "too many requests, please slow down") {
			return
		}
		WriteRateLimitHeaders(c, decision)
		c.Next()
	}
}

// FailureRateLimit enforces an outcome-based token bucket using atomic reserve-then-refund:
//   - Before the handler runs, it atomically reserves 1 token via Allow so concurrent bursts cannot bypass the quota.
//   - After the handler runs, if !isFailure(c), it refunds the reserved token (capped at capacity).
//
// Successful requests never burn the failure quota, making this NAT-safe while blocking
// concurrent credential-stuffing and brute-force bursts.
func (rl *RateLimiter) FailureRateLimit(name string, limit int, window time.Duration, isFailure func(*gin.Context) bool, extractors ...KeyExtractor) gin.HandlerFunc {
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
			if c.IsAborted() {
				return
			}
		}
		if !found {
			c.Next()
			return
		}

		decision := rl.Allow(c.Request.Context(), name, key, limit, window)
		if AbortIfDenied(c, decision, "too many failed attempts, please try again later") {
			return
		}

		c.Next()

		if isFailure == nil || !isFailure(c) {
			rl.Refund(c.Request.Context(), name, key, limit, window)
		} else if !decision.ServiceUnavailable {
			WriteRateLimitHeaders(c, decision)
		}
	}
}

// IsAuthFailure returns true for failed authentication/credential attempts (400/401/403).
func IsAuthFailure(c *gin.Context) bool {
	status := c.Writer.Status()
	return status == http.StatusUnauthorized || status == http.StatusBadRequest || status == http.StatusForbidden
}
