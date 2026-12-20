package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/url"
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

// redisTokenBucketScript atomically refills and consumes 1 token from a Redis-backed token bucket.
var redisTokenBucketScript = redis.NewScript(`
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
	tokens = math.min(capacity, tokens + (elapsed * rate))
	last_ms = now_ms
end

local allowed = 0
if tokens >= 1.0 then
	tokens = tokens - 1.0
	allowed = 1
end

redis.call("HSET", key, "tokens", tokens, "last_ms", last_ms)
redis.call("EXPIRE", key, ttl_sec)
return allowed
`)

// KeyExtractor defines a function that extracts a rate limiting key from the context.
// It returns the key and a boolean indicating if the key was found.
type KeyExtractor func(c *gin.Context) (string, bool)

// TokenBucket implements a leaky/token bucket rate limiter.
type TokenBucket struct {
	tokens     float64
	capacity   float64
	refillRate float64 // tokens per second
	lastRefill time.Time
	mu         sync.Mutex
}

// Take attempts to take a token from the bucket. Returns true if successful.
func (tb *TokenBucket) Take() bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(tb.lastRefill).Seconds()

	tb.tokens = math.Min(tb.capacity, tb.tokens+(elapsed*tb.refillRate))
	tb.lastRefill = now

	if tb.tokens >= 1.0 {
		tb.tokens -= 1.0
		return true
	}
	return false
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
			s.evict(5 * time.Minute)
		}
	}()
	return s
}

func (s *limiterStore) take(key string) bool {
	s.mu.Lock()
	entry, ok := s.entries[key]
	if !ok {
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

	return bucket.Take()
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

// ExtractIP extracts the client IP address.
func ExtractIP() KeyExtractor {
	return func(c *gin.Context) (string, bool) {
		return "ip:" + c.ClientIP(), true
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

// ExtractEmail extracts the email from the JSON request body.
func ExtractEmail() KeyExtractor {
	return func(c *gin.Context) (string, bool) {
		bodyBytes, ok := readBoundedBody(c)
		if !ok {
			return "", false
		}

		var payload struct {
			Email string `json:"email"`
		}
		if err := json.Unmarshal(bodyBytes, &payload); err == nil && payload.Email != "" {
			return "email:" + payload.Email, true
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

// RateLimit returns a Gin middleware that enforces a token bucket rate limit.
// It uses the provided KeyExtractors to determine the key (e.g., email, IP).
// The first extractor to return a key is used. If none return a key, it falls back to IP.
// limit is the maximum burst capacity, window is the time frame for `limit` tokens to be refilled.
func RateLimit(name string, limit int, window time.Duration, extractors ...KeyExtractor) gin.HandlerFunc {
	if limit <= 0 || window <= 0 {
		return func(c *gin.Context) { c.Next() }
	}

	capacity := float64(limit)
	rate := float64(limit) / window.Seconds()
	store := getStore(name, capacity, rate)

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
			key = "ip:" + c.ClientIP()
		}

		allowed := false
		if rc := getRateLimitRedis(); rc != nil {
			ttlSec := int(math.Ceil(window.Seconds())) * 2
			if ttlSec < 60 {
				ttlSec = 60
			}
			res, err := redisTokenBucketScript.Run(
				context.Background(),
				rc,
				[]string{name + ":" + key},
				capacity,
				rate,
				time.Now().UnixMilli(),
				ttlSec,
			).Int()
			if err == nil {
				allowed = res == 1
			} else {
				allowed = store.take(key)
			}
		} else {
			allowed = store.take(key)
		}

		if !allowed {
			httpx.RespondError(c, http.StatusTooManyRequests, "rate_limited", "too many requests, please slow down", nil)
			c.Abort()
			return
		}
		c.Next()
	}
}
