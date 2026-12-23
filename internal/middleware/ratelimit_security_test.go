package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestReadBoundedBody_RejectsOversizedPayloadWith413(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rl := NewRateLimiter(nil)
	r := gin.New()
	r.Use(MaxBodyBytes(1 << 20))
	r.POST("/auth/password/forgot",
		rl.RateLimitIfKey("rl:pwforgot:email", 1, time.Minute, ExtractEmail()),
		func(c *gin.Context) {
			var body map[string]any
			if err := c.ShouldBindJSON(&body); err != nil {
				c.Status(http.StatusBadRequest)
				return
			}
			c.Status(http.StatusOK)
		},
	)

	oversized := strings.Repeat(" ", (1<<20)+1) + `{"email":"victim@example.com"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/password/forgot", strings.NewReader(oversized))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large on >1 MiB body, got %d body=%s", w.Code, w.Body.String())
	}
}

func TestFailureRateLimit_BlocksConcurrentBurst(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rl := NewRateLimiter(nil)

	const limit = 3
	const total = 10
	var entered atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	r := gin.New()
	r.POST("/auth/login",
		rl.FailureRateLimit("rl:login:fail:burst", limit, 15*time.Minute, IsAuthFailure, ExtractIP()),
		func(c *gin.Context) {
			entered.Add(1)
			time.Sleep(30 * time.Millisecond)
			c.Status(http.StatusUnauthorized)
		},
	)

	var got401, got429 atomic.Int32
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{}`))
			req.RemoteAddr = "198.51.100.10:12345"
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code == http.StatusUnauthorized {
				got401.Add(1)
			} else if w.Code == http.StatusTooManyRequests {
				got429.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if entered.Load() > limit {
		t.Fatalf("expected at most %d concurrent requests to enter handler, got %d (401=%d, 429=%d)", limit, entered.Load(), got401.Load(), got429.Load())
	}
	if got429.Load() != total-limit {
		t.Fatalf("expected %d requests to be rate-limited (429), got %d", total-limit, got429.Load())
	}
}

func TestFailureRateLimit_RefundsTokenOnSuccess(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rl := NewRateLimiter(nil)

	r := gin.New()
	r.POST("/auth/login",
		rl.FailureRateLimit("rl:login:fail:refund", 2, 15*time.Minute, IsAuthFailure, ExtractIP()),
		func(c *gin.Context) {
			c.Status(http.StatusOK)
		},
	)

	// 10 sequential successful requests should never exhaust a limit=2 failure bucket
	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{}`))
		req.RemoteAddr = "198.51.100.11:12345"
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200 OK (refunded), got %d", i+1, w.Code)
		}
	}
}
