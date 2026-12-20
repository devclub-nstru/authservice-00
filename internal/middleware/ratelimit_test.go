package middleware_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"kael/internal/middleware"
	"kael/internal/ctxkeys"

	"github.com/gin-gonic/gin"
)

func TestTokenBucketRateLimiter(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	rl := middleware.NewRateLimiter(nil)
	
	// Create a rate limiter with a limit of 2 requests per second
	r.Use(rl.RateLimit("test_bucket", 2, time.Second, middleware.ExtractIP()))
	r.GET("/test", func(c *gin.Context) {
		c.String(http.StatusOK, "OK")
	})

	// First request - should pass
	req1 := httptest.NewRequest(http.MethodGet, "/test", nil)
	req1.RemoteAddr = "192.168.1.1:1234"
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Errorf("expected 200 OK, got %d", w1.Code)
	}

	// Second request - should pass
	req2 := httptest.NewRequest(http.MethodGet, "/test", nil)
	req2.RemoteAddr = "192.168.1.1:1234"
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Errorf("expected 200 OK, got %d", w2.Code)
	}

	// Third request immediately - should fail (429)
	req3 := httptest.NewRequest(http.MethodGet, "/test", nil)
	req3.RemoteAddr = "192.168.1.1:1234"
	w3 := httptest.NewRecorder()
	r.ServeHTTP(w3, req3)
	if w3.Code != http.StatusTooManyRequests {
		t.Errorf("expected 429 Too Many Requests, got %d", w3.Code)
	}

	// Wait 600ms - bucket should refill at least 1 token (rate is 2/s, so 1 token per 500ms)
	time.Sleep(600 * time.Millisecond)

	// Fourth request - should pass now
	req4 := httptest.NewRequest(http.MethodGet, "/test", nil)
	req4.RemoteAddr = "192.168.1.1:1234"
	w4 := httptest.NewRecorder()
	r.ServeHTTP(w4, req4)
	if w4.Code != http.StatusOK {
		t.Errorf("expected 200 OK, got %d", w4.Code)
	}
}

func TestExtractEmailRateLimiter(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	rl := middleware.NewRateLimiter(nil)
	r.POST("/login", 
		rl.RateLimit("login_email", 1, time.Second, middleware.ExtractEmail()),
		func(c *gin.Context) {
			c.String(http.StatusOK, "OK")
		})

	// Req 1: user@example.com (Pass)
	body1 := []byte(`{"email": "user@example.com"}`)
	req1 := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBuffer(body1))
	req1.RemoteAddr = "1.1.1.1:1234"
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w1.Code)
	}

	// Req 2: same email from DIFFERENT IP -> should fail (limited by email)
	body2 := []byte(`{"email": "user@example.com"}`)
	req2 := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBuffer(body2))
	req2.RemoteAddr = "2.2.2.2:1234"
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusTooManyRequests {
		t.Errorf("expected 429, got %d", w2.Code)
	}

	// Req 3: different email from SAME IP -> should pass (different email)
	body3 := []byte(`{"email": "other@example.com"}`)
	req3 := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBuffer(body3))
	req3.RemoteAddr = "1.1.1.1:1234"
	w3 := httptest.NewRecorder()
	r.ServeHTTP(w3, req3)
	if w3.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w3.Code)
	}
}

func TestExtractUserRateLimiter(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	rl := middleware.NewRateLimiter(nil)
	r.Use(func(c *gin.Context) {
		if c.GetHeader("X-User-ID") != "" {
			c.Set(ctxkeys.UserIDKey, c.GetHeader("X-User-ID"))
		}
	})
	r.GET("/me", 
		rl.RateLimit("me_user", 1, time.Second, middleware.ExtractUser()),
		func(c *gin.Context) {
			c.String(http.StatusOK, "OK")
		})

	req1 := httptest.NewRequest(http.MethodGet, "/me", nil)
	req1.Header.Set("X-User-ID", "user-123")
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)
	
	req2 := httptest.NewRequest(http.MethodGet, "/me", nil)
	req2.Header.Set("X-User-ID", "user-123")
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)

	if w1.Code != http.StatusOK { t.Errorf("req1: expected 200, got %d", w1.Code) }
	if w2.Code != http.StatusTooManyRequests { t.Errorf("req2: expected 429, got %d", w2.Code) }
}

func TestExtractClientIDFormAndQuery(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	rl := middleware.NewRateLimiter(nil)
	r.POST("/oidc/token",
		rl.RateLimit("oidc_token_client", 1, time.Second, middleware.ExtractClientID()),
		func(c *gin.Context) {
			// Ensure downstream handler can still read the form body
			if c.PostForm("client_id") == "" {
				c.String(http.StatusBadRequest, "missing form")
				return
			}
			c.String(http.StatusOK, "OK")
		})

	form := url.Values{"client_id": {"kael_test_client"}, "grant_type": {"authorization_code"}}
	req1 := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
	req1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req1.RemoteAddr = "1.1.1.1:1234"
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("req1: expected 200, got %d", w1.Code)
	}

	// Same client_id from a different IP should be rate-limited by client_id
	req2 := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2.RemoteAddr = "2.2.2.2:1234"
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("req2: expected 429, got %d", w2.Code)
	}
	if w2.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429")
	}
	if w2.Header().Get("X-RateLimit-Limit") != "1" {
		t.Fatalf("expected X-RateLimit-Limit=1, got %q", w2.Header().Get("X-RateLimit-Limit"))
	}
}

func TestIPv6Subnet64Normalization(t *testing.T) {
	if got := middleware.NormalizeIP("2001:db8:abcd:12::1"); got != "2001:db8:abcd:12::/64" {
		t.Fatalf("unexpected ipv6 /64: %q", got)
	}
	if got := middleware.NormalizeIP("2001:db8:abcd:12::ffff"); got != "2001:db8:abcd:12::/64" {
		t.Fatalf("unexpected ipv6 /64: %q", got)
	}
	if got := middleware.NormalizeIP("::ffff:10.0.0.5"); got != "10.0.0.5" {
		t.Fatalf("expected IPv4-mapped IPv6 to unmap to 10.0.0.5, got %q", got)
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	rl := middleware.NewRateLimiter(nil)
	r.GET("/v6", rl.RateLimit("test_v6_bucket", 1, time.Minute, middleware.ExtractIP()), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	req1 := httptest.NewRequest(http.MethodGet, "/v6", nil)
	req1.RemoteAddr = "[2001:db8:abcd:12::1]:1234"
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("req1: expected 200, got %d", w1.Code)
	}

	// Different host inside the same /64 prefix must share the bucket
	req2 := httptest.NewRequest(http.MethodGet, "/v6", nil)
	req2.RemoteAddr = "[2001:db8:abcd:12::9999]:5678"
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("req2: expected 429 for same /64 prefix, got %d", w2.Code)
	}
}

func TestFailureRateLimitDoesNotPenalizeSuccesses(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	rl := middleware.NewRateLimiter(nil)
	r.POST("/login",
		rl.FailureRateLimit("test_login_fail_ip_email", 2, time.Minute, middleware.IsAuthFailure,
			middleware.ExtractComposite(middleware.ExtractIP(), middleware.ExtractEmail())),
		func(c *gin.Context) {
			if c.GetHeader("X-Valid") == "true" {
				c.Status(http.StatusOK)
				return
			}
			c.Status(http.StatusUnauthorized)
		})

	// 5 successful logins from same IP & email should NEVER trip the failure limit of 2
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"email":"alice@example.com"}`))
		req.RemoteAddr = "10.0.0.1:1234"
		req.Header.Set("X-Valid", "true")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("success %d: expected 200, got %d", i, w.Code)
		}
	}

	// 2 failed logins consume the 2 failure tokens
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"email":"alice@example.com"}`))
		req.RemoteAddr = "10.0.0.1:1234"
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("fail %d: expected 401, got %d", i, w.Code)
		}
	}

	// 3rd attempt from same IP & email is now blocked with 429 + Retry-After
	reqBlocked := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"email":"alice@example.com"}`))
	reqBlocked.RemoteAddr = "10.0.0.1:1234"
	wBlocked := httptest.NewRecorder()
	r.ServeHTTP(wBlocked, reqBlocked)
	if wBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 2 failures, got %d", wBlocked.Code)
	}
	if wBlocked.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on failure 429")
	}

	// Victim from a DIFFERENT IP can still log in (no DoS lockout across IPs)
	reqOtherIP := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"email":"alice@example.com"}`))
	reqOtherIP.RemoteAddr = "20.0.0.2:1234"
	reqOtherIP.Header.Set("X-Valid", "true")
	wOtherIP := httptest.NewRecorder()
	r.ServeHTTP(wOtherIP, reqOtherIP)
	if wOtherIP.Code != http.StatusOK {
		t.Fatalf("expected 200 from different IP, got %d", wOtherIP.Code)
	}
}

func TestAbortIfDeniedServiceUnavailableReturns503(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/std", func(c *gin.Context) {
		if middleware.AbortIfDenied(c, middleware.RateLimitDecision{Allowed: false, ServiceUnavailable: true}, "slow down") {
			return
		}
		c.Status(http.StatusOK)
	})
	r.GET("/oauth2", func(c *gin.Context) {
		if middleware.AbortIfDeniedOAuth2(c, middleware.RateLimitDecision{Allowed: false, ServiceUnavailable: true}, "slow down") {
			return
		}
		c.Status(http.StatusOK)
	})

	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, httptest.NewRequest(http.MethodGet, "/std", nil))
	if w1.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for standard AbortIfDenied, got %d", w1.Code)
	}

	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/oauth2", nil))
	if w2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for OAuth2 AbortIfDeniedOAuth2, got %d", w2.Code)
	}
}
