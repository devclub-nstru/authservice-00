package oidc

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"kael/internal/middleware"

	"github.com/gin-gonic/gin"
)

func TestClientAuthFailLimitTripsOnlyOnClientAuthFailure(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rl := middleware.NewRateLimiter(nil)
	h := &Handler{rl: rl}

	makeCtx := func(ip string) (*gin.Context, *httptest.ResponseRecorder) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodPost, "/oidc/token", nil)
		req.RemoteAddr = ip + ":12345"
		c.Request = req
		return c, w
	}

	// Simulate 30 invalid_grant errors from an authenticated relying-party server.
	// Each authenticated call reserves and immediately refunds its slot, so the IP is never locked out.
	for i := 0; i < 30; i++ {
		c, w := makeCtx("203.0.113.10")
		if _, aborted := h.reserveClientAuthAttempt(c); aborted {
			t.Fatalf("unexpected 429 on iteration %d for authenticated client", i)
		}
		h.refundClientAuthAttempt(c)
		h.handleOAuth2SpecError(c, ErrCodeInvalid)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 invalid_grant, got %d", w.Code)
		}
	}

	// Simulate 20 invalid_client failures from an attacker IP (reserved and not refunded).
	for i := 0; i < oidcClientFailLimit; i++ {
		c, _ := makeCtx("198.51.100.7")
		if _, aborted := h.reserveClientAuthAttempt(c); aborted {
			t.Fatalf("unexpected early 429 on failure %d", i+1)
		}
	}

	// The 21st attempt from the attacker IP must be blocked with 429.
	c, w := makeCtx("198.51.100.7")
	if _, aborted := h.reserveClientAuthAttempt(c); !aborted {
		t.Fatalf("expected attacker IP to be blocked after %d client auth failures", oidcClientFailLimit)
	}
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", w.Code)
	}

	// The legitimate relying-party IP remains completely unaffected.
	rpCtx, _ := makeCtx("203.0.113.10")
	if _, aborted := h.reserveClientAuthAttempt(rpCtx); aborted {
		t.Fatalf("expected legitimate relying-party IP to remain allowed")
	}
	h.refundClientAuthAttempt(rpCtx)
}

func TestVerifyOIDCTxCookie(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &Handler{}

	// Missing cookie must fail
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/oidc/authorize?tx=tx-123", nil)
	if h.verifyOIDCTxCookie(c, "tx-123") {
		t.Fatal("expected missing oidc tx cookie to fail verification")
	}

	// Mismatched cookie must fail
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	req2 := httptest.NewRequest(http.MethodGet, "/oidc/authorize?tx=tx-123", nil)
	req2.AddCookie(&http.Cookie{Name: oidcTxCookieName, Value: "tx-other"})
	c2.Request = req2
	if h.verifyOIDCTxCookie(c2, "tx-123") {
		t.Fatal("expected mismatched oidc tx cookie to fail verification")
	}

	// Matching cookie must pass
	w3 := httptest.NewRecorder()
	c3, _ := gin.CreateTestContext(w3)
	req3 := httptest.NewRequest(http.MethodGet, "/oidc/authorize?tx=tx-123", nil)
	req3.AddCookie(&http.Cookie{Name: oidcTxCookieName, Value: "tx-123"})
	c3.Request = req3
	if !h.verifyOIDCTxCookie(c3, "tx-123") {
		t.Fatal("expected matching oidc tx cookie to pass verification")
	}
}
