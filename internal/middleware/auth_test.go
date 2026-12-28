package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"kael/internal/config"
	"kael/internal/sessions"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func testAuthConfig() *config.Config {
	return &config.Config{
		SessionCookieName:      "kael_session",
		DeviceCookieName:       "kael_device_id",
		AccessTokenCookieName:  "kael_access_token",
		RefreshTokenCookieName: "kael_refresh_token",
		SessionCookieSameSite:  "Lax",
		SessionCookieSecure:    false,
		AccessTokenTTL:         15 * time.Minute,
		DeviceCookieTTL:        365 * 24 * time.Hour,
		AuthTokenSecret:        "0123456789abcdef0123456789abcdef",
	}
}

func TestRequireSessionMissingCookies(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := testAuthConfig()
	svc := sessions.NewService(nil, cfg, nil)

	r := gin.New()
	r.GET("/protected", RequireSession(cfg, svc, NewRateLimiter(nil)), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestRequireSessionDeviceMismatchClearsAuthCookiesOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := testAuthConfig()
	svc := sessions.NewService(nil, cfg, nil)

	now := time.Now()
	accessToken, err := sessions.SignToken([]byte(cfg.AuthTokenSecret), sessions.TokenClaims{
		Sub:      uuid.NewString(),
		Sid:      uuid.NewString(),
		DeviceID: "device-legit",
		Jti:      uuid.NewString(),
		Typ:      sessions.TokenTypeAccess,
		Iat:      now.Unix(),
		Exp:      now.Add(15 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignToken failed: %v", err)
	}

	r := gin.New()
	r.GET("/protected", RequireSession(cfg, svc, NewRateLimiter(nil)), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.AddCookie(&http.Cookie{Name: cfg.AccessTokenCookieName, Value: accessToken})
	req.AddCookie(&http.Cookie{Name: cfg.DeviceCookieName, Value: "device-tampered"})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}

	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to decode body: %v", err)
	}
	if body.Error.Code != "device_mismatch" {
		t.Fatalf("expected error code device_mismatch, got %q", body.Error.Code)
	}

	clearedAccess := false
	clearedRefresh := false
	clearedDevice := false
	for _, ck := range w.Result().Cookies() {
		if ck.Name == cfg.AccessTokenCookieName && ck.MaxAge < 0 {
			clearedAccess = true
		}
		if ck.Name == cfg.RefreshTokenCookieName && ck.MaxAge < 0 {
			clearedRefresh = true
		}
		if ck.Name == cfg.DeviceCookieName && ck.MaxAge < 0 {
			clearedDevice = true
		}
	}
	if !clearedAccess || !clearedRefresh {
		t.Fatalf("expected access and refresh cookies to be cleared (access=%v, refresh=%v)", clearedAccess, clearedRefresh)
	}
	if clearedDevice {
		t.Fatal("device cookie should NOT be cleared on mismatch")
	}
}

func TestRequireSessionExpiredAccessTokenDoesNotClearRefreshCookie(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := testAuthConfig()
	svc := sessions.NewService(nil, cfg, nil)

	now := time.Now()
	expiredAccess, err := sessions.SignToken([]byte(cfg.AuthTokenSecret), sessions.TokenClaims{
		Sub:      uuid.NewString(),
		Sid:      uuid.NewString(),
		DeviceID: "device-legit",
		Jti:      uuid.NewString(),
		Typ:      sessions.TokenTypeAccess,
		Iat:      now.Add(-20 * time.Minute).Unix(),
		Exp:      now.Add(-5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignToken failed: %v", err)
	}

	r := gin.New()
	r.GET("/protected", RequireSession(cfg, svc, NewRateLimiter(nil)), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.AddCookie(&http.Cookie{Name: cfg.AccessTokenCookieName, Value: expiredAccess})
	req.AddCookie(&http.Cookie{Name: cfg.DeviceCookieName, Value: "device-legit"})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}

	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to decode body: %v", err)
	}
	if body.Error.Code != "token_expired" {
		t.Fatalf("expected error code token_expired, got %q", body.Error.Code)
	}

	if len(w.Result().Cookies()) != 0 {
		t.Fatalf("expected no cookies cleared on expired access token, got %d", len(w.Result().Cookies()))
	}
}

func TestCSRFOriginCheck(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := testAuthConfig()
	cfg.FrontendBaseURL = "https://app.example.com"

	r := gin.New()
	r.Use(CSRFOriginCheck(cfg))
	r.GET("/read", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.POST("/mutate", func(c *gin.Context) { c.Status(http.StatusOK) })

	tests := []struct {
		name         string
		method       string
		path         string
		origin       string
		referer      string
		secFetchSite string
		wantStatus   int
	}{
		{name: "safe GET allowed", method: http.MethodGet, path: "/read", origin: "https://evil.com", wantStatus: http.StatusOK},
		{name: "matching Origin allowed", method: http.MethodPost, path: "/mutate", origin: "https://app.example.com", secFetchSite: "cross-site", wantStatus: http.StatusOK},
		{name: "mismatched Origin blocked", method: http.MethodPost, path: "/mutate", origin: "https://evil.com", wantStatus: http.StatusForbidden},
		{name: "null Origin blocked", method: http.MethodPost, path: "/mutate", origin: "null", wantStatus: http.StatusForbidden},
		{name: "matching Referer allowed", method: http.MethodPost, path: "/mutate", referer: "https://app.example.com/settings", wantStatus: http.StatusOK},
		{name: "mismatched Referer blocked", method: http.MethodPost, path: "/mutate", referer: "https://evil.com/phish", wantStatus: http.StatusForbidden},
		{name: "Sec-Fetch-Site cross-site without Origin blocked", method: http.MethodPost, path: "/mutate", secFetchSite: "cross-site", wantStatus: http.StatusForbidden},
		{name: "Sec-Fetch-Site same-site without Origin blocked", method: http.MethodPost, path: "/mutate", secFetchSite: "same-site", wantStatus: http.StatusForbidden},
		{name: "missing Origin, Referer, and Sec-Fetch-Site fails closed", method: http.MethodPost, path: "/mutate", wantStatus: http.StatusForbidden},
		{name: "Sec-Fetch-Site same-origin allowed", method: http.MethodPost, path: "/mutate", secFetchSite: "same-origin", wantStatus: http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			if tt.referer != "" {
				req.Header.Set("Referer", tt.referer)
			}
			if tt.secFetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tt.secFetchSite)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tt.wantStatus {
				t.Fatalf("got status %d, want %d (body: %s)", w.Code, tt.wantStatus, w.Body.String())
			}
		})
	}
}

func TestIsClientCORSEndpointAllowlist(t *testing.T) {
	allowed := []string{
		"/.well-known/openid-configuration",
		"/.well-known/jwks.json",
		"/oidc/token",
		"/oidc/userinfo",
		"/oidc/introspect",
	}
	for _, p := range allowed {
		if !isClientCORSEndpoint(p) {
			t.Errorf("expected %q to be allowed for client CORS", p)
		}
	}

	blocked := []string{
		"/oidc/authorize",
		"/oidc/choose",
		"/oidc/choose/details",
		"/oidc/consent",
		"/oidc/consent/details",
		"/oidc/logout",
		"/oidc/logout/client",
		"/oidc/logout/validate",
		"/auth/me",
		"/clients",
	}
	for _, p := range blocked {
		if isClientCORSEndpoint(p) {
			t.Errorf("expected %q NOT to be allowed for third-party client CORS", p)
		}
	}
}
