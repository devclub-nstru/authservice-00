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
	svc := sessions.NewService(nil, cfg)

	r := gin.New()
	r.GET("/protected", RequireSession(cfg, svc), func(c *gin.Context) {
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
	svc := sessions.NewService(nil, cfg)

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
	r.GET("/protected", RequireSession(cfg, svc), func(c *gin.Context) {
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
	svc := sessions.NewService(nil, cfg)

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
	r.GET("/protected", RequireSession(cfg, svc), func(c *gin.Context) {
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
