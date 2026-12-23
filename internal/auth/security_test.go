package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kael/internal/middleware"
	"kael/internal/sessions"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func TestLogin_RejectsCrossSiteTextPlainCSRF(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := newTestHarness()
	cfg := h.svc.cfg
	cfg.FrontendBaseURL = "https://app.example.com"
	cfg.AuthTokenSecret = "0123456789abcdef0123456789abcdef"
	cfg.IPFloodRateLimitPerMinute = 300
	cfg.IPFailureRateLimitPerWindow = 30
	cfg.LoginRateLimitPerMinute = 20

	handler := NewHandler(h.svc, nil, cfg, nil)
	rl := middleware.NewRateLimiter(nil)
	r := gin.New()
	r.Use(middleware.CORS(cfg, nil, nil))
	RegisterRoutes(r, handler, cfg, nil, rl)

	body := `{"email":"attacker@evil.example","password":"Password123!","x":"="}`
	req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Referer", "https://evil.example/csrf.html")
	req.Header.Set("Sec-Fetch-Site", "cross-site")

	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 csrf_origin_mismatch on cross-site POST /auth/login, got %d body=%s", w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatalf("expected no Set-Cookie headers on blocked Login CSRF, got %v", w.Result().Cookies())
	}
}

func TestLogout_DoesNotAutoSwitchSelfWhenTargetUnidentified(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := newTestHarness()
	cfg := h.svc.cfg
	cfg.FrontendBaseURL = "https://app.example.com"
	cfg.AuthTokenSecret = "0123456789abcdef0123456789abcdef"
	cfg.AccountsCookieTTL = 24 * time.Hour
	cfg.SessionCookieName = "kael_access_token"
	cfg.DeviceCookieName = "kael_device_id"
	cfg.AccountsCookieName = "kael_accounts"
	cfg.AuthedIPFloodRateLimitPerMinute = 300

	sessSvc := sessions.NewService(nil, cfg, nil)
	handler := NewHandler(h.svc, sessSvc, cfg, nil)
	rl := middleware.NewRateLimiter(nil)
	r := gin.New()
	RegisterRoutes(r, handler, cfg, sessSvc, rl)

	uid := uuid.New()
	sid := uuid.New()
	devID := "dev-1"
	jarToken, err := sessions.SignAccountsJar(sessSvc.KeyRing(), devID, []sessions.AccountJarEntry{
		{UserID: uid.String(), SessionID: sid.String(), Email: "alice@example.com"},
	}, time.Hour)
	if err != nil {
		t.Fatalf("SignAccountsJar: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/logout", strings.NewReader(`{}`))
	req.Header.Set("Origin", "https://app.example.com")
	req.AddCookie(&http.Cookie{Name: cfg.DeviceCookieName, Value: devID})
	req.AddCookie(&http.Cookie{Name: cfg.AccountsCookieName, Value: jarToken})

	w := httptest.NewRecorder()
	// Previously, this entered SwitchToSession on uid's own jar entry and panicked on nil repo (or re-minted cookies on real DB)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK without entering self-switch, got %d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"switched_to":null`) {
		t.Fatalf("expected switched_to:null, got %s", w.Body.String())
	}
}
