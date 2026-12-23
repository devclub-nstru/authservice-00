package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kael/internal/config"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type recordingTx struct {
	pgx.Tx
	emailVerified bool
	execQueries   []string
}

type fakeBoolRow struct {
	val bool
}

func (r fakeBoolRow) Scan(dest ...any) error {
	if len(dest) > 0 {
		if b, ok := dest[0].(*bool); ok {
			*b = r.val
		}
	}
	return nil
}

func (t *recordingTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return fakeBoolRow{val: t.emailVerified}
}

func (t *recordingTx) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	t.execQueries = append(t.execQueries, sql)
	return pgconn.NewCommandTag("UPDATE 1"), nil
}

func TestClaimUnverifiedUserTx_InvalidatesPollTokensAndWipesPreexistingOAuthAccounts(t *testing.T) {
	tx := &recordingTx{emailVerified: false}
	uid := uuid.New()

	claimed, err := claimUnverifiedUserTx(context.Background(), tx, uid, time.Now())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !claimed {
		t.Fatalf("expected claimed=true")
	}

	var clearedPoll, deletedOAuth bool
	for _, q := range tx.execQueries {
		norm := strings.ToLower(strings.Join(strings.Fields(q), " "))
		if strings.Contains(norm, "email_verification_tokens") &&
			strings.Contains(norm, "claimed_at") &&
			strings.Contains(norm, "poll_token_hash = null") {
			clearedPoll = true
		}
		if strings.Contains(norm, "delete from oauth_accounts") {
			deletedOAuth = true
		}
	}
	if !clearedPoll {
		t.Fatalf("expected claimUnverifiedUserTx to set claimed_at and clear poll_token_hash on email_verification_tokens; queries=%v", tx.execQueries)
	}
	if !deletedOAuth {
		t.Fatalf("expected claimUnverifiedUserTx to delete pre-existing oauth_accounts rows; queries=%v", tx.execQueries)
	}
}

func TestCallback_RejectsMissingOrMismatchedStateCookie(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{
		FrontendBaseURL:     "https://app.example.com",
		SessionCookieSecure: true,
		OAuthStateTTL:       10 * time.Minute,
	}
	h := NewHandler(&Service{cfg: cfg}, nil, nil, cfg, nil)

	r := gin.New()
	r.GET("/oauth/google/callback", h.CallbackGoogle)

	// Missing state cookie must be rejected before calling HandleCallback
	req := httptest.NewRequest(http.MethodGet, "/oauth/google/callback?code=abc&state=valid-state", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect on missing state cookie, got %d", w.Code)
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "code=oauth_state_mismatch") {
		t.Fatalf("expected redirect with code=oauth_state_mismatch, got Location=%q", loc)
	}

	// Mismatched state cookie must also be rejected
	req2 := httptest.NewRequest(http.MethodGet, "/oauth/google/callback?code=abc&state=state-A", nil)
	req2.AddCookie(&http.Cookie{Name: oauthStateCookieName, Value: "state-B"})
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)

	if w2.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect on mismatched state cookie, got %d", w2.Code)
	}
	loc2 := w2.Header().Get("Location")
	if !strings.Contains(loc2, "code=oauth_state_mismatch") {
		t.Fatalf("expected redirect with code=oauth_state_mismatch, got Location=%q", loc2)
	}
}
