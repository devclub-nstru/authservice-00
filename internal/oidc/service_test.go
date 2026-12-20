package oidc

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestParseScopes(t *testing.T) {
	tests := []struct {
		input    string
		expected []string
	}{
		{
			input:    "openid profile email",
			expected: []string{"openid", "profile", "email"},
		},
		{
			input:    "openid   profile   openid",
			expected: []string{"openid", "profile"},
		},
		{
			input:    "",
			expected: []string{},
		},
	}

	for _, tt := range tests {
		got := parseScopes(tt.input)
		if len(got) != len(tt.expected) {
			t.Fatalf("parseScopes(%q) length = %d; want %d", tt.input, len(got), len(tt.expected))
		}
		for i := range got {
			if got[i] != tt.expected[i] {
				t.Errorf("parseScopes(%q)[%d] = %q; want %q", tt.input, i, got[i], tt.expected[i])
			}
		}
	}
}

func TestMergeScopes(t *testing.T) {
	merged := mergeScopes("openid profile", "profile email custom:read")
	expected := "openid profile email custom:read"
	if merged != expected {
		t.Errorf("mergeScopes() = %q; want %q", merged, expected)
	}
}

func TestTranslateScope(t *testing.T) {
	item := translateScope("openid")
	if item.Title != "View your account ID" {
		t.Errorf("translateScope(openid).Title = %q; want %q", item.Title, "View your account ID")
	}

	itemEmail := translateScope("email")
	if itemEmail.Title != "View your email address" {
		t.Errorf("translateScope(email).Title = %q; want %q", itemEmail.Title, "View your email address")
	}

	itemCustom := translateScope("read:data")
	if itemCustom.Title == "" {
		t.Errorf("translateScope(read:data).Title should not be empty")
	}
}

func TestVerifyPKCE(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	h := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(h[:])

	if !verifyPKCE(challenge, verifier) {
		t.Errorf("verifyPKCE failed for valid challenge and verifier")
	}

	if verifyPKCE(challenge, "wrong_verifier") {
		t.Errorf("verifyPKCE succeeded for invalid verifier")
	}
}

func TestJWTTypeSeparation(t *testing.T) {
	kp, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair: %v", err)
	}

	issuer := "https://auth.example.com"
	uid := uuid.New()
	sid := uuid.New().String()

	idClaims := BuildIDTokenClaims(issuer, uid, "client_1", nil, "openid email", "u@example.com", false, nil, nil, sid, time.Hour)
	idTok, err := SignIDTokenRS256(kp, idClaims)
	if err != nil {
		t.Fatalf("SignIDTokenRS256: %v", err)
	}
	parsed, err := VerifyIDTokenRS256(kp, issuer, idTok)
	if err != nil {
		t.Fatalf("expected valid ID token, got error: %v", err)
	}
	if parsed.Sub != uid.String() || parsed.Sid != sid {
		t.Errorf("unexpected parsed claims: %+v", parsed)
	}
	if _, err := VerifyIDTokenRS256(kp, "https://other.example.com", idTok); err == nil {
		t.Errorf("expected issuer mismatch error")
	}

	atTok, err := SignAccessTokenRS256(kp, AccessTokenClaims{
		Iss: issuer, Sub: uid.String(), Aud: "client_1", Exp: time.Now().Add(time.Hour).Unix(), Iat: time.Now().Unix(), ClientID: "client_1", Jti: "jti1",
	})
	if err != nil {
		t.Fatalf("SignAccessTokenRS256: %v", err)
	}
	if _, err := VerifyIDTokenRS256(kp, issuer, atTok); err == nil {
		t.Errorf("expected access token (at+jwt) to be rejected as ID token")
	}

	logoutTok, err := SignLogoutTokenRS256(kp, LogoutTokenClaims{
		Iss: issuer, Sub: uid.String(), Aud: "client_1", Iat: time.Now().Unix(), Jti: "jti2", Sid: sid,
		Events: map[string]interface{}{"http://schemas.openid.net/event/backchannel-logout": map[string]interface{}{}},
	})
	if err != nil {
		t.Fatalf("SignLogoutTokenRS256: %v", err)
	}
	if _, err := VerifyIDTokenRS256(kp, issuer, logoutTok); err == nil {
		t.Errorf("expected logout token (logout+jwt) to be rejected as ID token")
	}
}

func TestBuildIDTokenClaimsScopes(t *testing.T) {
	uid := uuid.New()
	name := "Alice"
	pic := "https://example.com/a.png"

	openidOnly := BuildIDTokenClaims("https://iss", uid, "c1", nil, "openid", "a@b.com", false, &name, &pic, "s1", time.Hour)
	if openidOnly.Email != "" || openidOnly.EmailVerified != nil || openidOnly.Name != nil || openidOnly.Picture != nil {
		t.Errorf("openid-only claims leaked extra fields: %+v", openidOnly)
	}

	withEmail := BuildIDTokenClaims("https://iss", uid, "c1", nil, "openid email", "a@b.com", false, &name, &pic, "s1", time.Hour)
	b, _ := json.Marshal(withEmail)
	if !strings.Contains(string(b), `"email_verified":false`) {
		t.Errorf("expected explicit email_verified:false in JSON, got %s", string(b))
	}
	if withEmail.Name != nil || withEmail.Picture != nil {
		t.Errorf("email scope should not include profile claims")
	}

	withProfile := BuildIDTokenClaims("https://iss", uid, "c1", nil, "openid profile", "a@b.com", true, &name, &pic, "s1", time.Hour)
	if withProfile.Name == nil || *withProfile.Name != name || withProfile.Picture == nil {
		t.Errorf("profile scope missing name/picture: %+v", withProfile)
	}
	if withProfile.Email != "" || withProfile.EmailVerified != nil {
		t.Errorf("profile scope should not include email claims")
	}
}

func TestBuildLogoutHTMLXSSAndNonce(t *testing.T) {
	out := buildLogoutHTML([]string{`https://app.example.com/logout?a=1"><script>alert(1)</script>`}, "https://app.example.com", "nonce123")
	if strings.Contains(out, `<script>alert(1)</script>`) {
		t.Errorf("unescaped XSS payload found in logout HTML")
	}
	if !strings.Contains(out, `script nonce="nonce123"`) || !strings.Contains(out, `style nonce="nonce123"`) {
		t.Errorf("expected CSP nonces on script and style tags")
	}
}

func TestExtractEmailDomain(t *testing.T) {
	if got := extractEmailDomain("Alice@DevClub.in"); got != "devclub.in" {
		t.Errorf("got %q, want devclub.in", got)
	}
	if got := extractEmailDomain("invalid-email"); got != "" {
		t.Errorf("got %q, want empty", got)
	}
	if got := extractEmailDomain("@example.com"); got != "" {
		t.Errorf("got %q, want empty", got)
	}
}

func TestBuildErrorRedirectURL(t *testing.T) {
	got := buildErrorRedirectURL("https://app.example.com/cb?foo=bar", "access_denied", "no access", "st123")
	if !strings.Contains(got, "foo=bar") ||
		!strings.Contains(got, "error=access_denied") ||
		!strings.Contains(got, "error_description=no+access") ||
		!strings.Contains(got, "state=st123") {
		t.Errorf("unexpected error redirect URL: %s", got)
	}
}
