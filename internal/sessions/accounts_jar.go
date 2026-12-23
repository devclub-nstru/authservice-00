package sessions

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"kael/internal/config"

	"github.com/gin-gonic/gin"
)

const (
	TokenTypeAccountsJar = "kael_accounts"
	MaxBrowserAccounts   = 5
)

// AccountJarEntry stores a signed, non-secret reference to an account that has
// signed in on this browser. Access is never granted from this cookie alone —
// every switch or OIDC action verifies the session_id against Postgres.
type AccountJarEntry struct {
	UserID     string  `json:"uid"`
	SessionID  string  `json:"sid"`
	Email      string  `json:"email"`
	Name       *string `json:"name,omitempty"`
	AvatarURL  *string `json:"avatar_url,omitempty"`
	AuthMethod string  `json:"method,omitempty"` // "google", "github", "password"
}

type accountsJarClaims struct {
	DeviceID string            `json:"did"`
	Accounts []AccountJarEntry `json:"accounts"`
	Typ      string            `json:"typ"`
	Iat      int64             `json:"iat"`
	Exp      int64             `json:"exp"`
}

// SignAccountsJar signs up to MaxBrowserAccounts entries bound to deviceID.
func SignAccountsJar(kr *KeyRing, deviceID string, entries []AccountJarEntry, ttl time.Duration) (string, error) {
	if kr == nil || len(kr.Primary.Secret) < 32 {
		return "", errors.New("auth token secret must be at least 32 bytes")
	}
	if deviceID == "" {
		return "", errors.New("device id required")
	}
	if len(entries) > MaxBrowserAccounts {
		entries = entries[:MaxBrowserAccounts]
	}

	now := time.Now()
	headerBytes, err := json.Marshal(jwtHeader{
		Alg: "HS256",
		Typ: TokenTypeAccountsJar,
		Kid: kr.Primary.KID,
	})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(accountsJarClaims{
		DeviceID: deviceID,
		Accounts: entries,
		Typ:      TokenTypeAccountsJar,
		Iat:      now.Unix(),
		Exp:      now.Add(ttl).Unix(),
	})
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	mac := hmac.New(sha256.New, kr.Primary.Secret)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

// ParseAccountsJar verifies the signed cookie using the KeyRing and checks that
// its embedded device_id matches cookieDeviceID in constant time.
func ParseAccountsJar(kr *KeyRing, token string, cookieDeviceID string) ([]AccountJarEntry, error) {
	if kr == nil || token == "" || cookieDeviceID == "" {
		return nil, ErrSessionInvalid
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrSessionInvalid
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrSessionInvalid
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, ErrSessionInvalid
	}
	if hdr.Alg != "HS256" || hdr.Typ != TokenTypeAccountsJar {
		return nil, ErrSessionInvalid
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrSessionInvalid
	}

	signingInput := parts[0] + "." + parts[1]
	verified := false
	if hdr.Kid != "" {
		if secret, ok := kr.byKID[hdr.Kid]; ok {
			mac := hmac.New(sha256.New, secret)
			mac.Write([]byte(signingInput))
			verified = hmac.Equal(mac.Sum(nil), sigBytes)
		}
	}
	if !verified {
		for _, k := range kr.Keys {
			mac := hmac.New(sha256.New, k.Secret)
			mac.Write([]byte(signingInput))
			if hmac.Equal(mac.Sum(nil), sigBytes) {
				verified = true
				break
			}
		}
	}
	if !verified {
		return nil, ErrSessionInvalid
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrSessionInvalid
	}
	var claims accountsJarClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, ErrSessionInvalid
	}
	if claims.Typ != TokenTypeAccountsJar {
		return nil, ErrSessionInvalid
	}
	if claims.Exp <= time.Now().Unix() {
		return nil, ErrTokenExpired
	}
	if subtle.ConstantTimeCompare([]byte(claims.DeviceID), []byte(cookieDeviceID)) != 1 {
		return nil, ErrDeviceMismatch
	}
	if len(claims.Accounts) > MaxBrowserAccounts {
		claims.Accounts = claims.Accounts[:MaxBrowserAccounts]
	}
	return claims.Accounts, nil
}

// UpsertJarEntry places entry at the front of the list (deduplicated by UserID)
// and caps the list at MaxBrowserAccounts. If entry.AuthMethod is empty, any
// previously recorded AuthMethod for the same UserID is preserved.
func UpsertJarEntry(entries []AccountJarEntry, entry AccountJarEntry) []AccountJarEntry {
	if entry.AuthMethod == "" {
		for _, existing := range entries {
			if existing.UserID == entry.UserID && existing.AuthMethod != "" {
				entry.AuthMethod = existing.AuthMethod
				break
			}
		}
	}
	out := make([]AccountJarEntry, 0, MaxBrowserAccounts)
	out = append(out, entry)
	for _, existing := range entries {
		if existing.UserID == entry.UserID {
			continue
		}
		if len(out) >= MaxBrowserAccounts {
			break
		}
		out = append(out, existing)
	}
	return out
}

// RemoveJarEntry deletes the entry matching userID.
func RemoveJarEntry(entries []AccountJarEntry, userID string) []AccountJarEntry {
	out := make([]AccountJarEntry, 0, len(entries))
	for _, existing := range entries {
		if existing.UserID == userID {
			continue
		}
		out = append(out, existing)
	}
	return out
}

func ReadAccountsJarCookie(c *gin.Context, cfg *config.Config) string {
	if cfg.AccountsCookieName == "" {
		return ""
	}
	val, err := c.Cookie(cfg.AccountsCookieName)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(val)
}

func SetAccountsJarCookie(c *gin.Context, cfg *config.Config, token string) {
	if cfg.AccountsCookieName == "" {
		return
	}
	sameSite := mapSameSite(cfg.SessionCookieSameSite)
	if token == "" {
		http.SetCookie(c.Writer, &http.Cookie{
			Name:     cfg.AccountsCookieName,
			Value:    "",
			Path:     "/",
			Domain:   cfg.SessionCookieDomain,
			HttpOnly: true,
			Secure:   cfg.SessionCookieSecure,
			MaxAge:   -1,
			SameSite: sameSite,
		})
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     cfg.AccountsCookieName,
		Value:    token,
		Path:     "/",
		Domain:   cfg.SessionCookieDomain,
		HttpOnly: true,
		Secure:   cfg.SessionCookieSecure,
		Expires:  time.Now().Add(cfg.AccountsCookieTTL),
		SameSite: sameSite,
	})
}
