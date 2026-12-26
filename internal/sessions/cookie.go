package sessions

import (
	"net/http"
	"strings"
	"time"

	"kael/internal/config"

	"github.com/gin-gonic/gin"
)

const (
	refreshCookiePath       = "/"
	legacyRefreshCookiePath = "/auth"
)

func SetDeviceCookie(c *gin.Context, cfg *config.Config, deviceID string) {
	if deviceID == "" {
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     cfg.DeviceCookieName,
		Value:    deviceID,
		Path:     "/",
		Domain:   cfg.SessionCookieDomain,
		HttpOnly: true,
		Secure:   cfg.SessionCookieSecure,
		Expires:  time.Now().Add(cfg.DeviceCookieTTL),
		SameSite: mapSameSite(cfg.SessionCookieSameSite),
	})
}

func SetAuthCookies(c *gin.Context, cfg *config.Config, pair *TokenPair, deviceID string) {
	SetDeviceCookie(c, cfg, deviceID)
	if pair == nil {
		return
	}

	sameSite := mapSameSite(cfg.SessionCookieSameSite)

	http.SetCookie(c.Writer, &http.Cookie{
		Name:     cfg.AccessTokenCookieName,
		Value:    pair.AccessToken,
		Path:     "/",
		Domain:   cfg.SessionCookieDomain,
		HttpOnly: true,
		Secure:   cfg.SessionCookieSecure,
		Expires:  pair.AccessExpiry,
		SameSite: sameSite,
	})

	http.SetCookie(c.Writer, &http.Cookie{
		Name:     cfg.RefreshTokenCookieName,
		Value:    pair.RefreshToken,
		Path:     refreshCookiePath,
		Domain:   cfg.SessionCookieDomain,
		HttpOnly: true,
		Secure:   cfg.SessionCookieSecure,
		Expires:  pair.RefreshExpiry,
		SameSite: sameSite,
	})
}

// ClearAuthCookies expires the access, refresh, and legacy session cookies.
// It intentionally preserves the persistent HttpOnly device ID cookie.
func ClearAuthCookies(c *gin.Context, cfg *config.Config) {
	sameSite := mapSameSite(cfg.SessionCookieSameSite)

	http.SetCookie(c.Writer, &http.Cookie{
		Name:     cfg.AccessTokenCookieName,
		Value:    "",
		Path:     "/",
		Domain:   cfg.SessionCookieDomain,
		HttpOnly: true,
		Secure:   cfg.SessionCookieSecure,
		MaxAge:   -1,
		SameSite: sameSite,
	})

	http.SetCookie(c.Writer, &http.Cookie{
		Name:     cfg.RefreshTokenCookieName,
		Value:    "",
		Path:     refreshCookiePath,
		Domain:   cfg.SessionCookieDomain,
		HttpOnly: true,
		Secure:   cfg.SessionCookieSecure,
		MaxAge:   -1,
		SameSite: sameSite,
	})

	// Clear any legacy Path=/auth refresh cookie set by earlier builds.
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     cfg.RefreshTokenCookieName,
		Value:    "",
		Path:     legacyRefreshCookiePath,
		Domain:   cfg.SessionCookieDomain,
		HttpOnly: true,
		Secure:   cfg.SessionCookieSecure,
		MaxAge:   -1,
		SameSite: sameSite,
	})

	if cfg.SessionCookieName != "" {
		http.SetCookie(c.Writer, &http.Cookie{
			Name:     cfg.SessionCookieName,
			Value:    "",
			Path:     "/",
			Domain:   cfg.SessionCookieDomain,
			HttpOnly: true,
			Secure:   cfg.SessionCookieSecure,
			MaxAge:   -1,
			SameSite: sameSite,
		})
	}
}

func ReadDeviceCookie(c *gin.Context, cfg *config.Config) string {
	val, err := c.Cookie(cfg.DeviceCookieName)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(val)
}

func ReadAccessTokenCookie(c *gin.Context, cfg *config.Config) string {
	val, err := c.Cookie(cfg.AccessTokenCookieName)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(val)
}

func ReadRefreshTokenCookie(c *gin.Context, cfg *config.Config) string {
	val, err := c.Cookie(cfg.RefreshTokenCookieName)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(val)
}

func mapSameSite(value string) http.SameSite {
	switch strings.ToLower(value) {
	case "strict":
		return http.SameSiteStrictMode
	case "none":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteLaxMode
	}
}
