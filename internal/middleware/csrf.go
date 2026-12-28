package middleware

import (
	"net/http"
	"net/url"
	"strings"

	"kael/internal/config"
	"kael/internal/httpx"

	"github.com/gin-gonic/gin"
)

// CSRFOriginCheck protects cookie-authenticated mutating endpoints against CSRF
// by verifying Origin / Referer / Sec-Fetch-Site headers against FrontendBaseURL.
func CSRFOriginCheck(cfg *config.Config) gin.HandlerFunc {
	allowedOrigin := normalizeOrigin(cfg.FrontendBaseURL)
	return func(c *gin.Context) {
		if !validateCSRFOrigin(c.Request, allowedOrigin) {
			httpx.RespondError(c, http.StatusForbidden, "csrf_origin_mismatch", "cross-site request blocked", nil)
			c.Abort()
			return
		}
		c.Next()
	}
}

func validateCSRFOrigin(req *http.Request, allowedOrigin string) bool {
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if allowedOrigin == "" {
		return true
	}

	if origin := strings.TrimSpace(req.Header.Get("Origin")); origin != "" {
		return strings.EqualFold(normalizeOrigin(origin), allowedOrigin)
	}

	if referer := strings.TrimSpace(req.Header.Get("Referer")); referer != "" {
		return strings.EqualFold(normalizeOrigin(referer), allowedOrigin)
	}

	if secFetchSite := strings.ToLower(strings.TrimSpace(req.Header.Get("Sec-Fetch-Site"))); secFetchSite != "" {
		return secFetchSite == "same-origin"
	}

	// Fail closed when Origin, Referer, and Sec-Fetch-Site are all absent on mutating requests.
	return false
}

func normalizeOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}
