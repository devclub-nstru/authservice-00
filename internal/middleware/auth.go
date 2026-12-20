package middleware

import (
	"errors"
	"net/http"
	"time"

	"kael/internal/config"
	"kael/internal/ctxkeys"
	"kael/internal/httpx"
	"kael/internal/sessions"

	"github.com/gin-gonic/gin"
)

func RequireSession(cfg *config.Config, service *sessions.Service) gin.HandlerFunc {
	allowedOrigin := normalizeOrigin(cfg.FrontendBaseURL)
	return func(c *gin.Context) {
		if !validateCSRFOrigin(c.Request, allowedOrigin) {
			httpx.RespondError(c, http.StatusForbidden, "csrf_origin_mismatch", "cross-site request blocked", nil)
			c.Abort()
			return
		}

		accessToken := sessions.ReadAccessTokenCookie(c, cfg)
		deviceID := sessions.ReadDeviceCookie(c, cfg)
		if accessToken == "" || deviceID == "" {
			httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication cookie required", nil)
			c.Abort()
			return
		}

		session, err := service.ValidateAccess(c.Request.Context(), accessToken, deviceID)
		if err != nil {
			switch {
			case errors.Is(err, sessions.ErrDeviceMismatch):
				sessions.ClearAuthCookies(c, cfg)
				if d := AllowKey("rl:session:fail:ip", "ip:"+NormalizeIP(c.ClientIP()), 30, 5*time.Minute); !d.Allowed {
					WriteRateLimitHeaders(c, d)
					httpx.RespondError(c, http.StatusTooManyRequests, "rate_limited", "too many failed attempts, please slow down", nil)
					c.Abort()
					return
				}
				httpx.RespondError(c, http.StatusUnauthorized, "device_mismatch", "device id mismatch", nil)
			case errors.Is(err, sessions.ErrTokenExpired):
				httpx.RespondError(c, http.StatusUnauthorized, "token_expired", "access token expired", nil)
			case errors.Is(err, sessions.ErrSessionExpired):
				httpx.RespondError(c, http.StatusUnauthorized, "session_expired", "session expired", nil)
			case errors.Is(err, sessions.ErrMFAPending):
				httpx.RespondError(c, http.StatusForbidden, "mfa_pending", "mfa verification required", nil)
			case errors.Is(err, sessions.ErrEmailNotVerified):
				httpx.RespondError(c, http.StatusForbidden, "email_not_verified", "email verification required", nil)
			default:
				if d := AllowKey("rl:session:fail:ip", "ip:"+NormalizeIP(c.ClientIP()), 30, 5*time.Minute); !d.Allowed {
					WriteRateLimitHeaders(c, d)
					httpx.RespondError(c, http.StatusTooManyRequests, "rate_limited", "too many failed attempts, please slow down", nil)
					c.Abort()
					return
				}
				httpx.RespondError(c, http.StatusUnauthorized, "session_invalid", "invalid session", nil)
			}
			c.Abort()
			return
		}

		c.Set(ctxkeys.UserIDKey, session.UserID.String())
		c.Set(ctxkeys.SessionIDKey, session.ID.String())
		c.Set(ctxkeys.DeviceIDKey, session.DeviceID)
		c.Next()
	}
}
