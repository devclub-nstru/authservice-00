package oidc

import (
	"time"

	"kael/internal/config"
	"kael/internal/middleware"

	"github.com/gin-gonic/gin"
)

func RegisterRoutes(r *gin.Engine, handler *Handler, cfg *config.Config, rl *middleware.RateLimiter) {
	wellKnownRL := rl.RateLimit("rl:wellknown:ip", cfg.AuthedIPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP())
	r.GET("/.well-known/openid-configuration", wellKnownRL, handler.Discovery)
	r.GET("/.well-known/jwks.json", wellKnownRL, handler.JWKS)

	group := r.Group("/oidc")

	// Browser-facing OIDC routes: high NAT-safe IP flood cap + composite (ip, client_id) on authorize
	browserFlood := rl.RateLimit("rl:oidc_browser:flood:ip", cfg.IPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP())
	group.GET("/authorize",
		browserFlood,
		rl.RateLimitIfKey("rl:oidc_authorize:ip_client", cfg.OIDCRateLimitPerMinute, time.Minute,
			middleware.ExtractComposite(middleware.ExtractIP(), middleware.ExtractClientID())),
		handler.Authorize,
	)
	group.GET("/choose/details", browserFlood, handler.GetChooserDetails)
	group.POST("/choose", middleware.CSRFOriginCheck(cfg), browserFlood, handler.SubmitChooserSelection)
	group.GET("/consent/details", browserFlood, handler.GetConsentDetails)
	group.POST("/consent", middleware.CSRFOriginCheck(cfg), browserFlood, handler.SubmitConsent)
	group.GET("/logout", browserFlood, handler.OIDCLogout)
	group.GET("/logout/validate", browserFlood, handler.ValidateLogoutRedirect)
	group.POST("/logout/client", middleware.CSRFOriginCheck(cfg), browserFlood, handler.LogoutClient)

	// Confidential server-to-server OIDC routes:
	// - High IP flood cap protects against raw HTTP flooding without locking out
	//   a shared relying-party server on 20 invalid authorization codes.
	// - Tight 20/min IP failure bucket applies ONLY to invalid client authentication
	//   (401 invalid_client), enforced inside each handler so invalid_grant / invalid_token
	//   from an authenticated client never locks out real users behind that server IP.
	// - Valid authenticated clients are additionally limited post-auth by client_id.
	clientFloodRL := rl.RateLimit("rl:oidc_client:flood:ip", cfg.AuthedIPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP())
	group.POST("/token", clientFloodRL, handler.Token)
	group.POST("/introspect", clientFloodRL, handler.Introspect)

	// Bearer-token routes: high NAT-safe IP flood cap + failure bucket for invalid tokens
	// (valid tokens are additionally limited by sub inside UserInfo)
	bearerFlood := rl.RateLimit("rl:oidc_bearer:flood:ip", cfg.AuthedIPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP())
	bearerFail := rl.FailureRateLimit("rl:oidc_bearer:fail:ip", cfg.IPFailureRateLimitPerWindow, 10*time.Minute, middleware.IsAuthFailure, middleware.ExtractIP())
	group.GET("/userinfo", bearerFlood, bearerFail, handler.UserInfo)
	group.POST("/userinfo", bearerFlood, bearerFail, handler.UserInfo)
	group.POST("/logout", bearerFlood, bearerFail, handler.Logout)
}
