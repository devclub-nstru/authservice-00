package oidc

import (
	"time"

	"kael/internal/config"
	"kael/internal/middleware"

	"github.com/gin-gonic/gin"
)

func RegisterRoutes(r *gin.Engine, handler *Handler, cfg *config.Config) {
	wellKnownRL := middleware.RateLimit("rl:wellknown:ip", cfg.AuthedIPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP())
	r.GET("/.well-known/openid-configuration", wellKnownRL, handler.Discovery)
	r.GET("/.well-known/jwks.json", wellKnownRL, handler.JWKS)

	group := r.Group("/oidc")

	// Browser-facing OIDC routes: high NAT-safe IP flood cap + composite (ip, client_id) on authorize
	browserFlood := middleware.RateLimit("rl:oidc_browser:flood:ip", cfg.IPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP())
	group.GET("/authorize",
		browserFlood,
		middleware.RateLimitIfKey("rl:oidc_authorize:ip_client", cfg.OIDCRateLimitPerMinute, time.Minute,
			middleware.ExtractComposite(middleware.ExtractIP(), middleware.ExtractClientID())),
		handler.Authorize,
	)
	group.GET("/consent/details", browserFlood, handler.GetConsentDetails)
	group.POST("/consent", middleware.CSRFOriginCheck(cfg), browserFlood, handler.SubmitConsent)
	group.GET("/logout", browserFlood, handler.OIDCLogout)
	group.POST("/logout/client", middleware.CSRFOriginCheck(cfg), browserFlood, handler.LogoutClient)

	// Confidential server-to-server OIDC routes:
	// Do NOT key on unauthenticated client_id; invalid client secrets hit the IP failure bucket,
	// while valid clients are limited post-auth by client_id inside the handler.
	clientFailRL := middleware.FailureRateLimit("rl:oidc_client:fail:ip", 20, time.Minute, middleware.IsAuthFailure, middleware.ExtractIP())
	group.POST("/token", clientFailRL, handler.Token)
	group.POST("/revoke", clientFailRL, handler.Revoke)
	group.POST("/introspect", clientFailRL, handler.Introspect)

	// Bearer-token routes: high NAT-safe IP flood cap + failure bucket for invalid tokens
	// (valid tokens are additionally limited by sub inside UserInfo)
	bearerFlood := middleware.RateLimit("rl:oidc_bearer:flood:ip", cfg.AuthedIPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP())
	bearerFail := middleware.FailureRateLimit("rl:oidc_bearer:fail:ip", cfg.IPFailureRateLimitPerWindow, 10*time.Minute, middleware.IsAuthFailure, middleware.ExtractIP())
	group.GET("/userinfo", bearerFlood, bearerFail, handler.UserInfo)
	group.POST("/userinfo", bearerFlood, bearerFail, handler.UserInfo)
	group.POST("/logout", bearerFlood, bearerFail, handler.Logout)
}
