package auth

import (
	"time"

	"kael/internal/config"
	"kael/internal/middleware"
	"kael/internal/sessions"

	"github.com/gin-gonic/gin"
)

func RegisterRoutes(r *gin.Engine, handler *Handler, cfg *config.Config, sessionsService *sessions.Service, rl *middleware.RateLimiter) {
	group := r.Group("/auth")

	// Signup: per-email cap + NAT-safe IP flood cap
	group.POST("/signup",
		rl.RateLimit("rl:signup:flood:ip", cfg.IPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
		rl.RateLimitIfKey("rl:signup:email", 5, time.Hour, middleware.ExtractEmail()),
		handler.Signup)

	// Login: high IP flood backstop + outcome-based failure buckets (never penalizes valid logins behind NAT)
	group.POST("/login",
		middleware.CSRFOriginCheck(cfg),
		rl.RateLimit("rl:login:flood:ip", cfg.IPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
		rl.FailureRateLimit("rl:login:fail:ip_email", 10, 15*time.Minute, middleware.IsAuthFailure,
			middleware.ExtractComposite(middleware.ExtractIP(), middleware.ExtractEmail())),
		rl.FailureRateLimit("rl:login:fail:ip", cfg.IPFailureRateLimitPerWindow, 10*time.Minute, middleware.IsAuthFailure,
			middleware.ExtractIP()),
		rl.FailureRateLimit("rl:login:fail:email", cfg.LoginRateLimitPerMinute, 15*time.Minute, middleware.IsAuthFailure,
			middleware.ExtractEmail()),
		handler.Login)

	// MFA Verify/Trigger: high IP flood backstop + outcome-based failure bucket
	group.POST("/mfa/verify",
		middleware.CSRFOriginCheck(cfg),
		rl.RateLimit("rl:mfa:flood:ip", cfg.IPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
		rl.FailureRateLimit("rl:mfa:fail:ip", cfg.MfaRateLimitPerMinute, 10*time.Minute, middleware.IsAuthFailure,
			middleware.ExtractIP()),
		handler.VerifyMFA)
	group.POST("/mfa/trigger",
		middleware.CSRFOriginCheck(cfg),
		rl.RateLimit("rl:mfa_trigger:flood:ip", cfg.IPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
		rl.FailureRateLimit("rl:mfa_trigger:fail:ip", cfg.MfaRateLimitPerMinute, 10*time.Minute, middleware.IsAuthFailure,
			middleware.ExtractIP()),
		handler.TriggerMFA)

	// Refresh: generous NAT-safe IP flood cap + failure bucket for forged/invalid refresh tokens
	group.POST("/refresh",
		middleware.CSRFOriginCheck(cfg),
		rl.RateLimit("rl:refresh:flood:ip", cfg.AuthedIPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
		rl.FailureRateLimit("rl:refresh:fail:ip", cfg.IPFailureRateLimitPerWindow, 10*time.Minute, middleware.IsAuthFailure,
			middleware.ExtractIP()),
		handler.Refresh)

	// Browser multi-account management (bound to signed kael_accounts jar + device cookie)
	accountsFlood := rl.RateLimit("rl:accounts:flood:ip", cfg.AuthedIPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP())
	group.GET("/accounts", accountsFlood, handler.ListAccounts)
	group.POST("/accounts/switch", middleware.CSRFOriginCheck(cfg), accountsFlood, handler.SwitchAccount)
	group.POST("/accounts/remove", middleware.CSRFOriginCheck(cfg), accountsFlood, handler.RemoveAccount)

	group.POST("/logout", middleware.CSRFOriginCheck(cfg), accountsFlood, handler.Logout)
	group.POST("/logout/all", middleware.CSRFOriginCheck(cfg), accountsFlood, handler.LogoutAll)

	// Password Forgot & Email Resend: per-email cooldown (1/min) + hourly cap + NAT-safe IP flood cap
	group.POST("/password/forgot",
		rl.RateLimit("rl:pwforgot:flood:ip", cfg.IPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
		rl.RateLimitIfKey("rl:pwforgot:email_cooldown", 1, time.Minute, middleware.ExtractEmail()),
		rl.RateLimitIfKey("rl:pwforgot:email_hourly", cfg.PasswordResetRateLimitPerMinute, time.Hour, middleware.ExtractEmail()),
		handler.PasswordForgot)
	group.POST("/email/resend",
		rl.RateLimit("rl:emailresend:flood:ip", cfg.IPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
		rl.RateLimitIfKey("rl:emailresend:email_cooldown", 1, time.Minute, middleware.ExtractEmail()),
		rl.RateLimitIfKey("rl:emailresend:email_hourly", cfg.PasswordResetRateLimitPerMinute, time.Hour, middleware.ExtractEmail()),
		handler.EmailResend)

	// Token consumption endpoints: IP flood backstop + failure bucket for invalid tokens
	group.POST("/password/reset",
		rl.RateLimit("rl:pwreset:flood:ip", cfg.IPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
		rl.FailureRateLimit("rl:pwreset:fail:ip", cfg.IPFailureRateLimitPerWindow, 10*time.Minute, middleware.IsAuthFailure,
			middleware.ExtractIP()),
		handler.PasswordReset)
	group.POST("/email/verify",
		middleware.CSRFOriginCheck(cfg),
		rl.RateLimit("rl:emailverify:flood:ip", cfg.IPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
		rl.FailureRateLimit("rl:emailverify:fail:ip", cfg.IPFailureRateLimitPerWindow, 10*time.Minute, middleware.IsAuthFailure,
			middleware.ExtractIP()),
		handler.EmailVerify)
	group.POST("/email/verification-status",
		middleware.CSRFOriginCheck(cfg),
		rl.RateLimit("rl:emailstatus:flood:ip", cfg.AuthedIPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
		rl.FailureRateLimit("rl:emailstatus:fail:ip", cfg.IPFailureRateLimitPerWindow, 10*time.Minute, middleware.IsAuthFailure,
			middleware.ExtractIP()),
		handler.EmailVerificationStatus)

	authed := r.Group("/auth")
	authed.Use(middleware.RequireSession(cfg, sessionsService, rl))
	// Authenticated routes: primary limit on verified user_id + generous NAT-safe IP flood backstop
	authed.Use(
		rl.RateLimit("rl:auth:user", cfg.AuthRateLimitPerMinute, time.Minute, middleware.ExtractUser()),
		rl.RateLimit("rl:auth:flood:ip", cfg.AuthedIPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
	)
	authed.GET("/me", handler.Me)
	authed.DELETE("/me/clients/:id", handler.DisconnectClient)
	authed.POST("/password/change", handler.PasswordChange)
	authed.POST("/password/set", handler.PasswordSet)
	authed.POST("/email/update",
		rl.RateLimit("rl:emailupdate:user_cooldown", 1, time.Minute, middleware.ExtractUser()),
		rl.RateLimit("rl:emailupdate:user_hourly", cfg.PasswordResetRateLimitPerMinute, time.Hour, middleware.ExtractUser()),
		handler.EmailUpdate)
}
