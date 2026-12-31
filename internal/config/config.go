package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

type Config struct {
	AppEnv            string
	DatabaseURL       string
	Port              string
	MaxConns          int32
	MinConns          int32
	MaxConnLifetime   time.Duration
	MaxConnIdleTime   time.Duration
	HealthCheckPeriod time.Duration
	ConnectTimeout    time.Duration

	RedisURL      string
	RedisAddr     string
	RedisPassword string
	RedisDB       int

	SessionCookieName      string
	SessionCookieDomain    string
	SessionCookieSecure    bool
	SessionCookieSameSite  string
	SessionTTL             time.Duration
	SessionRefreshTTL      time.Duration
	SessionIdleTTL         time.Duration
	DeviceCookieName         string
	DeviceCookieTTL          time.Duration
	AccountsCookieName       string
	AccountsCookieTTL        time.Duration
	AccessTokenCookieName    string
	RefreshTokenCookieName   string
	AccessTokenTTL           time.Duration
	AuthTokenSecret          string
	AuthTokenPreviousSecrets []string

	BcryptCost int

	FrontendBaseURL    string
	APIBaseURL         string
	OAuthAutoLink      bool
	OAuthStateTTL      time.Duration
	GoogleClientID     string
	GoogleClientSecret string
	GitHubClientID     string
	GitHubClientSecret string

	SMTPHost      string
	SMTPPort      int
	SMTPUser      string
	SMTPPassword  string
	SMTPFromName  string
	SMTPFromEmail string
	SMTPUseTLS    bool

	EmailOTPTTL       time.Duration
	TOTPEncryptionKey string

	AuthRateLimitPerMinute          int
	LoginRateLimitPerMinute         int
	MfaRateLimitPerMinute           int
	PasswordResetRateLimitPerMinute int
	OAuthRateLimitPerMinute         int
	ClientRateLimitPerMinute        int
	OIDCRateLimitPerMinute          int
	OIDCClientRateLimitPerMinute    int
	RBACRateLimitPerMinute          int
	SessionRateLimitPerMinute       int
	IPFloodRateLimitPerMinute       int
	AuthedIPFloodRateLimitPerMinute int
	IPFailureRateLimitPerWindow     int

	AsynqWorkerConcurrency int
	CleanupFastCron        string
	CleanupDailyCron       string
	CleanupFastRetention   time.Duration
	CleanupDailyRetention  time.Duration
	AuditLogRetention      time.Duration

	OIDCPrivateKeyPath   string
	OIDCPreviousKeyPaths []string
	OIDCCodeTTL          time.Duration
	OIDCAccessTokenTTL  time.Duration
	OIDCRefreshTokenTTL time.Duration
	OIDCIssuer          string

	TrustedProxies []string
}

func Load() (*Config, error) {
	_ = godotenv.Load()

	cfg := &Config{
		AppEnv:      getString("APP_ENV", "development"),
		DatabaseURL: getString("DATABASE_URL", ""),
		Port:        getString("PORT", "8080"),

		MaxConns: getInt32("MAX_CONNS", 20),
		MinConns: getInt32("MIN_CONNS", 5),

		MaxConnLifetime:   getDuration("MAX_CONN_LIFETIME", time.Hour),
		MaxConnIdleTime:   getDuration("MAX_CONN_IDLE_TIME", 15*time.Minute),
		HealthCheckPeriod: getDuration("HEALTH_CHECK_PERIOD", time.Minute),
		ConnectTimeout:    getDuration("CONNECT_TIMEOUT", 5*time.Second),

		RedisURL:      getString("REDIS_URL", ""),
		RedisAddr:     getString("REDIS_ADDR", "localhost:6379"),
		RedisPassword: getString("REDIS_PASSWORD", ""),
		RedisDB:       getInt("REDIS_DB", 0),

		SessionCookieName:      getString("SESSION_COOKIE_NAME", "kael_session"),
		SessionCookieDomain:    getString("SESSION_COOKIE_DOMAIN", ""),
		SessionCookieSecure:    getBool("SESSION_COOKIE_SECURE", true),
		SessionCookieSameSite:  getString("SESSION_COOKIE_SAMESITE", "Lax"),
		SessionTTL:             getDuration("SESSION_TTL", 30*24*time.Hour),
		SessionRefreshTTL:      getDuration("SESSION_REFRESH_TTL", 30*24*time.Hour),
		SessionIdleTTL:         getDuration("SESSION_IDLE_TTL", 14*24*time.Hour),
		DeviceCookieName:         getString("DEVICE_COOKIE_NAME", "kael_device_id"),
		DeviceCookieTTL:          getDuration("DEVICE_COOKIE_TTL", 365*24*time.Hour),
		AccountsCookieName:       getString("ACCOUNTS_COOKIE_NAME", "kael_accounts"),
		AccountsCookieTTL:        getDuration("ACCOUNTS_COOKIE_TTL", 30*24*time.Hour),
		AccessTokenCookieName:    getString("ACCESS_TOKEN_COOKIE_NAME", "kael_access_token"),
		RefreshTokenCookieName:   getString("REFRESH_TOKEN_COOKIE_NAME", "kael_refresh_token"),
		AccessTokenTTL:           getDuration("ACCESS_TOKEN_TTL", 15*time.Minute),
		AuthTokenSecret:          getString("AUTH_TOKEN_SECRET", ""),
		AuthTokenPreviousSecrets: getStringSlice("AUTH_TOKEN_PREVIOUS_SECRETS"),

		BcryptCost: getInt("BCRYPT_COST", 12),

		FrontendBaseURL:    getString("FRONTEND_BASE_URL", "http://localhost:3000"),
		APIBaseURL:         getString("API_BASE_URL", "http://localhost:8080"),
		OAuthAutoLink:      getBool("OAUTH_AUTO_LINK", true),
		OAuthStateTTL:      getDuration("OAUTH_STATE_TTL", 10*time.Minute),
		GoogleClientID:     getString("GOOGLE_CLIENT_ID", ""),
		GoogleClientSecret: getString("GOOGLE_CLIENT_SECRET", ""),
		GitHubClientID:     getString("GITHUB_CLIENT_ID", ""),
		GitHubClientSecret: getString("GITHUB_CLIENT_SECRET", ""),

		SMTPHost:      getString("SMTP_HOST", ""),
		SMTPPort:      getInt("SMTP_PORT", 587),
		SMTPUser:      getString("SMTP_USER", ""),
		SMTPPassword:  getString("SMTP_PASSWORD", ""),
		SMTPFromName:  getString("SMTP_FROM_NAME", "Kael"),
		SMTPFromEmail: getString("SMTP_FROM_EMAIL", ""),
		SMTPUseTLS:    getBool("SMTP_USE_TLS", true),

		EmailOTPTTL:       getDuration("EMAIL_OTP_TTL", 10*time.Minute),
		TOTPEncryptionKey: getString("TOTP_ENCRYPTION_KEY", ""),

		AuthRateLimitPerMinute:          getInt("AUTH_RATE_LIMIT_PER_MINUTE", 120),
		LoginRateLimitPerMinute:         getInt("LOGIN_RATE_LIMIT_PER_MINUTE", 20),
		MfaRateLimitPerMinute:           getInt("MFA_RATE_LIMIT_PER_MINUTE", 30),
		PasswordResetRateLimitPerMinute: getInt("PASSWORD_RESET_RATE_LIMIT_PER_MINUTE", 5),
		OAuthRateLimitPerMinute:         getInt("OAUTH_RATE_LIMIT_PER_MINUTE", 60),
		ClientRateLimitPerMinute:        getInt("CLIENT_RATE_LIMIT_PER_MINUTE", 60),
		OIDCRateLimitPerMinute:          getInt("OIDC_RATE_LIMIT_PER_MINUTE", 60),
		OIDCClientRateLimitPerMinute:    getInt("OIDC_CLIENT_RATE_LIMIT_PER_MINUTE", 600),
		RBACRateLimitPerMinute:          getInt("RBAC_RATE_LIMIT_PER_MINUTE", 1000),
		SessionRateLimitPerMinute:       getInt("SESSION_RATE_LIMIT_PER_MINUTE", 30),
		IPFloodRateLimitPerMinute:       getInt("IP_FLOOD_RATE_LIMIT_PER_MINUTE", 300),
		AuthedIPFloodRateLimitPerMinute: getInt("AUTHED_IP_FLOOD_RATE_LIMIT_PER_MINUTE", 600),
		IPFailureRateLimitPerWindow:     getInt("IP_FAILURE_RATE_LIMIT_PER_WINDOW", 30),

		AsynqWorkerConcurrency: getInt("ASYNQ_WORKER_CONCURRENCY", 10),
		CleanupFastCron:        getString("CLEANUP_FAST_CRON", "*/30 * * * *"),
		CleanupDailyCron:       getString("CLEANUP_DAILY_CRON", "0 3 * * *"),
		CleanupFastRetention:   getDuration("CLEANUP_FAST_RETENTION", time.Hour),
		CleanupDailyRetention:  getDuration("CLEANUP_DAILY_RETENTION", 7*24*time.Hour),
		AuditLogRetention:      getDuration("AUDIT_LOG_RETENTION", 90*24*time.Hour),

		OIDCPrivateKeyPath:   getString("OIDC_PRIVATE_KEY_PATH", ""),
		OIDCPreviousKeyPaths: getStringSlice("OIDC_PREVIOUS_KEY_PATHS"),
		OIDCCodeTTL:          getDuration("OIDC_CODE_TTL", 5*time.Minute),
		OIDCAccessTokenTTL:  getDuration("OIDC_ACCESS_TOKEN_TTL", time.Hour),
		OIDCRefreshTokenTTL: getDuration("OIDC_REFRESH_TOKEN_TTL", 30*24*time.Hour),
		OIDCIssuer:          getString("OIDC_ISSUER", ""),

		TrustedProxies: getStringSlice("TRUSTED_PROXIES"),
	}

	if len(cfg.AuthTokenSecret) < 32 {
		return nil, fmt.Errorf("AUTH_TOKEN_SECRET must be set and at least 32 bytes long")
	}
	for i, prev := range cfg.AuthTokenPreviousSecrets {
		if len(prev) < 32 {
			return nil, fmt.Errorf("AUTH_TOKEN_PREVIOUS_SECRETS[%d] must be at least 32 bytes long", i)
		}
	}

	return cfg, nil
}

func getString(key, fallback string) string {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}
	return val
}

func getStringSlice(key string) []string {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return nil
	}
	parts := strings.Split(val, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func getInt32(key string, fallback int32) int32 {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}

	i, err := strconv.Atoi(val)
	if err != nil {
		panic(fmt.Sprintf("invalid int for %s: %v", key, err))
	}

	return int32(i)
}

func getInt(key string, fallback int) int {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}

	i, err := strconv.Atoi(val)
	if err != nil {
		panic(fmt.Sprintf("invalid int for %s: %v", key, err))
	}

	return i
}

func getDuration(key string, fallback time.Duration) time.Duration {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}

	d, err := time.ParseDuration(val)
	if err != nil {
		panic(fmt.Sprintf("invalid duration for %s: %v", key, err))
	}

	return d
}

func getBool(key string, fallback bool) bool {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}

	b, err := strconv.ParseBool(val)
	if err != nil {
		panic(fmt.Sprintf("invalid bool for %s: %v", key, err))
	}

	return b
}
