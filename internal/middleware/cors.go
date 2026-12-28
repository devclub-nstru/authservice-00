package middleware

import (
	"net/http"
	"strings"
	"time"

	"kael/internal/config"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

// isClientCORSEndpoint returns true only for OIDC/discovery endpoints that
// third-party client origins are permitted to call from a browser.
// First-party endpoints (/auth/*, /clients/*, /sessions/*, /mfa/*, /oidc/authorize,
// /oidc/choose*, /oidc/consent*, /oidc/logout*) remain strictly restricted to cfg.FrontendBaseURL.
func isClientCORSEndpoint(path string) bool {
	if strings.HasPrefix(path, "/.well-known/") {
		return true
	}
	switch path {
	case "/oidc/token", "/oidc/userinfo", "/oidc/introspect":
		return true
	default:
		return false
	}
}

// CORS is a middleware function that adds CORS headers to the response
func CORS(cfg *config.Config, redisClient *redis.Client, db *pgxpool.Pool) gin.HandlerFunc {
	frontendOrigin := normalizeOrigin(cfg.FrontendBaseURL)
	return func(c *gin.Context) {
		if strings.HasPrefix(c.Request.URL.Path, "/.well-known/") {
			c.Writer.Header().Set("Access-Control-Allow-Origin", "*")
			c.Writer.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
			c.Writer.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept")
			if c.Request.Method == "OPTIONS" {
				c.AbortWithStatus(http.StatusNoContent)
				return
			}
			c.Next()
			return
		}

		origin := c.Request.Header.Get("Origin")
		normalizedReqOrigin := normalizeOrigin(origin)
		isFrontendOrigin := frontendOrigin != "" && normalizedReqOrigin != "" && strings.EqualFold(normalizedReqOrigin, frontendOrigin)
		allowed := false

		if origin == "" {
			allowed = true
		} else if isFrontendOrigin {
			allowed = true
		} else if isClientCORSEndpoint(c.Request.URL.Path) {
			ctx := c.Request.Context()
			isMember, err := redisClient.SIsMember(ctx, "cors:allowed_origins", origin).Result()
			if err == nil && isMember {
				allowed = true
			} else {
				// Cache miss, check if key exists
				exists, err := redisClient.Exists(ctx, "cors:allowed_origins").Result()
				if err == nil && exists == 0 {
					// Lazy load from DB
					rows, err := db.Query(ctx, "SELECT DISTINCT origin FROM client_allowed_origins")
					if err == nil {
						var origins []string
						for rows.Next() {
							var o string
							if err := rows.Scan(&o); err == nil {
								origins = append(origins, o)
							}
						}
						rows.Close()

						if len(origins) > 0 {
							args := make([]interface{}, len(origins))
							for i, v := range origins {
								args[i] = v
								if v == origin {
									allowed = true
								}
							}
							redisClient.SAdd(ctx, "cors:allowed_origins", args...)
							redisClient.Expire(ctx, "cors:allowed_origins", 24*time.Hour)
						} else {
							// Dummy value to prevent constant DB queries
							redisClient.SAdd(ctx, "cors:allowed_origins", "_empty")
							redisClient.Expire(ctx, "cors:allowed_origins", 24*time.Hour)
						}
					}
				}
			}
		}

		c.Writer.Header().Add("Vary", "Origin")
		if origin != "" && allowed {
			c.Writer.Header().Set("Access-Control-Allow-Origin", origin)
			if isFrontendOrigin {
				c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
			}
		}

		c.Writer.Header().Set("Access-Control-Allow-Headers", "Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization, accept, origin, Cache-Control, X-Requested-With")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS, GET, PUT, PATCH, DELETE")

		if c.Request.Method == "OPTIONS" {
			if !allowed && origin != "" {
				c.AbortWithStatus(http.StatusForbidden)
				return
			}
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		c.Next()
	}
}
