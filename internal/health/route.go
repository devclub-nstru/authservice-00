package health

import (
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	swaggerFiles "github.com/swaggo/files"
	ginSwagger "github.com/swaggo/gin-swagger"

	_ "kael/docs"
	"kael/internal/config"
	"kael/internal/middleware"
)

// RegisterRoutes mounts health and (non-production) Swagger routes.
func RegisterRoutes(r *gin.Engine, db *pgxpool.Pool, cfg *config.Config, rl *middleware.RateLimiter) {
	h := NewHandler(db)

	// Health routes
	r.GET("/health", h.Health)
	if rl != nil {
		r.GET("/db-check", rl.RateLimit("rl:health:dbcheck:ip", 30, time.Minute, middleware.ExtractIP()), h.DBCheck)
	} else {
		r.GET("/db-check", h.DBCheck)
	}

	// Swagger UI route (disabled in production)
	if cfg == nil || !strings.EqualFold(cfg.AppEnv, "production") {
		r.GET("/swagger/*any", ginSwagger.WrapHandler(swaggerFiles.Handler))
	}
}
