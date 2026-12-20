package auth

import (
	"kael/internal/config"
	"kael/internal/sessions"

	"github.com/gin-gonic/gin"
)

func SetDeviceCookie(c *gin.Context, cfg *config.Config, deviceID string) {
	sessions.SetDeviceCookie(c, cfg, deviceID)
}

func SetAuthCookies(c *gin.Context, cfg *config.Config, pair *sessions.TokenPair, deviceID string) {
	sessions.SetAuthCookies(c, cfg, pair, deviceID)
}

func ClearAuthCookies(c *gin.Context, cfg *config.Config) {
	sessions.ClearAuthCookies(c, cfg)
}
