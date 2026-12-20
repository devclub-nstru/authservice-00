package audit

import "github.com/gin-gonic/gin"

func RegisterRoutes(r *gin.Engine, handler *Handler, authMiddleware, rlUser, rlIP gin.HandlerFunc) {
	authed := r.Group("")
	authed.Use(authMiddleware, rlUser, rlIP)
	authed.GET("/audit-logs/me", handler.ListMyLogs)
	authed.GET("/clients/:id/audit-logs", handler.ListClientLogs)
}
