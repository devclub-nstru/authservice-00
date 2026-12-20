package rbac

import (
	"context"
	"errors"
	"net/http"
	"time"

	"kael/internal/clients"
	"kael/internal/config"
	"kael/internal/ctxkeys"
	"kael/internal/httpx"
	"kael/internal/middleware"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// ClientManagerAuthorizer checks whether actorUserID is permitted to manage clientID.
type ClientManagerAuthorizer func(ctx context.Context, clientID uuid.UUID, actorUserID uuid.UUID) error

func requireClientManager(authorizer ClientManagerAuthorizer) gin.HandlerFunc {
	return func(c *gin.Context) {
		userIDStr, exists := c.Get(ctxkeys.UserIDKey)
		if !exists {
			httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
			c.Abort()
			return
		}
		actorID, err := uuid.Parse(userIDStr.(string))
		if err != nil {
			httpx.RespondError(c, http.StatusUnauthorized, "session_invalid", "invalid user ID", nil)
			c.Abort()
			return
		}
		clientID, err := uuid.Parse(c.Param("id"))
		if err != nil {
			httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid client id", nil)
			c.Abort()
			return
		}
		if err := authorizer(c.Request.Context(), clientID, actorID); err != nil {
			if errors.Is(err, clients.ErrNotOwner) {
				httpx.RespondError(c, http.StatusForbidden, "not_owner", "not the client owner", nil)
			} else {
				httpx.RespondError(c, http.StatusNotFound, "client_not_found", "client not found", nil)
			}
			c.Abort()
			return
		}
		c.Set(ctxkeys.ClientIDKey, clientID.String())
		c.Next()
	}
}

func RegisterRoutes(r *gin.Engine, handler *Handler, clientsRepo *clients.Repository, cfg *config.Config, rl *middleware.RateLimiter) {
	m2m := r.Group("/api/v1/m2m/rbac")
	m2m.Use(middleware.RequireClientCredentials(clientsRepo, rl))
	m2m.Use(
		rl.RateLimit("rl:rbac:client", cfg.RBACRateLimitPerMinute, time.Minute, middleware.ExtractClientID()),
	)
	{
		// Permissions CRUD
		m2m.POST("/permissions", handler.CreatePermission)
		m2m.GET("/permissions", handler.ListPermissions)
		m2m.GET("/permissions/:id", handler.GetPermission)
		m2m.PUT("/permissions/:id", handler.UpdatePermission)
		m2m.DELETE("/permissions/:id", handler.DeletePermission)

		// Permission Groups CRUD
		m2m.POST("/groups", handler.CreateGroup)
		m2m.GET("/groups", handler.ListGroups)
		m2m.GET("/groups/:id", handler.GetGroup)
		m2m.PUT("/groups/:id", handler.UpdateGroup)
		m2m.DELETE("/groups/:id", handler.DeleteGroup)

		// User Assignments
		m2m.POST("/users/assign", handler.AssignUserGroup)
		m2m.POST("/users/unassign", handler.UnassignUserGroup)
		m2m.GET("/users/permissions", handler.GetUserPermissions)
	}
}

// RegisterConsoleRoutes exposes owner-authenticated RBAC endpoints for the Console UI.
func RegisterConsoleRoutes(r *gin.Engine, handler *Handler, authorizer ClientManagerAuthorizer, authMiddleware, rlUser, rlIP gin.HandlerFunc) {
	console := r.Group("/clients/:id/rbac")
	console.Use(authMiddleware, rlUser, rlIP, requireClientManager(authorizer))
	{
		console.POST("/permissions", handler.CreatePermission)
		console.GET("/permissions", handler.ListPermissions)
		console.GET("/permissions/:itemId", handler.GetPermission)
		console.PUT("/permissions/:itemId", handler.UpdatePermission)
		console.DELETE("/permissions/:itemId", handler.DeletePermission)

		console.POST("/groups", handler.CreateGroup)
		console.GET("/groups", handler.ListGroups)
		console.GET("/groups/:itemId", handler.GetGroup)
		console.PUT("/groups/:itemId", handler.UpdateGroup)
		console.DELETE("/groups/:itemId", handler.DeleteGroup)

		console.POST("/users/assign", handler.AssignUserGroup)
		console.POST("/users/unassign", handler.UnassignUserGroup)
		console.GET("/users/permissions", handler.GetUserPermissions)
	}
}
