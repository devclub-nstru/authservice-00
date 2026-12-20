package clients

import (
	"github.com/gin-gonic/gin"
)

func RegisterRoutes(r *gin.Engine, handler *Handler, authMiddleware, rlUser, rlIP gin.HandlerFunc) {
	group := r.Group("/clients")
	group.Use(authMiddleware)
	group.Use(rlUser, rlIP)

	group.POST("", handler.CreateClient)
	group.GET("", handler.ListClients)
	group.GET("/:id", handler.GetClient)
	group.PATCH("/:id", handler.UpdateClient)
	group.POST("/:id/rotate-secret", handler.RotateSecret)
	group.DELETE("/:id", handler.DeleteClient)

	group.GET("/:id/users", handler.ListMembers)
	group.POST("/:id/members", handler.AddMember)
	group.DELETE("/:id/members/:userId", handler.RemoveMember)
	group.GET("/:id/invites", handler.ListInvites)
	group.DELETE("/:id/invites/:inviteId", handler.RemoveInvite)
}
