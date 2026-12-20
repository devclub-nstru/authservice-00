package clients

import (
	"net/http"

	"kael/internal/audit"
	"kael/internal/ctxkeys"
	"kael/internal/httpx"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type Handler struct {
	service *Service
	audit   *audit.Service
}

func NewHandler(service *Service, auditService *audit.Service) *Handler {
	return &Handler{service: service, audit: auditService}
}

// CreateClient creates a new client application
// @Summary      Create client
// @Description  Register a new OAuth client application
// @Tags         clients
// @Accept       json
// @Produce      json
// @Param        request body CreateClientRequest true "Client creation payload"
// @Success      201 {object} httpx.Response{data=CreateClientResponse}
// @Failure      400 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /clients [post]
func (h *Handler) CreateClient(c *gin.Context) {
	var req CreateClientRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	ownerID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	client, secret, uris, postLogoutURIs, origins, domains, err := h.service.Create(c.Request.Context(), ownerID, req)
	if err != nil {
		h.handleError(c, err)
		return
	}

	cid := client.ID
	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &ownerID,
		ClientID:    &cid,
		Action:      audit.ActionClientCreated,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"name": client.Name, "access_mode": client.AccessMode},
	})

	httpx.Respond(c, http.StatusCreated, CreateClientResponse{
		Client:       mapClientResponse(client, uris, postLogoutURIs, origins, domains),
		ClientSecret: secret,
	})
}

// ListClients lists all clients owned by the authenticated user
// @Summary      List clients
// @Description  List all OAuth clients owned by the current user
// @Tags         clients
// @Produce      json
// @Success      200 {object} httpx.Response{data=[]ClientResponse}
// @Router       /clients [get]
func (h *Handler) ListClients(c *gin.Context) {
	ownerID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	clients, err := h.service.List(c.Request.Context(), ownerID)
	if err != nil {
		httpx.RespondError(c, http.StatusInternalServerError, "list_failed", "failed to list clients", nil)
		return
	}

	result := make([]ClientResponse, 0, len(clients))
	for _, cl := range clients {
		result = append(result, mapClientResponse(&cl, nil, nil, nil, nil))
	}
	httpx.Respond(c, http.StatusOK, result)
}

// GetClient returns a single client by ID
// @Summary      Get client
// @Description  Get details of a specific OAuth client
// @Tags         clients
// @Produce      json
// @Param        id path string true "Client UUID"
// @Success      200 {object} httpx.Response{data=ClientResponse}
// @Failure      404 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /clients/{id} [get]
func (h *Handler) GetClient(c *gin.Context) {
	ownerID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid client id", nil)
		return
	}

	client, uris, postLogoutURIs, origins, domains, err := h.service.Get(c.Request.Context(), id, ownerID)
	if err != nil {
		h.handleError(c, err)
		return
	}

	httpx.Respond(c, http.StatusOK, mapClientResponse(client, uris, postLogoutURIs, origins, domains))
}

// UpdateClient updates client metadata
// @Summary      Update client
// @Description  Update name, avatar, or redirect URIs of a client
// @Tags         clients
// @Accept       json
// @Produce      json
// @Param        id path string true "Client UUID"
// @Param        request body UpdateClientRequest true "Update payload"
// @Success      200 {object} httpx.Response{data=map[string]bool}
// @Failure      400 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /clients/{id} [patch]
func (h *Handler) UpdateClient(c *gin.Context) {
	ownerID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid client id", nil)
		return
	}

	var req UpdateClientRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	if err := h.service.Update(c.Request.Context(), id, ownerID, req); err != nil {
		h.handleError(c, err)
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &ownerID,
		ClientID:    &id,
		Action:      audit.ActionClientUpdated,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
	})

	httpx.Respond(c, http.StatusOK, gin.H{"updated": true})
}

// RotateSecret generates a new client secret
// @Summary      Rotate client secret
// @Description  Generate a new client secret (old secret becomes invalid)
// @Tags         clients
// @Produce      json
// @Param        id path string true "Client UUID"
// @Success      200 {object} httpx.Response{data=RotateSecretResponse}
// @Failure      404 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /clients/{id}/rotate-secret [post]
func (h *Handler) RotateSecret(c *gin.Context) {
	ownerID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid client id", nil)
		return
	}

	secret, err := h.service.RotateSecret(c.Request.Context(), id, ownerID)
	if err != nil {
		h.handleError(c, err)
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &ownerID,
		ClientID:    &id,
		Action:      audit.ActionClientSecretRotated,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
	})

	httpx.Respond(c, http.StatusOK, RotateSecretResponse{ClientSecret: secret})
}

// DeleteClient deletes a client application
// @Summary      Delete client
// @Description  Permanently delete a client and all associated data
// @Tags         clients
// @Produce      json
// @Param        id path string true "Client UUID"
// @Success      200 {object} httpx.Response{data=map[string]bool}
// @Failure      404 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /clients/{id} [delete]
func (h *Handler) DeleteClient(c *gin.Context) {
	ownerID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid client id", nil)
		return
	}

	if err := h.service.Delete(c.Request.Context(), id, ownerID); err != nil {
		h.handleError(c, err)
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &ownerID,
		Action:      audit.ActionClientDeleted,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"deleted_client_id": id.String()},
	})

	httpx.Respond(c, http.StatusOK, gin.H{"deleted": true})
}

// ListMembers lists all users of a client
// @Summary      List users
// @Description  List all users who are members of a client
// @Tags         clients
// @Produce      json
// @Param        id path string true "Client UUID"
// @Success      200 {object} httpx.Response{data=[]MemberProfile}
// @Router       /clients/{id}/users [get]
func (h *Handler) ListMembers(c *gin.Context) {
	ownerID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid client id", nil)
		return
	}

	members, err := h.service.ListMembers(c.Request.Context(), id, ownerID)
	if err != nil {
		h.handleError(c, err)
		return
	}

	if members == nil {
		members = []MemberProfile{}
	}
	httpx.Respond(c, http.StatusOK, members)
}

// AddMember adds an existing user or pre-authorizes an email for a client
// @Summary      Add member or pre-authorize email
// @Description  Grant a user access to a client by email (active if account exists, pending invite otherwise)
// @Tags         clients
// @Accept       json
// @Produce      json
// @Param        id path string true "Client UUID"
// @Param        request body AddMemberRequest true "Member email and optional role"
// @Success      201 {object} httpx.Response{data=AddMemberResponse}
// @Failure      400 {object} httpx.Response{error=httpx.ErrorResponse}
// @Failure      409 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /clients/{id}/members [post]
func (h *Handler) AddMember(c *gin.Context) {
	ownerID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid client id", nil)
		return
	}

	var req AddMemberRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	resp, err := h.service.AddMember(c.Request.Context(), id, ownerID, req.Email, req.Role)
	if err != nil {
		h.handleError(c, err)
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &ownerID,
		ClientID:    &id,
		Action:      audit.ActionClientMemberAdded,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"email": req.Email, "status": resp.Status},
	})

	httpx.Respond(c, http.StatusCreated, resp)
}

// ListInvites lists pending pre-authorized emails for a client
// @Summary      List pending invites
// @Description  List pre-authorized emails awaiting user signup for a client
// @Tags         clients
// @Produce      json
// @Param        id path string true "Client UUID"
// @Success      200 {object} httpx.Response{data=[]PendingInvite}
// @Router       /clients/{id}/invites [get]
func (h *Handler) ListInvites(c *gin.Context) {
	ownerID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid client id", nil)
		return
	}

	invites, err := h.service.ListInvites(c.Request.Context(), id, ownerID)
	if err != nil {
		h.handleError(c, err)
		return
	}
	if invites == nil {
		invites = []PendingInvite{}
	}
	httpx.Respond(c, http.StatusOK, invites)
}

// RemoveInvite revokes a pending pre-authorized email invite
// @Summary      Remove pending invite
// @Description  Revoke a pre-authorized email from a client
// @Tags         clients
// @Produce      json
// @Param        id path string true "Client UUID"
// @Param        inviteId path string true "Invite UUID"
// @Success      200 {object} httpx.Response{data=map[string]bool}
// @Failure      404 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /clients/{id}/invites/{inviteId} [delete]
func (h *Handler) RemoveInvite(c *gin.Context) {
	ownerID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid client id", nil)
		return
	}

	inviteID, err := uuid.Parse(c.Param("inviteId"))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid invite id", nil)
		return
	}

	if err := h.service.RemoveInvite(c.Request.Context(), id, ownerID, inviteID); err != nil {
		h.handleError(c, err)
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &ownerID,
		ClientID:    &id,
		Action:      audit.ActionClientInviteRemoved,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"invite_id": inviteID.String()},
	})

	httpx.Respond(c, http.StatusOK, gin.H{"removed": true})
}

// RemoveMember removes a user from a client
// @Summary      Remove member
// @Description  Revoke a user's membership from a client
// @Tags         clients
// @Produce      json
// @Param        id path string true "Client UUID"
// @Param        userId path string true "User UUID"
// @Success      200 {object} httpx.Response{data=map[string]bool}
// @Failure      404 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /clients/{id}/members/{userId} [delete]
func (h *Handler) RemoveMember(c *gin.Context) {
	ownerID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid client id", nil)
		return
	}

	userID, err := uuid.Parse(c.Param("userId"))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid user id", nil)
		return
	}

	if err := h.service.RemoveMember(c.Request.Context(), id, ownerID, userID); err != nil {
		h.handleError(c, err)
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &ownerID,
		ClientID:    &id,
		Action:      audit.ActionClientMemberRemoved,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"target_user_id": userID.String()},
	})

	httpx.Respond(c, http.StatusOK, gin.H{"removed": true})
}

func getUserID(c *gin.Context) (uuid.UUID, error) {
	val, ok := c.Get(ctxkeys.UserIDKey)
	if !ok {
		return uuid.Nil, http.ErrNoCookie
	}
	return uuid.Parse(val.(string))
}

func (h *Handler) handleError(c *gin.Context, err error) {
	switch err {
	case ErrClientNotFound:
		httpx.RespondError(c, http.StatusNotFound, "client_not_found", err.Error(), nil)
	case ErrNotOwner:
		httpx.RespondError(c, http.StatusForbidden, "not_owner", err.Error(), nil)
	case ErrNoRedirectURIs:
		httpx.RespondError(c, http.StatusBadRequest, "no_redirect_uris", err.Error(), nil)
	case ErrUserNotFound:
		httpx.RespondError(c, http.StatusNotFound, "user_not_found", err.Error(), nil)
	case ErrAlreadyMember:
		httpx.RespondError(c, http.StatusConflict, "already_member", err.Error(), nil)
	case ErrInviteNotFound:
		httpx.RespondError(c, http.StatusNotFound, "invite_not_found", err.Error(), nil)
	case ErrInvalidAccessMode:
		httpx.RespondError(c, http.StatusBadRequest, "invalid_access_mode", err.Error(), nil)
	default:
		httpx.RespondError(c, http.StatusBadRequest, "client_error", err.Error(), nil)
	}
}

func mapClientResponse(client *Client, uris []string, postLogoutURIs []string, origins []string, domains []string) ClientResponse {
	if uris == nil {
		uris = []string{}
	}
	if postLogoutURIs == nil {
		postLogoutURIs = []string{}
	}
	if origins == nil {
		origins = []string{}
	}
	if domains == nil {
		domains = []string{}
	}
	accessMode := client.AccessMode
	if accessMode == "" {
		accessMode = AccessModeOpen
	}
	return ClientResponse{
		ID:                     client.ID.String(),
		ClientID:               client.ClientID,
		Name:                   client.Name,
		AvatarURL:              client.AvatarURL,
		AccessMode:             accessMode,
		RedirectURIs:           uris,
		PostLogoutRedirectURIs: postLogoutURIs,
		AllowedOrigins:         origins,
		AllowedDomains:         domains,
		FrontChannelLogoutURI:  client.FrontChannelLogoutURI,
		BackChannelLogoutURI:   client.BackChannelLogoutURI,
		CreatedAt:              client.CreatedAt,
		UpdatedAt:              client.UpdatedAt,
	}
}
