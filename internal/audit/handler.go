package audit

import (
	"net/http"
	"strconv"

	"kael/internal/ctxkeys"
	"kael/internal/httpx"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

// ListMyLogs returns the authenticated user's recent security audit events
// @Summary      List my audit logs
// @Description  Retrieve paginated security audit events for the currently authenticated user
// @Tags         audit
// @Produce      json
// @Param        limit query int false "Page size (default 50, max 200)"
// @Param        offset query int false "Pagination offset (default 0)"
// @Success      200 {object} httpx.Response{data=[]AuditLog}
// @Failure      401 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /audit-logs/me [get]
func (h *Handler) ListMyLogs(c *gin.Context) {
	userID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))

	logs, err := h.service.ListMyLogs(c.Request.Context(), userID, limit, offset)
	if err != nil {
		httpx.RespondError(c, http.StatusInternalServerError, "audit_list_failed", "failed to fetch audit logs", nil)
		return
	}
	if logs == nil {
		logs = []AuditLog{}
	}
	httpx.Respond(c, http.StatusOK, logs)
}

// ListClientLogs returns recent security audit events for a client owned by the authenticated user
// @Summary      List client audit logs
// @Description  Retrieve paginated security audit events for an OAuth client owned by the current user
// @Tags         audit
// @Produce      json
// @Param        id path string true "Client UUID"
// @Param        limit query int false "Page size (default 50, max 200)"
// @Param        offset query int false "Pagination offset (default 0)"
// @Success      200 {object} httpx.Response{data=[]AuditLog}
// @Failure      401 {object} httpx.Response{error=httpx.ErrorResponse}
// @Failure      403 {object} httpx.Response{error=httpx.ErrorResponse}
// @Failure      404 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /clients/{id}/audit-logs [get]
func (h *Handler) ListClientLogs(c *gin.Context) {
	ownerID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	clientID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid client id", nil)
		return
	}

	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))

	logs, err := h.service.ListClientLogs(c.Request.Context(), clientID, ownerID, limit, offset)
	if err != nil {
		switch err {
		case ErrClientNotFound:
			httpx.RespondError(c, http.StatusNotFound, "client_not_found", err.Error(), nil)
		case ErrNotOwner:
			httpx.RespondError(c, http.StatusForbidden, "not_owner", err.Error(), nil)
		default:
			httpx.RespondError(c, http.StatusInternalServerError, "audit_list_failed", "failed to fetch audit logs", nil)
		}
		return
	}
	if logs == nil {
		logs = []AuditLog{}
	}
	httpx.Respond(c, http.StatusOK, logs)
}

func getUserID(c *gin.Context) (uuid.UUID, error) {
	val, ok := c.Get(ctxkeys.UserIDKey)
	if !ok {
		return uuid.Nil, http.ErrNoCookie
	}
	return uuid.Parse(val.(string))
}
