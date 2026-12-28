package mfa

import (
	"errors"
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

type TOTPVerifyRequest struct {
	Code string `json:"code" binding:"required"`
}

type EmailVerifyRequest struct {
	Code string `json:"code" binding:"required"`
}

type DisableFactorRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

func NewHandler(service *Service, auditService *audit.Service) *Handler {
	return &Handler{service: service, audit: auditService}
}

// EnableTOTP generates a new TOTP secret
// @Summary      Enable TOTP
// @Description  Generate a new TOTP secret and return the secret and otpauth URL for QR code
// @Tags         mfa
// @Produce      json
// @Success      200  {object}  httpx.Response{data=map[string]string}
// @Failure      401  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /mfa/totp/enable [post]
func (h *Handler) EnableTOTP(c *gin.Context) {
	userID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	secret, url, err := h.service.StartTOTPSetup(c.Request.Context(), userID)
	if err != nil {
		switch {
		case errors.Is(err, ErrTOTPUnavailable):
			httpx.RespondError(c, http.StatusBadRequest, "totp_unavailable", err.Error(), nil)
		case errors.Is(err, ErrAlreadyEnabled):
			httpx.RespondError(c, http.StatusConflict, "totp_already_enabled", "disable existing totp before re-enrolling", nil)
		default:
			httpx.RespondError(c, http.StatusInternalServerError, "totp_setup_failed", "failed to start totp setup", nil)
		}
		return
	}

	httpx.Respond(c, http.StatusOK, gin.H{
		"secret":      secret,
		"otpauth_url": url,
	})
}

// VerifyTOTP verifies and enables TOTP MFA
// @Summary      Verify TOTP
// @Description  Verify the first TOTP code to enable TOTP MFA for the user
// @Tags         mfa
// @Accept       json
// @Produce      json
// @Param        request body TOTPVerifyRequest true "TOTP verification payload"
// @Success      200  {object}  httpx.Response{data=map[string]bool}
// @Failure      400  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /mfa/totp/verify [post]
func (h *Handler) VerifyTOTP(c *gin.Context) {
	userID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	var req TOTPVerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	sessionID := getSessionID(c)
	if err := h.service.ConfirmTOTPSetup(c.Request.Context(), userID, req.Code, sessionID); err != nil {
		switch {
		case errors.Is(err, ErrTOTPUnavailable):
			httpx.RespondError(c, http.StatusBadRequest, "totp_unavailable", err.Error(), nil)
		case errors.Is(err, ErrNotConfigured):
			httpx.RespondError(c, http.StatusBadRequest, "totp_missing", "totp not configured", nil)
		case errors.Is(err, ErrInvalidCode):
			httpx.RespondError(c, http.StatusBadRequest, "totp_invalid", "invalid code", nil)
		default:
			httpx.RespondError(c, http.StatusInternalServerError, "totp_enable_failed", "failed to enable totp", nil)
		}
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &userID,
		Action:      audit.ActionMFAEnabled,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"factor": "totp"},
	})

	httpx.Respond(c, http.StatusOK, gin.H{"enabled": true})
}

// DisableTOTP disables TOTP MFA
// @Summary      Disable TOTP
// @Description  Disable TOTP MFA for the user
// @Tags         mfa
// @Produce      json
// @Success      200  {object}  httpx.Response{data=map[string]bool}
// @Router       /mfa/totp/disable [post]
func (h *Handler) DisableTOTP(c *gin.Context) {
	userID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	var req DisableFactorRequest
	_ = c.ShouldBindJSON(&req)

	if err := h.service.DisableFactorWithStepUp(c.Request.Context(), userID, "totp", req.Password, req.Code); err != nil {
		if errors.Is(err, ErrStepUpRequired) {
			httpx.RespondError(c, http.StatusForbidden, "step_up_required", err.Error(), nil)
			return
		}
		httpx.RespondError(c, http.StatusInternalServerError, "totp_disable_failed", "failed to disable totp", nil)
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &userID,
		Action:      audit.ActionMFADisabled,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"factor": "totp"},
	})

	httpx.Respond(c, http.StatusOK, gin.H{"disabled": true})
}

// EnableEmail starts email MFA setup by sending an OTP
// @Summary      Enable Email MFA
// @Description  Start enabling Email MFA by sending a verification code
// @Tags         mfa
// @Produce      json
// @Success      200  {object}  httpx.Response{data=map[string]string}
// @Router       /mfa/email/enable [post]
func (h *Handler) EnableEmail(c *gin.Context) {
	userID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	if err := h.service.StartEmailSetup(c.Request.Context(), userID); err != nil {
		if errors.Is(err, ErrServiceUnavailable) {
			httpx.RespondError(c, http.StatusServiceUnavailable, "service_unavailable", "email mfa setup temporarily unavailable", nil)
			return
		}
		httpx.RespondError(c, http.StatusInternalServerError, "email_mfa_setup_failed", "failed to start email mfa setup", nil)
		return
	}

	httpx.Respond(c, http.StatusOK, gin.H{"message": "verification code sent to email"})
}

// VerifyEmail verifies and enables email MFA
// @Summary      Verify Email MFA
// @Description  Verify the email code to enable Email MFA for the user
// @Tags         mfa
// @Accept       json
// @Produce      json
// @Param        request body EmailVerifyRequest true "Email verification payload"
// @Success      200  {object}  httpx.Response{data=map[string]bool}
// @Failure      400  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /mfa/email/verify [post]
func (h *Handler) VerifyEmail(c *gin.Context) {
	userID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	var req EmailVerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	sessionID := getSessionID(c)
	if err := h.service.ConfirmEmailSetup(c.Request.Context(), userID, req.Code, sessionID); err != nil {
		switch {
		case errors.Is(err, ErrServiceUnavailable):
			httpx.RespondError(c, http.StatusServiceUnavailable, "service_unavailable", "email mfa verification temporarily unavailable", nil)
		case errors.Is(err, ErrSetupExpired):
			httpx.RespondError(c, http.StatusBadRequest, "email_mfa_expired", err.Error(), nil)
		case errors.Is(err, ErrTooManyAttempts), errors.Is(err, ErrInvalidCode):
			httpx.RespondError(c, http.StatusBadRequest, "email_mfa_invalid", err.Error(), nil)
		default:
			httpx.RespondError(c, http.StatusInternalServerError, "email_mfa_enable_failed", "failed to enable email mfa", nil)
		}
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &userID,
		Action:      audit.ActionMFAEnabled,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"factor": "email"},
	})

	httpx.Respond(c, http.StatusOK, gin.H{"enabled": true})
}

// DisableEmail disables email MFA
// @Summary      Disable Email MFA
// @Description  Disable Email MFA for the user
// @Tags         mfa
// @Produce      json
// @Success      200  {object}  httpx.Response{data=map[string]bool}
// @Router       /mfa/email/disable [post]
func (h *Handler) DisableEmail(c *gin.Context) {
	userID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	var req DisableFactorRequest
	_ = c.ShouldBindJSON(&req)

	if err := h.service.DisableFactorWithStepUp(c.Request.Context(), userID, "email", req.Password, req.Code); err != nil {
		if errors.Is(err, ErrStepUpRequired) {
			httpx.RespondError(c, http.StatusForbidden, "step_up_required", err.Error(), nil)
			return
		}
		httpx.RespondError(c, http.StatusInternalServerError, "email_mfa_disable_failed", "failed to disable email mfa", nil)
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &userID,
		Action:      audit.ActionMFADisabled,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"factor": "email"},
	})

	httpx.Respond(c, http.StatusOK, gin.H{"disabled": true})
}

func getUserID(c *gin.Context) (uuid.UUID, error) {
	val, ok := c.Get(ctxkeys.UserIDKey)
	if !ok {
		return uuid.Nil, http.ErrNoCookie
	}
	return uuid.Parse(val.(string))
}

func getSessionID(c *gin.Context) uuid.UUID {
	val, ok := c.Get(ctxkeys.SessionIDKey)
	if !ok {
		return uuid.Nil
	}
	id, err := uuid.Parse(val.(string))
	if err != nil {
		return uuid.Nil
	}
	return id
}
