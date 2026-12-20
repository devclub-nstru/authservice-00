package oauth

import (
	"net/http"
	"net/url"
	"strings"

	"kael/internal/audit"
	"kael/internal/auth"
	"kael/internal/config"
	"kael/internal/ctxkeys"
	"kael/internal/httpx"
	"kael/internal/sessions"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type Handler struct {
	svc   *Service
	auth  *auth.Service
	cfg   *config.Config
	audit *audit.Service
}

func NewHandler(svc *Service, authService *auth.Service, cfg *config.Config, auditService *audit.Service) *Handler {
	return &Handler{svc: svc, auth: authService, cfg: cfg, audit: auditService}
}

// StartGoogle starts Google OAuth flow
// @Summary      Start Google OAuth
// @Description  Get the Google OAuth authorization URL
// @Tags         oauth
// @Produce      json
// @Success      200  {object}  httpx.Response{data=map[string]string}
// @Router       /oauth/google/start [get]
func (h *Handler) StartGoogle(c *gin.Context) {
	h.start(c, "google", ModeLogin, nil)
}

// StartGitHub starts GitHub OAuth flow
// @Summary      Start GitHub OAuth
// @Description  Get the GitHub OAuth authorization URL
// @Tags         oauth
// @Produce      json
// @Success      200  {object}  httpx.Response{data=map[string]string}
// @Router       /oauth/github/start [get]
func (h *Handler) StartGitHub(c *gin.Context) {
	h.start(c, "github", ModeLogin, nil)
}

// LinkGoogle links Google account
// @Summary      Link Google
// @Description  Link Google account to the currently authenticated user
// @Tags         oauth
// @Produce      json
// @Success      200  {object}  httpx.Response{data=map[string]string}
// @Router       /oauth/google/link [post]
func (h *Handler) LinkGoogle(c *gin.Context) {
	h.startLink(c, "google")
}

// LinkGitHub links GitHub account
// @Summary      Link GitHub
// @Description  Link GitHub account to the currently authenticated user
// @Tags         oauth
// @Produce      json
// @Success      200  {object}  httpx.Response{data=map[string]string}
// @Router       /oauth/github/link [post]
func (h *Handler) LinkGitHub(c *gin.Context) {
	h.startLink(c, "github")
}

// CallbackGoogle completes the Google OAuth callback.
// @Summary      Google OAuth callback
// @Description  Complete Google OAuth login or link flow
// @Tags         oauth
// @Produce      json
// @Param        code query string true "OAuth authorization code"
// @Param        state query string true "OAuth state"
// @Param        redirect query bool false "Redirect response to frontend"
// @Success      200  {object}  httpx.Response
// @Failure      400  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /oauth/google/callback [get]
func (h *Handler) CallbackGoogle(c *gin.Context) {
	h.callback(c, "google")
}

// CallbackGitHub completes the GitHub OAuth callback.
// @Summary      GitHub OAuth callback
// @Description  Complete GitHub OAuth login or link flow
// @Tags         oauth
// @Produce      json
// @Param        code query string true "OAuth authorization code"
// @Param        state query string true "OAuth state"
// @Param        redirect query bool false "Redirect response to frontend"
// @Success      200  {object}  httpx.Response
// @Failure      400  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /oauth/github/callback [get]
func (h *Handler) CallbackGitHub(c *gin.Context) {
	h.callback(c, "github")
}

func (h *Handler) startLink(c *gin.Context, provider string) {
	userIDValue, exists := c.Get(ctxkeys.UserIDKey)
	if !exists {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}
	userID, err := uuid.Parse(userIDValue.(string))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_user", "invalid user", nil)
		return
	}

	h.start(c, provider, ModeLink, &userID)
}

func (h *Handler) start(c *gin.Context, provider string, mode string, userID *uuid.UUID) {
	deviceID := sessions.ReadDeviceCookie(c, h.cfg)
	ipAddress := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")
	txID := c.Query("tx")

	url, err := h.svc.StartAuth(c.Request.Context(), provider, mode, userID, deviceID, ipAddress, userAgent, txID)
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "oauth_start_failed", err.Error(), nil)
		return
	}

	httpx.Respond(c, http.StatusOK, gin.H{"auth_url": url})
}

func (h *Handler) callback(c *gin.Context, provider string) {
	code := c.Query("code")
	state := c.Query("state")
	redirect := true // Always redirect back to frontend

	if code == "" || state == "" {
		h.renderCallback(c, redirect, "missing_code", "missing oauth code", nil)
		return
	}

	result, err := h.svc.HandleCallback(c.Request.Context(), provider, code, state)
	if err != nil {
		h.audit.Record(c.Request.Context(), audit.Event{
			Action:    audit.ActionLoginFailed,
			Status:    audit.StatusFailure,
			IPAddress: c.ClientIP(),
			UserAgent: c.GetHeader("User-Agent"),
			Metadata:  map[string]any{"provider": provider, "reason": err.Error()},
		})
		h.renderCallback(c, redirect, "oauth_failed", err.Error(), nil)
		return
	}
	if result.Mode == ModeLink {
		uid := result.User.ID
		h.audit.Record(c.Request.Context(), audit.Event{
			ActorUserID: &uid,
			Action:      "oauth.linked",
			Status:      audit.StatusSuccess,
			IPAddress:   c.ClientIP(),
			UserAgent:   c.GetHeader("User-Agent"),
			Metadata:    map[string]any{"provider": provider},
		})
		payload := gin.H{
			"linked":   true,
			"provider": provider,
		}
		if redirect {
			h.renderCallback(c, redirect, "", "", payload)
			return
		}
		httpx.Respond(c, http.StatusOK, payload)
		return
	}

	loginResult, err := h.auth.CompleteLogin(c.Request.Context(), result.User, result.DeviceID, result.IPAddress, result.UserAgent)
	if err != nil {
		uid := result.User.ID
		h.audit.Record(c.Request.Context(), audit.Event{
			ActorUserID: &uid,
			Action:      audit.ActionLoginFailed,
			Status:      audit.StatusFailure,
			IPAddress:   c.ClientIP(),
			UserAgent:   c.GetHeader("User-Agent"),
			Metadata:    map[string]any{"provider": provider, "reason": err.Error()},
		})
		h.renderCallback(c, redirect, "login_failed", err.Error(), nil)
		return
	}

	if loginResult.Tokens != nil {
		auth.SetAuthCookies(c, h.cfg, loginResult.Tokens, loginResult.DeviceID)
	} else if loginResult.DeviceID != "" {
		auth.SetDeviceCookie(c, h.cfg, loginResult.DeviceID)
	}

	uid := result.User.ID
	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &uid,
		Action:      audit.ActionLoginSuccess,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"provider": provider, "mfa_required": loginResult.MFARequired},
	})

	// If this social login was initiated as part of an OIDC authorization transaction
	// and no MFA step is required, resume /oidc/authorize directly.
	if result.TransactionID != "" && !loginResult.MFARequired && redirect {
		resumeURL := h.cfg.APIBaseURL + "/oidc/authorize?tx=" + url.QueryEscape(result.TransactionID)
		c.Redirect(http.StatusFound, resumeURL)
		return
	}

	payload := gin.H{
		"mfa_required": loginResult.MFARequired,
		"mfa_token":    loginResult.MFAToken,
		"mfa_methods":  loginResult.MFAMethods,
		"tx":           result.TransactionID,
	}

	if redirect {
		h.renderCallback(c, redirect, "", "", payload)
		return
	}

	httpx.Respond(c, http.StatusOK, payload)
}

func (h *Handler) renderCallback(c *gin.Context, redirect bool, errCode string, errMessage string, data map[string]any) {
	if !redirect {
		if errCode != "" {
			httpx.RespondError(c, http.StatusBadRequest, errCode, errMessage, nil)
			return
		}
		httpx.Respond(c, http.StatusOK, data)
		return
	}

	var callbackURL *url.URL
	if errCode != "" {
		callbackURL, _ = url.Parse(h.cfg.FrontendBaseURL + "/login")
	} else if mfaReq, ok := data["mfa_required"].(bool); ok && mfaReq {
		callbackURL, _ = url.Parse(h.cfg.FrontendBaseURL + "/mfa-verify")
	} else {
		callbackURL, _ = url.Parse(h.cfg.FrontendBaseURL + "/")
	}
	query := callbackURL.Query()
	if errCode != "" {
		query.Set("status", "error")
		query.Set("code", errCode)
		query.Set("message", errMessage)
	} else {
		query.Set("status", "ok")
		if data != nil {
			if v, ok := data["linked"].(bool); ok && v {
				query.Set("linked", "true")
			}
			if v, ok := data["mfa_required"].(bool); ok && v {
				query.Set("mfa_required", "true")
			}
			if v, ok := data["mfa_token"].(string); ok && v != "" {
				query.Set("mfa_token", v)
			}
			if methods, ok := data["mfa_methods"].([]string); ok && len(methods) > 0 {
				query.Set("mfa_methods", strings.Join(methods, ","))
			}
			if v, ok := data["tx"].(string); ok && v != "" {
				query.Set("tx", v)
			}
		}
	}
	callbackURL.RawQuery = query.Encode()
	c.Redirect(http.StatusFound, callbackURL.String())
}
