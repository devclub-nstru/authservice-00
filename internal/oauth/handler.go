package oauth

import (
	"crypto/subtle"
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

const oauthStateCookieName = "kael_oauth_state"

type Handler struct {
	svc      *Service
	auth     *auth.Service
	sessions *sessions.Service
	cfg      *config.Config
	audit    *audit.Service
}

func NewHandler(svc *Service, authService *auth.Service, sessionsService *sessions.Service, cfg *config.Config, auditService *audit.Service) *Handler {
	return &Handler{svc: svc, auth: authService, sessions: sessionsService, cfg: cfg, audit: auditService}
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
	keepActive := c.Query("keep_active") == "1" || c.Query("keep_active") == "true"

	authURL, state, err := h.svc.StartAuth(c.Request.Context(), provider, mode, userID, deviceID, ipAddress, userAgent, txID, keepActive)
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "oauth_start_failed", err.Error(), nil)
		return
	}

	h.setOAuthStateCookie(c, state)
	httpx.Respond(c, http.StatusOK, gin.H{"auth_url": authURL})
}

func (h *Handler) setOAuthStateCookie(c *gin.Context, state string) {
	maxAge := int(h.cfg.OAuthStateTTL.Seconds())
	if maxAge <= 0 {
		maxAge = 600
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     oauthStateCookieName,
		Value:    state,
		Path:     "/oauth",
		Domain:   h.cfg.SessionCookieDomain,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.cfg.SessionCookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) clearOAuthStateCookie(c *gin.Context) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     oauthStateCookieName,
		Value:    "",
		Path:     "/oauth",
		Domain:   h.cfg.SessionCookieDomain,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.cfg.SessionCookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) callback(c *gin.Context, provider string) {
	code := c.Query("code")
	state := c.Query("state")
	redirect := true // Always redirect back to frontend

	cookieState, _ := c.Cookie(oauthStateCookieName)
	h.clearOAuthStateCookie(c)

	if code == "" || state == "" {
		h.renderCallback(c, redirect, "missing_code", "missing oauth code", nil)
		return
	}
	if cookieState == "" || subtle.ConstantTimeCompare([]byte(cookieState), []byte(state)) != 1 {
		h.renderCallback(c, redirect, "oauth_state_mismatch", "oauth state mismatch", nil)
		return
	}

	// Resolve any active authenticated browser session so ModeLink binds to the callback caller
	var callbackUserID *uuid.UUID
	callbackDeviceID := sessions.ReadDeviceCookie(c, h.cfg)
	if h.sessions != nil && callbackDeviceID != "" {
		if accessToken := sessions.ReadAccessTokenCookie(c, h.cfg); accessToken != "" {
			if sess, err := h.sessions.ValidateAccess(c.Request.Context(), accessToken, callbackDeviceID); err == nil && sess != nil {
				uid := sess.UserID
				callbackUserID = &uid
			}
		}
		if callbackUserID == nil {
			if refreshToken := sessions.ReadRefreshTokenCookie(c, h.cfg); refreshToken != "" {
				if sess, err := h.sessions.ValidateRefreshSession(c.Request.Context(), refreshToken, callbackDeviceID); err == nil && sess != nil {
					uid := sess.UserID
					callbackUserID = &uid
				}
			}
		}
	}

	result, err := h.svc.HandleCallback(c.Request.Context(), provider, code, state, callbackUserID)
	if err != nil {
		if h.audit != nil {
			h.audit.Record(c.Request.Context(), audit.Event{
				Action:    audit.ActionLoginFailed,
				Status:    audit.StatusFailure,
				IPAddress: c.ClientIP(),
				UserAgent: c.GetHeader("User-Agent"),
				Metadata:  map[string]any{"provider": provider, "reason": err.Error()},
			})
		}
		h.renderCallback(c, redirect, "oauth_failed", err.Error(), nil)
		return
	}
	if result.Mode == ModeLink {
		uid := result.User.ID
		if h.audit != nil {
			h.audit.Record(c.Request.Context(), audit.Event{
				ActorUserID: &uid,
				Action:      "oauth.linked",
				Status:      audit.StatusSuccess,
				IPAddress:   c.ClientIP(),
				UserAgent:   c.GetHeader("User-Agent"),
				Metadata:    map[string]any{"provider": provider},
			})
		}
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

	// Prefer the callback browser's own device ID to prevent device-ID fixation across browsers.
	effectiveDeviceID := callbackDeviceID
	if effectiveDeviceID == "" {
		effectiveDeviceID = result.DeviceID
	}

	loginResult, err := h.auth.CompleteLogin(c.Request.Context(), result.User, effectiveDeviceID, result.IPAddress, result.UserAgent)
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

	hasExistingActive := false
	if result.KeepActive && h.sessions != nil && loginResult.DeviceID != "" {
		if accessToken := sessions.ReadAccessTokenCookie(c, h.cfg); accessToken != "" {
			if _, err := h.sessions.ValidateAccess(c.Request.Context(), accessToken, loginResult.DeviceID); err == nil {
				hasExistingActive = true
			}
		}
		if !hasExistingActive {
			if refreshToken := sessions.ReadRefreshTokenCookie(c, h.cfg); refreshToken != "" {
				if _, err := h.sessions.ValidateRefreshSession(c.Request.Context(), refreshToken, loginResult.DeviceID); err == nil {
					hasExistingActive = true
				}
			}
		}
	}

	if loginResult.Tokens != nil {
		auth.SetDeviceCookie(c, h.cfg, loginResult.DeviceID)
		if h.sessions != nil && loginResult.User != nil && loginResult.SessionID != uuid.Nil {
			var entries []sessions.AccountJarEntry
			if raw := sessions.ReadAccountsJarCookie(c, h.cfg); raw != "" {
				if parsed, err := sessions.ParseAccountsJar(h.sessions.KeyRing(), raw, loginResult.DeviceID); err == nil {
					entries = parsed
				}
			}
			entries = sessions.UpsertJarEntry(entries, sessions.AccountJarEntry{
				UserID:     loginResult.User.ID.String(),
				SessionID:  loginResult.SessionID.String(),
				Email:      loginResult.User.Email,
				Name:       loginResult.User.Name,
				AvatarURL:  loginResult.User.AvatarURL,
				AuthMethod: provider,
			})
			if token, err := sessions.SignAccountsJar(h.sessions.KeyRing(), loginResult.DeviceID, entries, h.cfg.AccountsCookieTTL); err == nil {
				sessions.SetAccountsJarCookie(c, h.cfg, token)
			}
		}
		if !(result.KeepActive && hasExistingActive) {
			auth.SetAuthCookies(c, h.cfg, loginResult.Tokens, loginResult.DeviceID)
		}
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
	// and no MFA step is required, complete via /oidc/choose?tx=...&select=<uid>
	// so Account C is selected for the OIDC app without changing Kael's active dashboard account.
	if result.TransactionID != "" && !loginResult.MFARequired && redirect {
		chooseURL := h.cfg.FrontendBaseURL + "/oidc/choose?tx=" + url.QueryEscape(result.TransactionID) + "&select=" + url.QueryEscape(uid.String())
		c.Redirect(http.StatusFound, chooseURL)
		return
	}

	payload := gin.H{
		"mfa_required": loginResult.MFARequired,
		"mfa_token":    loginResult.MFAToken,
		"mfa_methods":  loginResult.MFAMethods,
		"tx":           result.TransactionID,
		"keep_active":  result.KeepActive,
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
				// Deliver mfa_token via URL fragment so it is never sent to servers or logged in proxy access logs.
				callbackURL.Fragment = "mfa_token=" + url.QueryEscape(v)
			}
			if methods, ok := data["mfa_methods"].([]string); ok && len(methods) > 0 {
				query.Set("mfa_methods", strings.Join(methods, ","))
			}
			if v, ok := data["tx"].(string); ok && v != "" {
				query.Set("tx", v)
			}
			if v, ok := data["keep_active"].(bool); ok && v {
				query.Set("keep_active", "1")
			}
		}
	}
	callbackURL.RawQuery = query.Encode()
	c.Redirect(http.StatusFound, callbackURL.String())
}
