package oidc

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"kael/internal/audit"
	"kael/internal/config"
	"kael/internal/httpx"
	"kael/internal/middleware"
	"kael/internal/sessions"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const oidcTxCookieName = "kael_oidc_tx"

type Handler struct {
	service         *Service
	cfg             *config.Config
	sessionsService *sessions.Service
	audit           *audit.Service
	rl              *middleware.RateLimiter
}

func NewHandler(service *Service, cfg *config.Config, sessionsService *sessions.Service, auditService *audit.Service, rl *middleware.RateLimiter) *Handler {
	return &Handler{
		service:         service,
		cfg:             cfg,
		sessionsService: sessionsService,
		audit:           auditService,
		rl:              rl,
	}
}

// Authorize handles the OIDC authorization endpoint
// @Summary      OIDC Authorize
// @Description  Start or resume the OIDC Authorization Code flow.
// @Tags         oidc
// @Param        tx query string false "Authorization transaction ID"
// @Param        client_id query string false "Client ID"
// @Param        redirect_uri query string false "Redirect URI"
// @Param        response_type query string false "Response type (must be 'code')"
// @Param        scope query string false "Requested scopes"
// @Param        state query string false "CSRF state parameter"
// @Param        nonce query string false "Nonce for ID token"
// @Param        code_challenge query string false "PKCE code challenge"
// @Param        code_challenge_method query string false "PKCE method (S256)"
// @Success      302 "Redirect to client or frontend consent/login page"
// @Failure      400 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /oidc/authorize [get]
func (h *Handler) Authorize(c *gin.Context) {
	txID := c.Query("tx")
	clientID := c.Query("client_id")
	redirectURI := c.Query("redirect_uri")
	responseType := c.Query("response_type")

	if txID == "" && (clientID == "" || redirectURI == "" || responseType == "") {
		h.redirectFrontendError(c, "invalid_request", "client_id, redirect_uri, and response_type are required")
		return
	}

	params := AuthorizeParams{
		TransactionID:       txID,
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		ResponseType:        responseType,
		Scope:               c.Query("scope"),
		State:               c.Query("state"),
		Nonce:               c.Query("nonce"),
		CodeChallenge:       c.Query("code_challenge"),
		CodeChallengeMethod: c.Query("code_challenge_method"),
	}

	userID, sessionID, sessionErr := h.resolveSession(c)
	if sessionErr == ErrMFAPending {
		loginURL := h.cfg.FrontendBaseURL + "/login"
		if txID != "" {
			loginURL += "?tx=" + url.QueryEscape(txID)
		}
		c.Redirect(http.StatusFound, loginURL)
		return
	}

	// For every fresh /oidc/authorize request (no tx yet), if this browser has 1 or more
	// remembered accounts (or an active session), always show the account chooser so
	// "Use another account" is one click away.
	var result *AuthorizeResult
	var err error
	if txID != "" {
		if !h.verifyOIDCTxCookie(c, txID) {
			h.clearOIDCTxCookie(c)
			h.redirectFrontendError(c, "invalid_transaction", "authorization transaction does not match this browser")
			return
		}
		result, err = h.service.Authorize(c.Request.Context(), params, userID, sessionID)
	} else {
		entries, _ := h.readJarHydrated(c)
		if len(entries) > 0 || userID != uuid.Nil {
			result, err = h.service.StartChooserTransaction(c.Request.Context(), params)
		} else {
			result, err = h.service.Authorize(c.Request.Context(), params, uuid.Nil, uuid.Nil)
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, ErrMFAPending):
			loginURL := h.cfg.FrontendBaseURL + "/login"
			if txID != "" {
				loginURL += "?tx=" + url.QueryEscape(txID)
			}
			c.Redirect(http.StatusFound, loginURL)
		case errors.Is(err, ErrInvalidScope):
			h.redirectFrontendError(c, "invalid_scope", err.Error())
		case errors.Is(err, ErrInvalidClient), errors.Is(err, ErrInvalidRedirectURI):
			h.redirectFrontendError(c, "invalid_request", err.Error())
		case errors.Is(err, ErrTransactionConsumed), errors.Is(err, ErrTransactionExpired), errors.Is(err, ErrTransactionInvalid):
			h.redirectFrontendError(c, "invalid_transaction", err.Error())
		default:
			h.redirectFrontendError(c, "authorize_error", err.Error())
		}
		return
	}

	switch result.ActionRequired {
	case "redirect_client":
		h.clearOIDCTxCookie(c)
		redirectURL, err := url.Parse(result.RedirectURI)
		if err != nil {
			h.redirectFrontendError(c, "redirect_error", "invalid redirect URI")
			return
		}

		q := redirectURL.Query()
		q.Set("code", result.Code)
		if result.State != "" {
			q.Set("state", result.State)
		}
		redirectURL.RawQuery = q.Encode()
		c.Redirect(http.StatusFound, redirectURL.String())

	case "redirect_login", "redirect_consent", "redirect_choose":
		if result.TransactionID != "" {
			h.setOIDCTxCookie(c, result.TransactionID)
		}
		c.Redirect(http.StatusFound, result.RedirectURI)

	case "redirect_error":
		h.clearOIDCTxCookie(c)
		if result.Error == "access_denied" {
			var actorPtr *uuid.UUID
			if userID != uuid.Nil {
				actorPtr = &userID
			}
			h.audit.Record(c.Request.Context(), audit.Event{
				ActorUserID: actorPtr,
				Action:      audit.ActionOIDCAccessDenied,
				Status:      audit.StatusFailure,
				IPAddress:   c.ClientIP(),
				UserAgent:   c.GetHeader("User-Agent"),
				Metadata:    map[string]any{"client_id": clientID, "reason": result.ErrorDescription},
			})
		}
		c.Redirect(http.StatusFound, buildErrorRedirectURL(result.RedirectURI, result.Error, result.ErrorDescription, result.State))

	default:
		h.redirectFrontendError(c, "server_error", "unknown authorize state")
	}
}

// GetConsentDetails retrieves application and scope details for a pending consent transaction
// @Summary      Get OIDC Consent Details
// @Description  Fetch client metadata and requested scopes for consent prompt
// @Tags         oidc
// @Produce      json
// @Param        tx query string true "Authorization transaction ID"
// @Success      200 {object} httpx.Response{data=ConsentDetailsResponse}
// @Failure      400 {object} httpx.Response{error=httpx.ErrorResponse}
// @Failure      401 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /oidc/consent/details [get]
func (h *Handler) GetChooserDetails(c *gin.Context) {
	txID := c.Query("tx")
	if txID == "" {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_request", "transaction id required", nil)
		return
	}
	if !h.verifyOIDCTxCookie(c, txID) {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_transaction", "authorization transaction does not match this browser", nil)
		return
	}

	deviceID := sessions.ReadDeviceCookie(c, h.cfg)
	entries, activeSess := h.readJarHydrated(c)

	var activeUID string
	if activeSess != nil {
		activeUID = activeSess.UserID.String()
	}

	items := make([]ChooserAccountItem, 0, len(entries))
	for _, entry := range entries {
		item := ChooserAccountItem{
			UserID:     entry.UserID,
			Email:      entry.Email,
			Name:       entry.Name,
			AvatarURL:  entry.AvatarURL,
			AuthMethod: entry.AuthMethod,
			Status:     "signed_out",
			IsActive:   false,
		}
		uid, err1 := uuid.Parse(entry.UserID)
		sid, err2 := uuid.Parse(entry.SessionID)
		if err1 == nil && err2 == nil && deviceID != "" {
			if _, err := h.sessionsService.ValidateSessionByID(c.Request.Context(), uid, sid, deviceID); err == nil {
				item.Status = "active"
				item.IsActive = (entry.UserID == activeUID)
			}
		}
		items = append(items, item)
	}

	details, err := h.service.GetChooserDetails(c.Request.Context(), txID, items)
	if err != nil {
		h.handleOAuthError(c, err)
		return
	}

	httpx.Respond(c, http.StatusOK, details)
}

func (h *Handler) SubmitChooserSelection(c *gin.Context) {
	var req ChooserSelectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}
	if !h.verifyOIDCTxCookie(c, req.TransactionID) {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_transaction", "authorization transaction does not match this browser", nil)
		return
	}

	targetUID, err := uuid.Parse(req.UserID)
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_user", "invalid user_id", nil)
		return
	}

	deviceID := sessions.ReadDeviceCookie(c, h.cfg)
	entries, activeSess := h.readJarHydrated(c)

	var targetSID uuid.UUID
	for _, entry := range entries {
		if entry.UserID == targetUID.String() {
			if sid, err := uuid.Parse(entry.SessionID); err == nil {
				targetSID = sid
			}
			break
		}
	}
	if targetSID == uuid.Nil && activeSess != nil && activeSess.UserID == targetUID {
		targetSID = activeSess.ID
	}
	if targetSID == uuid.Nil || deviceID == "" {
		httpx.RespondError(c, http.StatusUnauthorized, "session_required", "account is not signed in on this browser", nil)
		return
	}

	if _, err := h.sessionsService.ValidateSessionByID(c.Request.Context(), targetUID, targetSID, deviceID); err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_expired", "that account's session has expired; please sign in again", nil)
		return
	}

	resp, err := h.service.SelectAccountForTransaction(c.Request.Context(), req.TransactionID, targetUID, targetSID)
	if err != nil {
		if err == ErrAccessDenied {
			h.audit.Record(c.Request.Context(), audit.Event{
				ActorUserID: &targetUID,
				Action:      audit.ActionOIDCAccessDenied,
				Status:      audit.StatusFailure,
				IPAddress:   c.ClientIP(),
				UserAgent:   c.GetHeader("User-Agent"),
				Metadata:    map[string]any{"transaction_id": req.TransactionID, "reason": err.Error()},
			})
		}
		h.handleOAuthError(c, err)
		return
	}

	if !strings.HasPrefix(resp.RedirectURL, h.cfg.FrontendBaseURL+"/oidc/consent") {
		h.clearOIDCTxCookie(c)
	}
	httpx.Respond(c, http.StatusOK, resp)
}

func (h *Handler) GetConsentDetails(c *gin.Context) {
	txID := c.Query("tx")
	if txID == "" {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_request", "transaction id required", nil)
		return
	}
	if !h.verifyOIDCTxCookie(c, txID) {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_transaction", "authorization transaction does not match this browser", nil)
		return
	}

	userID, _, err := h.resolveSessionForTransaction(c, txID)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_required", "authentication required", nil)
		return
	}

	details, err := h.service.GetConsentDetails(c.Request.Context(), txID, userID)
	if err != nil {
		h.handleOAuthError(c, err)
		return
	}

	httpx.Respond(c, http.StatusOK, details)
}

// SubmitConsent processes user decision (allow or deny) for an authorization transaction
// @Summary      Submit OIDC Consent
// @Description  Approve or deny requested scopes for a pending authorization transaction
// @Tags         oidc
// @Accept       json
// @Produce      json
// @Param        request body ConsentSubmitRequest true "Consent decision payload"
// @Success      200 {object} httpx.Response{data=ConsentSubmitResponse}
// @Failure      400 {object} httpx.Response{error=httpx.ErrorResponse}
// @Failure      401 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /oidc/consent [post]
func (h *Handler) SubmitConsent(c *gin.Context) {
	var req ConsentSubmitRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}
	if !h.verifyOIDCTxCookie(c, req.TransactionID) {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_transaction", "authorization transaction does not match this browser", nil)
		return
	}

	userID, sessionID, err := h.resolveSessionForTransaction(c, req.TransactionID)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_required", "authentication required", nil)
		return
	}

	resp, err := h.service.SubmitConsent(c.Request.Context(), req, userID, sessionID)
	if err != nil {
		h.handleOAuthError(c, err)
		return
	}

	action := audit.ActionOIDCAppAuthorized
	status := audit.StatusSuccess
	if req.Decision == "deny" {
		action = audit.ActionOIDCAppDenied
		status = audit.StatusFailure
	}
	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &userID,
		Action:      action,
		Status:      status,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"transaction_id": req.TransactionID, "decision": req.Decision},
	})

	h.clearOIDCTxCookie(c)
	httpx.Respond(c, http.StatusOK, resp)
}

// Token handles the OIDC token endpoint
// @Summary      OIDC Token
// @Description  Exchange an authorization code for tokens, or refresh an access token using a refresh token. Supports client_secret_basic (HTTP Basic Auth) and client_secret_post.
// @Tags         oidc
// @Accept       application/x-www-form-urlencoded
// @Produce      json
// @Param        grant_type formData string true "Grant type (authorization_code or refresh_token)"
// @Param        code formData string false "Authorization code (required only for authorization_code grant)"
// @Param        redirect_uri formData string false "Redirect URI used in authorize (required only for authorization_code grant)"
// @Param        client_id formData string false "Client ID (or via HTTP Basic Auth)"
// @Param        client_secret formData string false "Client secret (or via HTTP Basic Auth)"
// @Param        code_verifier formData string false "PKCE code verifier (required only when PKCE was used)"
// @Param        refresh_token formData string false "Refresh token (required only for refresh_token grant)"
// @Success      200 {object} TokenResponse
// @Failure      400 {object} OAuth2ErrorResponse
// @Failure      401 {object} OAuth2ErrorResponse
// @Failure      403 {object} OAuth2ErrorResponse
// @Router       /oidc/token [post]
func (h *Handler) Token(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")

	var req TokenRequest
	if err := c.ShouldBind(&req); err != nil {
		respondOAuth2Error(c, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	// Support client_secret_basic (HTTP Basic Auth) in addition to client_secret_post
	if id, secret, ok := c.Request.BasicAuth(); ok {
		if req.ClientID == "" {
			req.ClientID = id
		}
		if req.ClientSecret == "" {
			req.ClientSecret = secret
		}
	}
	decision, aborted := h.reserveClientAuthAttempt(c)
	if aborted {
		return
	}
	if req.ClientID == "" {
		if !decision.ServiceUnavailable {
			middleware.WriteRateLimitHeaders(c, decision)
		}
		respondOAuth2Error(c, http.StatusUnauthorized, "invalid_client", "client_id is required")
		return
	}

	client, err := h.service.AuthenticateClient(c.Request.Context(), req.ClientID, req.ClientSecret)
	if err != nil {
		if !decision.ServiceUnavailable {
			middleware.WriteRateLimitHeaders(c, decision)
		}
		h.handleOAuth2SpecError(c, err)
		return
	}
	h.refundClientAuthAttempt(c)
	if middleware.AbortIfDeniedOAuth2(c, h.rl.Allow(c.Request.Context(), "rl:oidc_client:authed", "client:"+client.ClientID, h.cfg.OIDCClientRateLimitPerMinute, time.Minute), "client rate limit exceeded") {
		return
	}

	var resp *TokenResponse

	switch req.GrantType {
	case "authorization_code":
		resp, err = h.service.ExchangeCode(c.Request.Context(), client, req)
	case "refresh_token":
		resp, err = h.service.RefreshTokens(c.Request.Context(), client, req)
	default:
		respondOAuth2Error(c, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
		return
	}

	if err != nil {
		h.handleOAuth2SpecError(c, err)
		return
	}

	c.JSON(http.StatusOK, resp)
}

// UserInfo returns user profile information
// @Summary      OIDC UserInfo
// @Description  Return user profile data based on access token and granted scopes
// @Tags         oidc
// @Produce      json
// @Success      200 {object} UserInfoResponse
// @Failure      401 {object} OAuth2ErrorResponse
// @Failure      403 {object} OAuth2ErrorResponse
// @Router       /oidc/userinfo [get]
func (h *Handler) UserInfo(c *gin.Context) {
	accessToken := extractBearerToken(c)
	if accessToken == "" {
		c.Header("WWW-Authenticate", `Bearer error="invalid_token", error_description="Bearer token required"`)
		respondOAuth2Error(c, http.StatusUnauthorized, "invalid_token", "Bearer token required")
		return
	}

	info, err := h.service.UserInfo(c.Request.Context(), accessToken)
	if err != nil {
		if err == ErrTokenInvalid || err == ErrSessionInactive {
			c.Header("WWW-Authenticate", `Bearer error="invalid_token"`)
		}
		h.handleOAuth2SpecError(c, err)
		return
	}
	if middleware.AbortIfDeniedOAuth2(c, h.rl.Allow(c.Request.Context(), "rl:oidc_userinfo:user", "user:"+info.Sub, h.cfg.AuthRateLimitPerMinute, time.Minute), "rate limit exceeded") {
		return
	}

	c.JSON(http.StatusOK, info)
}

// Logout revokes all tokens for a user-client pair
// @Summary      OIDC Logout
// @Description  Revoke all tokens for the client associated with the access token
// @Tags         oidc
// @Produce      json
// @Success      200 {object} httpx.Response{data=map[string]bool}
// @Failure      401 {object} httpx.Response{error=httpx.ErrorResponse}
// @Router       /oidc/logout [post]
func (h *Handler) Logout(c *gin.Context) {
	accessToken := extractBearerToken(c)
	if accessToken == "" {
		httpx.RespondError(c, http.StatusUnauthorized, "invalid_token", "Bearer token required", nil)
		return
	}

	if err := h.service.Logout(c.Request.Context(), accessToken); err != nil {
		h.handleOAuthError(c, err)
		return
	}

	httpx.Respond(c, http.StatusOK, gin.H{"logged_out": true})
}

// OIDCLogout handles the OIDC RP-initiated logout (GET /oidc/logout)
// @Summary      OIDC RP-initiated Logout
// @Description  End the user session and logout from all connected client applications
// @Tags         oidc
// @Param        id_token_hint query string false "ID Token Hint"
// @Param        post_logout_redirect_uri query string false "Post Logout Redirect URI"
// @Param        state query string false "State parameter to return"
// @Success      302 "Redirect to post_logout_redirect_uri or login page"
// @Router       /oidc/logout [get]
func (h *Handler) redirectFrontendError(c *gin.Context, code string, message string) {
	u, _ := url.Parse(h.cfg.FrontendBaseURL + "/error")
	q := u.Query()
	q.Set("code", code)
	q.Set("message", message)
	u.RawQuery = q.Encode()
	c.Redirect(http.StatusFound, u.String())
}

func (h *Handler) OIDCLogout(c *gin.Context) {
	idTokenHint := c.Query("id_token_hint")
	postLogoutRedirectURI := c.Query("post_logout_redirect_uri")
	state := c.Query("state")

	logoutURL, _ := url.Parse(h.cfg.FrontendBaseURL + "/logout")
	q := logoutURL.Query()

	if idTokenHint != "" {
		claims, err := h.service.VerifyIDToken(idTokenHint)
		if err != nil {
			h.redirectFrontendError(c, "invalid_id_token_hint", "invalid id_token_hint")
			return
		}
		clientID := claims.Aud
		if clientID != "" {
			q.Set("client_id", clientID)
		}
		if claims.Sub != "" {
			q.Set("hint_sub", claims.Sub)
		}
		if postLogoutRedirectURI != "" {
			if clientID == "" || !h.service.ValidatePostLogoutRedirectURI(c.Request.Context(), clientID, postLogoutRedirectURI) {
				h.redirectFrontendError(c, "invalid_redirect_uri", "post_logout_redirect_uri is not registered for this client")
				return
			}
			q.Set("post_logout_redirect_uri", postLogoutRedirectURI)
			if state != "" {
				q.Set("state", state)
			}
		}
	} else if postLogoutRedirectURI != "" {
		h.redirectFrontendError(c, "invalid_request", "id_token_hint is required when post_logout_redirect_uri is provided")
		return
	}

	// Never silently log out on GET — always show the /logout confirmation page.
	logoutURL.RawQuery = q.Encode()
	c.Redirect(http.StatusFound, logoutURL.String())
}

// ValidateLogoutRedirect verifies whether a post_logout_redirect_uri is registered for client_id.
// Used by the frontend /logout page so untrusted query parameters cannot trigger open redirects.
func (h *Handler) ValidateLogoutRedirect(c *gin.Context) {
	clientID := strings.TrimSpace(c.Query("client_id"))
	uri := strings.TrimSpace(c.Query("post_logout_redirect_uri"))
	valid := clientID != "" && uri != "" && h.service.ValidatePostLogoutRedirectURI(c.Request.Context(), clientID, uri)
	httpx.Respond(c, http.StatusOK, gin.H{"valid": valid})
}

// LogoutClient revokes OIDC tokens for a single client while keeping the user's Kael session active.
func (h *Handler) LogoutClient(c *gin.Context) {
	var req struct {
		ClientID string `json:"client_id" binding:"required"`
		UserID   string `json:"user_id" binding:"omitempty"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	var userID uuid.UUID
	if req.UserID != "" {
		parsedUID, err := uuid.Parse(req.UserID)
		if err != nil {
			httpx.RespondError(c, http.StatusBadRequest, "invalid_user", "invalid user_id", nil)
			return
		}
		deviceID := sessions.ReadDeviceCookie(c, h.cfg)
		entries, activeSess := h.readJarHydrated(c)
		var targetSID uuid.UUID
		for _, entry := range entries {
			if entry.UserID == parsedUID.String() {
				if sid, err := uuid.Parse(entry.SessionID); err == nil {
					targetSID = sid
				}
				break
			}
		}
		if targetSID == uuid.Nil && activeSess != nil && activeSess.UserID == parsedUID {
			targetSID = activeSess.ID
		}
		if targetSID == uuid.Nil || deviceID == "" {
			httpx.RespondError(c, http.StatusUnauthorized, "session_required", "authentication required", nil)
			return
		}
		if _, err := h.sessionsService.ValidateSessionByID(c.Request.Context(), parsedUID, targetSID, deviceID); err != nil {
			httpx.RespondError(c, http.StatusUnauthorized, "session_required", "authentication required", nil)
			return
		}
		userID = parsedUID
	} else {
		var err error
		userID, _, err = h.resolveSession(c)
		if err != nil {
			httpx.RespondError(c, http.StatusUnauthorized, "session_required", "authentication required", nil)
			return
		}
	}

	if err := h.service.LogoutClientForUser(c.Request.Context(), userID, req.ClientID); err != nil {
		h.handleOAuthError(c, err)
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &userID,
		Action:      audit.ActionOIDCLogout,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"client_id": req.ClientID, "scope": "client_only"},
	})

	httpx.Respond(c, http.StatusOK, gin.H{"logged_out": true})
}

// Discovery returns the OpenID Connect discovery document
// @Summary      OIDC Discovery
// @Description  Return the OpenID Connect discovery document
// @Tags         oidc
// @Produce      json
// @Success      200 {object} DiscoveryDocument
// @Router       /.well-known/openid-configuration [get]
func (h *Handler) Discovery(c *gin.Context) {
	c.Header("Cache-Control", "public, max-age=3600")
	c.JSON(http.StatusOK, h.service.Discovery())
}

// JWKS returns the JSON Web Key Set for RS256 token verification
// @Summary      JWKS
// @Description  Return the public RSA keys used to verify ID tokens
// @Tags         oidc
// @Produce      json
// @Success      200 {object} JWKSDocument
// @Router       /.well-known/jwks.json [get]
func (h *Handler) JWKS(c *gin.Context) {
	c.Header("Cache-Control", "public, max-age=300")
	c.JSON(http.StatusOK, h.service.JWKS())
}

// Introspect validates an access token and returns its metadata
// @Summary      Token Introspection
// @Description  Inspect an access token (requires client authentication via HTTP Basic Auth or client_id/client_secret)
// @Tags         oidc
// @Accept       application/x-www-form-urlencoded
// @Produce      json
// @Param        token formData string true "The access token to introspect"
// @Param        client_id formData string false "Client ID (or via HTTP Basic Auth)"
// @Param        client_secret formData string false "Client secret (or via HTTP Basic Auth)"
// @Success      200 {object} IntrospectResponse
// @Failure      400 {object} OAuth2ErrorResponse
// @Failure      401 {object} OAuth2ErrorResponse
// @Router       /oidc/introspect [post]
func (h *Handler) Introspect(c *gin.Context) {
	var req IntrospectRequest
	if err := c.ShouldBind(&req); err != nil {
		respondOAuth2Error(c, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	decision, aborted := h.reserveClientAuthAttempt(c)
	if aborted {
		return
	}
	clientID, clientSecret := extractClientCredentials(c, req.ClientID, req.ClientSecret)
	client, err := h.service.AuthenticateClient(c.Request.Context(), clientID, clientSecret)
	if err != nil {
		if !decision.ServiceUnavailable {
			middleware.WriteRateLimitHeaders(c, decision)
		}
		h.handleOAuth2SpecError(c, err)
		return
	}
	h.refundClientAuthAttempt(c)
	if middleware.AbortIfDeniedOAuth2(c, h.rl.Allow(c.Request.Context(), "rl:oidc_client:authed", "client:"+client.ClientID, h.cfg.OIDCClientRateLimitPerMinute, time.Minute), "client rate limit exceeded") {
		return
	}
	resp, err := h.service.Introspect(c.Request.Context(), client, req.Token)
	if err != nil {
		h.handleOAuth2SpecError(c, err)
		return
	}
	// Always return 200 per RFC 7662 — inactive if invalid
	c.JSON(http.StatusOK, resp)
}

func (h *Handler) resolveSession(c *gin.Context) (uuid.UUID, uuid.UUID, error) {
	accessToken := sessions.ReadAccessTokenCookie(c, h.cfg)
	deviceID := sessions.ReadDeviceCookie(c, h.cfg)
	if deviceID == "" {
		return uuid.Nil, uuid.Nil, ErrSessionRequired
	}

	if accessToken != "" {
		session, err := h.sessionsService.ValidateAccess(c.Request.Context(), accessToken, deviceID)
		if err == nil {
			return session.UserID, session.ID, nil
		}
		if err == sessions.ErrDeviceMismatch {
			sessions.ClearAuthCookies(c, h.cfg)
			return uuid.Nil, uuid.Nil, ErrSessionRequired
		}
		if err == sessions.ErrMFAPending {
			return uuid.Nil, uuid.Nil, ErrMFAPending
		}
		if err != sessions.ErrTokenExpired {
			return uuid.Nil, uuid.Nil, ErrSessionRequired
		}
	}

	// Access cookie missing or expired: fall back to the active refresh token cookie
	// so OIDC authorize/consent does not falsely treat a signed-in browser as logged out.
	refreshToken := sessions.ReadRefreshTokenCookie(c, h.cfg)
	if refreshToken == "" {
		return uuid.Nil, uuid.Nil, ErrSessionRequired
	}
	session, err := h.sessionsService.ValidateRefreshSession(c.Request.Context(), refreshToken, deviceID)
	if err != nil {
		if err == sessions.ErrDeviceMismatch {
			sessions.ClearAuthCookies(c, h.cfg)
		}
		if err == sessions.ErrMFAPending {
			return uuid.Nil, uuid.Nil, ErrMFAPending
		}
		return uuid.Nil, uuid.Nil, ErrSessionRequired
	}
	return session.UserID, session.ID, nil
}

// resolveSessionForTransaction resolves the acting (userID, sessionID) for an OIDC
// consent request. If the transaction was bound to a specific account in /oidc/choose,
// it validates that account's session in the browser's signed accounts jar so non-active
// accounts can complete consent without changing Kael's active dashboard session.
// Falls back to the active session cookie for backward compatibility.
func (h *Handler) resolveSessionForTransaction(c *gin.Context, txID string) (uuid.UUID, uuid.UUID, error) {
	tx, err := h.service.FindPendingTransaction(c.Request.Context(), txID)
	if err == nil && tx.UserID != nil && tx.SessionID != nil {
		deviceID := sessions.ReadDeviceCookie(c, h.cfg)
		entries, activeSess := h.readJarHydrated(c)
		authorized := activeSess != nil && activeSess.UserID == *tx.UserID && activeSess.ID == *tx.SessionID
		if !authorized {
			for _, entry := range entries {
				if entry.UserID == tx.UserID.String() && entry.SessionID == tx.SessionID.String() {
					authorized = true
					break
				}
			}
		}
		if authorized && deviceID != "" {
			if sess, sErr := h.sessionsService.ValidateSessionByID(c.Request.Context(), *tx.UserID, *tx.SessionID, deviceID); sErr == nil {
				return sess.UserID, sess.ID, nil
			}
		}
		return uuid.Nil, uuid.Nil, ErrSessionRequired
	}
	return h.resolveSession(c)
}

func (h *Handler) readJarHydrated(c *gin.Context) ([]sessions.AccountJarEntry, *sessions.Session) {
	deviceID := sessions.ReadDeviceCookie(c, h.cfg)
	if h.sessionsService == nil || deviceID == "" {
		return nil, nil
	}

	var entries []sessions.AccountJarEntry
	if raw := sessions.ReadAccountsJarCookie(c, h.cfg); raw != "" {
		if parsed, err := sessions.ParseAccountsJar(h.sessionsService.KeyRing(), raw, deviceID); err == nil {
			entries = parsed
		}
	}

	var activeSess *sessions.Session
	if accessToken := sessions.ReadAccessTokenCookie(c, h.cfg); accessToken != "" {
		if sess, err := h.sessionsService.ValidateAccess(c.Request.Context(), accessToken, deviceID); err == nil {
			activeSess = sess
		}
	}
	if activeSess == nil {
		if refreshToken := sessions.ReadRefreshTokenCookie(c, h.cfg); refreshToken != "" {
			if sess, err := h.sessionsService.ValidateRefreshSession(c.Request.Context(), refreshToken, deviceID); err == nil {
				activeSess = sess
			}
		}
	}

	if activeSess != nil {
		found := false
		for _, e := range entries {
			if e.UserID == activeSess.UserID.String() && e.SessionID == activeSess.ID.String() {
				found = true
				break
			}
		}
		if !found {
			entries = sessions.UpsertJarEntry(entries, sessions.AccountJarEntry{
				UserID:    activeSess.UserID.String(),
				SessionID: activeSess.ID.String(),
			})
		}
	}
	return entries, activeSess
}

func oidcCookieSameSite(value string) http.SameSite {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "strict":
		return http.SameSiteStrictMode
	case "none":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteLaxMode
	}
}

func (h *Handler) setOIDCTxCookie(c *gin.Context, txID string) {
	if txID == "" {
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     oidcTxCookieName,
		Value:    txID,
		Path:     "/oidc",
		Domain:   h.cfg.SessionCookieDomain,
		MaxAge:   int((15 * time.Minute).Seconds()),
		HttpOnly: true,
		Secure:   h.cfg.SessionCookieSecure,
		SameSite: oidcCookieSameSite(h.cfg.SessionCookieSameSite),
	})
}

func (h *Handler) clearOIDCTxCookie(c *gin.Context) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     oidcTxCookieName,
		Value:    "",
		Path:     "/oidc",
		Domain:   h.cfg.SessionCookieDomain,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.cfg.SessionCookieSecure,
		SameSite: oidcCookieSameSite(h.cfg.SessionCookieSameSite),
	})
}

func (h *Handler) verifyOIDCTxCookie(c *gin.Context, txID string) bool {
	if txID == "" {
		return false
	}
	cookieVal, err := c.Cookie(oidcTxCookieName)
	if err != nil || cookieVal == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookieVal), []byte(txID)) == 1
}

const (
	oidcClientFailBucketName = "rl:oidc_client:fail:ip"
	oidcClientFailLimit      = 20
	oidcClientFailWindow     = time.Minute
)

func (h *Handler) reserveClientAuthAttempt(c *gin.Context) (middleware.RateLimitDecision, bool) {
	key := "ip:" + middleware.NormalizeIP(c.ClientIP())
	decision := h.rl.Allow(c.Request.Context(), oidcClientFailBucketName, key, oidcClientFailLimit, oidcClientFailWindow)
	if middleware.AbortIfDeniedOAuth2(c, decision, "too many failed client authentication attempts, please try again later") {
		return decision, true
	}
	return decision, false
}

func (h *Handler) refundClientAuthAttempt(c *gin.Context) {
	key := "ip:" + middleware.NormalizeIP(c.ClientIP())
	h.rl.Refund(c.Request.Context(), oidcClientFailBucketName, key, oidcClientFailLimit, oidcClientFailWindow)
}

func extractClientCredentials(c *gin.Context, bodyClientID string, bodyClientSecret string) (string, string) {
	clientID := bodyClientID
	clientSecret := bodyClientSecret
	if id, secret, ok := c.Request.BasicAuth(); ok {
		if clientID == "" {
			clientID = id
		}
		if clientSecret == "" {
			clientSecret = secret
		}
	}
	return clientID, clientSecret
}

func respondOAuth2Error(c *gin.Context, status int, errCode string, description string) {
	c.JSON(status, gin.H{
		"error":             errCode,
		"error_description": description,
	})
}

func (h *Handler) handleOAuth2SpecError(c *gin.Context, err error) {
	switch err {
	case ErrInvalidClient, ErrClientSecretInvalid:
		c.Header("WWW-Authenticate", `Basic realm="oidc"`)
		respondOAuth2Error(c, http.StatusUnauthorized, "invalid_client", err.Error())
	case ErrCodeInvalid, ErrCodeExpired, ErrPKCEFailed, ErrInvalidRedirectURI:
		respondOAuth2Error(c, http.StatusBadRequest, "invalid_grant", err.Error())
	case ErrTokenInvalid, ErrSessionInactive:
		respondOAuth2Error(c, http.StatusUnauthorized, "invalid_token", err.Error())
	case ErrAccessDenied:
		respondOAuth2Error(c, http.StatusForbidden, "access_denied", err.Error())
	case ErrSigningKey:
		respondOAuth2Error(c, http.StatusInternalServerError, "server_error", "OIDC signing not configured")
	case ErrUnsupportedGrant:
		respondOAuth2Error(c, http.StatusBadRequest, "unsupported_grant_type", err.Error())
	default:
		respondOAuth2Error(c, http.StatusBadRequest, "invalid_request", err.Error())
	}
}

func extractBearerToken(c *gin.Context) string {
	auth := c.GetHeader("Authorization")
	if auth == "" {
		return ""
	}
	parts := strings.SplitN(auth, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return parts[1]
}

func (h *Handler) handleOAuthError(c *gin.Context, err error) {
	switch err {
	case ErrInvalidClient:
		httpx.RespondError(c, http.StatusBadRequest, "invalid_client", err.Error(), nil)
	case ErrCodeInvalid, ErrCodeExpired:
		httpx.RespondError(c, http.StatusBadRequest, "invalid_grant", err.Error(), nil)
	case ErrInvalidRedirectURI:
		httpx.RespondError(c, http.StatusBadRequest, "invalid_redirect_uri", err.Error(), nil)
	case ErrClientSecretInvalid:
		httpx.RespondError(c, http.StatusUnauthorized, "invalid_client", err.Error(), nil)
	case ErrPKCEFailed:
		httpx.RespondError(c, http.StatusBadRequest, "invalid_grant", err.Error(), nil)
	case ErrTokenInvalid, ErrSessionInactive:
		httpx.RespondError(c, http.StatusUnauthorized, "invalid_token", err.Error(), nil)
	case ErrAccessDenied:
		httpx.RespondError(c, http.StatusForbidden, "access_denied", err.Error(), nil)
	case ErrTransactionExpired, ErrTransactionConsumed, ErrTransactionInvalid:
		httpx.RespondError(c, http.StatusBadRequest, "invalid_transaction", err.Error(), nil)
	case ErrSigningKey:
		httpx.RespondError(c, http.StatusInternalServerError, "server_error", "OIDC signing not configured", nil)
	case ErrUnsupportedGrant:
		httpx.RespondError(c, http.StatusBadRequest, "unsupported_grant_type", err.Error(), nil)
	default:
		httpx.RespondError(c, http.StatusBadRequest, "invalid_request", err.Error(), nil)
	}
}
