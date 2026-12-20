package oidc

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"time"

	"kael/internal/audit"
	"kael/internal/config"
	"kael/internal/httpx"
	"kael/internal/middleware"
	"kael/internal/security"
	"kael/internal/sessions"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type Handler struct {
	service         *Service
	cfg             *config.Config
	sessionsService *sessions.Service
	audit           *audit.Service
}

func NewHandler(service *Service, cfg *config.Config, sessionsService *sessions.Service, auditService *audit.Service) *Handler {
	return &Handler{
		service:         service,
		cfg:             cfg,
		sessionsService: sessionsService,
		audit:           auditService,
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
		httpx.RespondError(c, http.StatusBadRequest, "invalid_request", "client_id, redirect_uri, and response_type are required", nil)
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
		mfaURL := fmt.Sprintf("%s/mfa-verify?redirect=%s",
			h.cfg.FrontendBaseURL,
			url.QueryEscape(c.Request.URL.String()),
		)
		c.Redirect(http.StatusFound, mfaURL)
		return
	}

	result, err := h.service.Authorize(c.Request.Context(), params, userID, sessionID)
	if err != nil {
		switch err {
		case ErrMFAPending:
			mfaURL := fmt.Sprintf("%s/mfa-verify?redirect=%s",
				h.cfg.FrontendBaseURL,
				url.QueryEscape(c.Request.URL.String()),
			)
			c.Redirect(http.StatusFound, mfaURL)
		case ErrInvalidClient, ErrInvalidRedirectURI:
			httpx.RespondError(c, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		case ErrTransactionConsumed, ErrTransactionExpired, ErrTransactionInvalid:
			httpx.RespondError(c, http.StatusBadRequest, "invalid_transaction", err.Error(), nil)
		default:
			httpx.RespondError(c, http.StatusBadRequest, "authorize_error", err.Error(), nil)
		}
		return
	}

	switch result.ActionRequired {
	case "redirect_client":
		redirectURL, err := url.Parse(result.RedirectURI)
		if err != nil {
			httpx.RespondError(c, http.StatusInternalServerError, "redirect_error", "invalid redirect URI", nil)
			return
		}

		q := redirectURL.Query()
		q.Set("code", result.Code)
		if result.State != "" {
			q.Set("state", result.State)
		}
		redirectURL.RawQuery = q.Encode()
		c.Redirect(http.StatusFound, redirectURL.String())

	case "redirect_login", "redirect_consent":
		c.Redirect(http.StatusFound, result.RedirectURI)

	case "redirect_error":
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
		httpx.RespondError(c, http.StatusInternalServerError, "server_error", "unknown authorize state", nil)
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
func (h *Handler) GetConsentDetails(c *gin.Context) {
	userID, _, err := h.resolveSession(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_required", "authentication required", nil)
		return
	}

	txID := c.Query("tx")
	if txID == "" {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_request", "transaction id required", nil)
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
	userID, sessionID, err := h.resolveSession(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_required", "authentication required", nil)
		return
	}

	var req ConsentSubmitRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	resp, err := h.service.SubmitConsent(c.Request.Context(), req, userID, sessionID)
	if err != nil {
		h.handleOAuthError(c, err)
		return
	}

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
	if req.ClientID == "" {
		respondOAuth2Error(c, http.StatusUnauthorized, "invalid_client", "client_id is required")
		return
	}

	if err := h.service.AuthenticateClient(c.Request.Context(), req.ClientID, req.ClientSecret); err != nil {
		h.handleOAuth2SpecError(c, err)
		return
	}
	if d := middleware.AllowKey("rl:oidc_client:authed", "client:"+req.ClientID, h.cfg.OIDCClientRateLimitPerMinute, time.Minute); !d.Allowed {
		middleware.WriteRateLimitHeaders(c, d)
		respondOAuth2Error(c, http.StatusTooManyRequests, "rate_limited", "client rate limit exceeded")
		return
	}

	var resp *TokenResponse
	var err error

	switch req.GrantType {
	case "authorization_code":
		resp, err = h.service.ExchangeCode(c.Request.Context(), req)
	case "refresh_token":
		resp, err = h.service.RefreshTokens(c.Request.Context(), req)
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
	if d := middleware.AllowKey("rl:oidc_userinfo:user", "user:"+info.Sub, h.cfg.AuthRateLimitPerMinute, time.Minute); !d.Allowed {
		middleware.WriteRateLimitHeaders(c, d)
		respondOAuth2Error(c, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded")
		return
	}

	c.JSON(http.StatusOK, info)
}

// Revoke revokes an access or refresh token
// @Summary      Revoke Token
// @Description  Revoke an access or refresh token (requires client authentication via HTTP Basic Auth or client_id/client_secret)
// @Tags         oidc
// @Accept       application/x-www-form-urlencoded
// @Produce      json
// @Param        token formData string true "Token to revoke"
// @Param        client_id formData string false "Client ID (or via HTTP Basic Auth)"
// @Param        client_secret formData string false "Client secret (or via HTTP Basic Auth)"
// @Success      200 {object} map[string]bool
// @Failure      400 {object} OAuth2ErrorResponse
// @Failure      401 {object} OAuth2ErrorResponse
// @Router       /oidc/revoke [post]
func (h *Handler) Revoke(c *gin.Context) {
	var req RevokeRequest
	if err := c.ShouldBind(&req); err != nil {
		respondOAuth2Error(c, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	clientID, clientSecret := extractClientCredentials(c, req.ClientID, req.ClientSecret)
	if err := h.service.AuthenticateClient(c.Request.Context(), clientID, clientSecret); err != nil {
		h.handleOAuth2SpecError(c, err)
		return
	}
	if d := middleware.AllowKey("rl:oidc_client:authed", "client:"+clientID, h.cfg.OIDCClientRateLimitPerMinute, time.Minute); !d.Allowed {
		middleware.WriteRateLimitHeaders(c, d)
		respondOAuth2Error(c, http.StatusTooManyRequests, "rate_limited", "client rate limit exceeded")
		return
	}
	if err := h.service.Revoke(c.Request.Context(), clientID, clientSecret, req.Token); err != nil {
		h.handleOAuth2SpecError(c, err)
		return
	}
	h.audit.Record(c.Request.Context(), audit.Event{
		Action:    audit.ActionOIDCTokenRevoked,
		Status:    audit.StatusSuccess,
		IPAddress: c.ClientIP(),
		UserAgent: c.GetHeader("User-Agent"),
		Metadata:  map[string]any{"client_id": clientID},
	})
	c.JSON(http.StatusOK, gin.H{"revoked": true})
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
func (h *Handler) OIDCLogout(c *gin.Context) {
	idTokenHint := c.Query("id_token_hint")
	postLogoutRedirectURI := c.Query("post_logout_redirect_uri")
	state := c.Query("state")

	// Require a valid id_token_hint for automatic GET-based RP-Initiated Logout
	// to prevent cross-site logout CSRF (e.g. <img src=".../oidc/logout">).
	if idTokenHint == "" {
		c.Redirect(http.StatusFound, h.cfg.FrontendBaseURL+"/logout")
		return
	}

	claims, err := h.service.VerifyIDToken(idTokenHint)
	if err != nil {
		c.Redirect(http.StatusFound, h.cfg.FrontendBaseURL+"/logout")
		return
	}

	clientID := claims.Aud
	var sessionID uuid.UUID
	var userID uuid.UUID

	if claims.Sid != "" {
		sessionID, _ = uuid.Parse(claims.Sid)
	}
	if claims.Sub != "" {
		userID, _ = uuid.Parse(claims.Sub)
	}

	// Fallback to platform session cookie only if sid wasn't in token and cookie user matches token sub
	if sessionID == uuid.Nil {
		cookieUserID, cookieSessionID, cookieErr := h.resolveSession(c)
		if cookieErr == nil && (userID == uuid.Nil || cookieUserID == userID) {
			userID = cookieUserID
			sessionID = cookieSessionID
		}
	}

	var frontChannelURLs []string
	if sessionID != uuid.Nil && userID != uuid.Nil {
		// Trigger SLO and revoke OIDC tokens / platform session
		frontChannelURLs, err = h.service.PerformSingleLogout(c.Request.Context(), sessionID)
		if err == nil {
			_ = h.sessionsService.Revoke(c.Request.Context(), userID, sessionID)
			sessions.ClearAuthCookies(c, h.cfg)
			h.audit.Record(c.Request.Context(), audit.Event{
				ActorUserID: &userID,
				Action:      audit.ActionOIDCLogout,
				Status:      audit.StatusSuccess,
				IPAddress:   c.ClientIP(),
				UserAgent:   c.GetHeader("User-Agent"),
				Metadata:    map[string]any{"client_id": clientID},
			})
		}
	}

	// Validate post_logout_redirect_uri strictly against the client identified by id_token_hint
	redirectURL := h.cfg.FrontendBaseURL
	if postLogoutRedirectURI != "" && clientID != "" {
		if h.service.ValidatePostLogoutRedirectURI(c.Request.Context(), clientID, postLogoutRedirectURI) {
			redirectURL = postLogoutRedirectURI
			if state != "" {
				parsed, err := url.Parse(redirectURL)
				if err == nil {
					q := parsed.Query()
					q.Set("state", state)
					parsed.RawQuery = q.Encode()
					redirectURL = parsed.String()
				}
			}
		}
	}

	// If we have front-channel iframes, render HTML with a scoped CSP and escaped URLs
	if len(frontChannelURLs) > 0 {
		nonce, _ := security.GenerateToken(16)
		frameOrigins := extractFrameOrigins(frontChannelURLs)
		csp := fmt.Sprintf(
			"default-src 'self'; script-src 'nonce-%s'; style-src 'nonce-%s'; frame-src %s",
			nonce, nonce, strings.Join(frameOrigins, " "),
		)
		c.Header("Content-Security-Policy", csp)
		c.Header("Content-Type", "text/html; charset=utf-8")
		c.String(http.StatusOK, buildLogoutHTML(frontChannelURLs, redirectURL, nonce))
		return
	}

	c.Redirect(http.StatusFound, redirectURL)
}

func extractFrameOrigins(urls []string) []string {
	seen := make(map[string]struct{})
	var origins []string
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		origin := u.Scheme + "://" + u.Host
		if _, ok := seen[origin]; !ok {
			seen[origin] = struct{}{}
			origins = append(origins, origin)
		}
	}
	if len(origins) == 0 {
		return []string{"'none'"}
	}
	return origins
}

func buildLogoutHTML(urls []string, redirectURL string, nonce string) string {
	var iframes strings.Builder
	for _, u := range urls {
		iframes.WriteString(fmt.Sprintf(`<iframe src="%s" class="hidden-frame"></iframe>`, html.EscapeString(u)))
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
    <title>Logging out...</title>
    <script nonce="%s">
        setTimeout(function() {
            window.location.href = %q;
        }, 1000);
    </script>
    <style nonce="%s">
        body { background: #0a0a0a; color: #ffffff; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
        .card { text-align: center; max-width: 400px; padding: 2rem; background: #121212; border: 1px solid #222; border-radius: 24px; box-shadow: 0 20px 40px rgba(0,0,0,0.5); }
        .spinner { margin: 0 auto 1.5rem; width: 50px; height: 50px; border: 3px solid rgba(255,255,255,0.1); border-top-color: #3b82f6; border-radius: 50%%; animation: spin 1s linear infinite; }
        h2 { font-size: 1.5rem; font-weight: 800; margin: 0 0 0.5rem; letter-spacing: -0.025em; }
        p { color: #a3a3a3; font-size: 0.95rem; line-height: 1.5; font-weight: 500; margin: 0; }
        .hidden-frame { display: none; width: 0; height: 0; border: 0; }
        @keyframes spin { to { transform: rotate(360deg); } }
    </style>
</head>
<body>
    <div class="card">
        <div class="spinner"></div>
        <h2>Signing out</h2>
        <p>Logging you out of all connected applications safely...</p>
    </div>
    %s
</body>
</html>`, html.EscapeString(nonce), redirectURL, html.EscapeString(nonce), iframes.String())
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
	c.Header("Cache-Control", "public, max-age=3600")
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

	clientID, clientSecret := extractClientCredentials(c, req.ClientID, req.ClientSecret)
	if err := h.service.AuthenticateClient(c.Request.Context(), clientID, clientSecret); err != nil {
		h.handleOAuth2SpecError(c, err)
		return
	}
	if d := middleware.AllowKey("rl:oidc_client:authed", "client:"+clientID, h.cfg.OIDCClientRateLimitPerMinute, time.Minute); !d.Allowed {
		middleware.WriteRateLimitHeaders(c, d)
		respondOAuth2Error(c, http.StatusTooManyRequests, "rate_limited", "client rate limit exceeded")
		return
	}
	resp, err := h.service.Introspect(c.Request.Context(), clientID, clientSecret, req.Token)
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
	if accessToken == "" || deviceID == "" {
		return uuid.Nil, uuid.Nil, ErrSessionRequired
	}

	session, err := h.sessionsService.ValidateAccess(c.Request.Context(), accessToken, deviceID)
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
