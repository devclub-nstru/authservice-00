package auth

import (
	"net/http"

	"kael/internal/audit"
	"kael/internal/config"
	"kael/internal/ctxkeys"
	"kael/internal/httpx"
	"kael/internal/mfa"
	"kael/internal/sessions"
	"kael/internal/tokens"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type Handler struct {
	service  *Service
	sessions *sessions.Service
	cfg      *config.Config
	audit    *audit.Service
}

func NewHandler(service *Service, sessionsService *sessions.Service, cfg *config.Config, auditService *audit.Service) *Handler {
	return &Handler{service: service, sessions: sessionsService, cfg: cfg, audit: auditService}
}

// Signup registers a new user
// @Summary      Register a new user
// @Description  Create a new user account with email and password
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        request body SignupRequest true "Signup request payload"
// @Success      201  {object}  httpx.Response{data=AuthResponse}
// @Failure      400  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Failure      409  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /auth/signup [post]
func (h *Handler) Signup(c *gin.Context) {
	var req SignupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	deviceID := sessions.ReadDeviceCookie(c, h.cfg)
	result, err := h.service.Signup(c.Request.Context(), req, deviceID)
	if err != nil {
		h.handleError(c, err)
		return
	}

	if result.DeviceID != "" {
		SetDeviceCookie(c, h.cfg, result.DeviceID)
	}

	httpx.Respond(c, http.StatusCreated, AuthResponse{
		User:      mapUser(result.User),
		PollToken: result.PollToken,
	})
}

// Login authenticates a user
// @Summary      Login user
// @Description  Authenticate user with email and password and return session token or MFA challenge
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        request body LoginRequest true "Login request payload"
// @Success      200  {object}  httpx.Response{data=AuthResponse}
// @Failure      401  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /auth/login [post]
func (h *Handler) Login(c *gin.Context) {
	var req LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	deviceID := sessions.ReadDeviceCookie(c, h.cfg)

	result, err := h.service.Login(c.Request.Context(), req, deviceID, c.ClientIP(), c.GetHeader("User-Agent"))
	if err != nil {
		h.audit.Record(c.Request.Context(), audit.Event{
			Action:    audit.ActionLoginFailed,
			Status:    audit.StatusFailure,
			IPAddress: c.ClientIP(),
			UserAgent: c.GetHeader("User-Agent"),
			Metadata:  map[string]any{"email": req.Email, "reason": err.Error()},
		})
		h.handleError(c, err)
		return
	}

	if result.Tokens != nil && result.DeviceID != "" {
		h.applyLoginCookies(c, result, req.KeepActive, "password")
	} else if result.DeviceID != "" {
		SetDeviceCookie(c, h.cfg, result.DeviceID)
	}

	uid := result.User.ID
	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &uid,
		Action:      audit.ActionLoginSuccess,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"mfa_required": result.MFARequired},
	})

	httpx.Respond(c, http.StatusOK, AuthResponse{
		User:        mapUser(result.User),
		MFARequired: result.MFARequired,
		MFAToken:    result.MFAToken,
		MFAMethods:  result.MFAMethods,
	})
}

// VerifyMFA verifies an MFA factor
// @Summary      Verify MFA
// @Description  Complete login by verifying an MFA factor (OTP/TOTP)
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        request body MFAVerifyRequest true "MFA verification payload"
// @Success      200  {object}  httpx.Response{data=AuthResponse}
// @Failure      400  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /auth/mfa/verify [post]
func (h *Handler) VerifyMFA(c *gin.Context) {
	var req MFAVerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	cookieDeviceID := sessions.ReadDeviceCookie(c, h.cfg)
	result, err := h.service.VerifyMFA(c.Request.Context(), req.ChallengeToken, req.Factor, req.Code, cookieDeviceID)
	if err != nil {
		if err == sessions.ErrDeviceMismatch {
			ClearAuthCookies(c, h.cfg)
		}
		h.audit.Record(c.Request.Context(), audit.Event{
			Action:    audit.ActionMFAFailed,
			Status:    audit.StatusFailure,
			IPAddress: c.ClientIP(),
			UserAgent: c.GetHeader("User-Agent"),
			Metadata:  map[string]any{"factor": req.Factor, "reason": err.Error()},
		})
		h.handleError(c, err)
		return
	}

	if result.Tokens != nil {
		h.applyLoginCookies(c, result, req.KeepActive, "")
	}

	uid := result.User.ID
	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &uid,
		Action:      audit.ActionMFAVerified,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"factor": req.Factor},
	})

	httpx.Respond(c, http.StatusOK, AuthResponse{
		User:        mapUser(result.User),
		MFARequired: result.MFARequired,
		MFAToken:    result.MFAToken,
		MFAMethods:  result.MFAMethods,
	})
}

func (h *Handler) TriggerMFA(c *gin.Context) {
	var req MFATriggerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	cookieDeviceID := sessions.ReadDeviceCookie(c, h.cfg)
	if err := h.service.TriggerMFA(c.Request.Context(), req.ChallengeToken, req.Factor, cookieDeviceID); err != nil {
		if err == sessions.ErrDeviceMismatch {
			ClearAuthCookies(c, h.cfg)
		}
		h.handleError(c, err)
		return
	}

	httpx.Respond(c, http.StatusOK, gin.H{"triggered": true})
}

// Refresh rotates the session token
// @Summary      Refresh session
// @Description  Rotate the session token using a valid session cookie
// @Tags         auth
// @Produce      json
// @Success      200  {object}  httpx.Response{data=AuthResponse}
// @Failure      401  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /auth/refresh [post]
func (h *Handler) Refresh(c *gin.Context) {
	refreshToken := sessions.ReadRefreshTokenCookie(c, h.cfg)
	deviceID := sessions.ReadDeviceCookie(c, h.cfg)
	if refreshToken == "" || deviceID == "" {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "refresh token cookie required", nil)
		return
	}

	result, err := h.service.Refresh(c.Request.Context(), refreshToken, deviceID)
	if err != nil {
		if err == sessions.ErrDeviceMismatch {
			ClearAuthCookies(c, h.cfg)
		}
		h.handleError(c, err)
		return
	}

	if result.Tokens != nil {
		h.applyLoginCookies(c, result, false, "")
	}
	httpx.Respond(c, http.StatusOK, AuthResponse{User: mapUser(result.User)})
}

// Logout terminates a single account session and auto-switches to the next active
// signed-in account in this browser if one exists.
func (h *Handler) Logout(c *gin.Context) {
	var req LogoutRequest
	_ = c.ShouldBindJSON(&req)

	deviceID := sessions.ReadDeviceCookie(c, h.cfg)
	entries, activeSess := h.readJarHydrated(c, deviceID)

	var targetUserID uuid.UUID
	var targetSessionID uuid.UUID

	if req.UserID != "" {
		parsedUID, err := uuid.Parse(req.UserID)
		if err != nil {
			httpx.RespondError(c, http.StatusBadRequest, "invalid_user", "invalid user_id", nil)
			return
		}
		for _, entry := range entries {
			if entry.UserID == parsedUID.String() {
				sid, err := uuid.Parse(entry.SessionID)
				if err == nil {
					targetUserID = parsedUID
					targetSessionID = sid
				}
				break
			}
		}
		if targetUserID == uuid.Nil && activeSess != nil && activeSess.UserID == parsedUID {
			targetUserID = activeSess.UserID
			targetSessionID = activeSess.ID
		}
	} else if activeSess != nil {
		targetUserID = activeSess.UserID
		targetSessionID = activeSess.ID
	}

	if targetUserID != uuid.Nil && targetSessionID != uuid.Nil {
		if err := h.service.Logout(c.Request.Context(), targetUserID, targetSessionID); err == nil {
			h.audit.Record(c.Request.Context(), audit.Event{
				ActorUserID: &targetUserID,
				Action:      audit.ActionLogout,
				Status:      audit.StatusSuccess,
				IPAddress:   c.ClientIP(),
				UserAgent:   c.GetHeader("User-Agent"),
			})
		}
	}

	// Only switch/clear active cookies if the signed-out account was the active one.
	wasActive := activeSess == nil || (targetUserID != uuid.Nil && activeSess.UserID == targetUserID)
	if !wasActive {
		httpx.Respond(c, http.StatusOK, gin.H{
			"logged_out":  true,
			"switched_to": nil,
		})
		return
	}

	// Auto-switch to the next remaining active account in this browser, if any.
	// Guard on targetUserID != uuid.Nil so an unidentified logout never auto-switches back into itself.
	if targetUserID != uuid.Nil && h.sessions != nil && deviceID != "" {
		for _, entry := range entries {
			if entry.UserID == targetUserID.String() {
				continue
			}
			uid, err1 := uuid.Parse(entry.UserID)
			sid, err2 := uuid.Parse(entry.SessionID)
			if err1 != nil || err2 != nil {
				continue
			}
			_, pair, err := h.sessions.SwitchToSession(c.Request.Context(), uid, sid, deviceID)
			if err != nil {
				continue
			}
			user, err := h.service.GetUser(c.Request.Context(), uid)
			if err != nil {
				continue
			}
			SetAuthCookies(c, h.cfg, pair, deviceID)
			updated := sessions.UpsertJarEntry(entries, sessions.AccountJarEntry{
				UserID:    user.ID.String(),
				SessionID: sid.String(),
				Email:     user.Email,
				Name:      user.Name,
				AvatarURL: user.AvatarURL,
			})
			h.writeJar(c, deviceID, updated)
			profile, pErr := h.service.GetProfile(c.Request.Context(), uid)
			var switched UserResponse
			if pErr == nil {
				switched = mapProfile(profile)
			} else {
				switched = mapUser(user)
			}
			httpx.Respond(c, http.StatusOK, gin.H{
				"logged_out":  true,
				"switched_to": switched,
			})
			return
		}
	}

	ClearAuthCookies(c, h.cfg)
	httpx.Respond(c, http.StatusOK, gin.H{
		"logged_out":  true,
		"switched_to": nil,
	})
}

// LogoutAll revokes every active session remembered in this browser's account jar.
func (h *Handler) LogoutAll(c *gin.Context) {
	deviceID := sessions.ReadDeviceCookie(c, h.cfg)
	entries, activeSess := h.readJarHydrated(c, deviceID)

	revoked := make(map[uuid.UUID]struct{})
	for _, entry := range entries {
		uid, err1 := uuid.Parse(entry.UserID)
		sid, err2 := uuid.Parse(entry.SessionID)
		if err1 != nil || err2 != nil {
			continue
		}
		if err := h.service.Logout(c.Request.Context(), uid, sid); err == nil {
			revoked[sid] = struct{}{}
			u := uid
			h.audit.Record(c.Request.Context(), audit.Event{
				ActorUserID: &u,
				Action:      audit.ActionLogout,
				Status:      audit.StatusSuccess,
				IPAddress:   c.ClientIP(),
				UserAgent:   c.GetHeader("User-Agent"),
				Metadata:    map[string]any{"scope": "all_browser_accounts"},
			})
		}
	}
	if activeSess != nil {
		if _, done := revoked[activeSess.ID]; !done {
			_ = h.service.Logout(c.Request.Context(), activeSess.UserID, activeSess.ID)
		}
	}

	ClearAuthCookies(c, h.cfg)
	httpx.Respond(c, http.StatusOK, gin.H{"logged_out": true})
}

// ListAccounts returns all remembered accounts in this browser with live active/signed_out status.
func (h *Handler) ListAccounts(c *gin.Context) {
	deviceID := sessions.ReadDeviceCookie(c, h.cfg)
	entries, activeSess := h.readJarHydrated(c, deviceID)
	if len(entries) == 0 {
		httpx.Respond(c, http.StatusOK, gin.H{"accounts": []BrowserAccountResponse{}})
		return
	}

	var activeUserID string
	if activeSess != nil {
		activeUserID = activeSess.UserID.String()
	}

	resp := make([]BrowserAccountResponse, 0, len(entries))
	refreshedEntries := make([]sessions.AccountJarEntry, 0, len(entries))
	jarChanged := false

	for _, entry := range entries {
		item := BrowserAccountResponse{
			UserID:     entry.UserID,
			Email:      entry.Email,
			Name:       entry.Name,
			AvatarURL:  entry.AvatarURL,
			AuthMethod: entry.AuthMethod,
			Status:     "signed_out",
			IsActive:   false,
		}
		updatedEntry := entry

		uid, err1 := uuid.Parse(entry.UserID)
		sid, err2 := uuid.Parse(entry.SessionID)
		if err1 == nil && err2 == nil && h.sessions != nil && deviceID != "" {
			if _, err := h.sessions.ValidateSessionByID(c.Request.Context(), uid, sid, deviceID); err == nil {
				item.Status = "active"
				item.IsActive = (entry.UserID == activeUserID)
				if u, uErr := h.service.GetUser(c.Request.Context(), uid); uErr == nil {
					if u.Email != updatedEntry.Email {
						jarChanged = true
					}
					item.Email = u.Email
					item.Name = u.Name
					item.AvatarURL = u.AvatarURL
					updatedEntry.Email = u.Email
					updatedEntry.Name = u.Name
					updatedEntry.AvatarURL = u.AvatarURL
				}
			}
		}

		resp = append(resp, item)
		refreshedEntries = append(refreshedEntries, updatedEntry)
	}

	if jarChanged && deviceID != "" {
		h.writeJar(c, deviceID, refreshedEntries)
	}

	httpx.Respond(c, http.StatusOK, gin.H{"accounts": resp})
}

// SwitchAccount switches the browser's active Kael session cookies to another
// active account in this browser's signed accounts jar.
func (h *Handler) SwitchAccount(c *gin.Context) {
	var req SwitchAccountRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	targetUID, err := uuid.Parse(req.UserID)
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_user", "invalid user_id", nil)
		return
	}

	deviceID := sessions.ReadDeviceCookie(c, h.cfg)
	entries, _ := h.readJarHydrated(c, deviceID)
	if h.sessions == nil || deviceID == "" {
		httpx.RespondError(c, http.StatusUnauthorized, "session_invalid", "no browser session found", nil)
		return
	}

	var targetSID uuid.UUID
	for _, entry := range entries {
		if entry.UserID == targetUID.String() {
			sid, err := uuid.Parse(entry.SessionID)
			if err == nil {
				targetSID = sid
			}
			break
		}
	}
	if targetSID == uuid.Nil {
		httpx.RespondError(c, http.StatusUnauthorized, "account_not_found", "account is not signed in on this browser", nil)
		return
	}

	_, pair, err := h.sessions.SwitchToSession(c.Request.Context(), targetUID, targetSID, deviceID)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_expired", "that account's session has expired; please sign in again", nil)
		return
	}

	user, err := h.service.GetUser(c.Request.Context(), targetUID)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_invalid", "account unavailable", nil)
		return
	}

	SetAuthCookies(c, h.cfg, pair, deviceID)
	updated := sessions.UpsertJarEntry(entries, sessions.AccountJarEntry{
		UserID:    user.ID.String(),
		SessionID: targetSID.String(),
		Email:     user.Email,
		Name:      user.Name,
		AvatarURL: user.AvatarURL,
	})
	h.writeJar(c, deviceID, updated)

	profile, pErr := h.service.GetProfile(c.Request.Context(), targetUID)
	var out UserResponse
	if pErr == nil {
		out = mapProfile(profile)
	} else {
		out = mapUser(user)
	}

	httpx.Respond(c, http.StatusOK, AuthResponse{User: out})
}

// RemoveAccount removes a remembered account from the browser's accounts jar
// (revoking its session first if still active).
func (h *Handler) RemoveAccount(c *gin.Context) {
	var req RemoveAccountRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	deviceID := sessions.ReadDeviceCookie(c, h.cfg)
	entries, activeSess := h.readJarHydrated(c, deviceID)

	for _, entry := range entries {
		if entry.UserID == req.UserID {
			if uid, err1 := uuid.Parse(entry.UserID); err1 == nil {
				if sid, err2 := uuid.Parse(entry.SessionID); err2 == nil {
					_ = h.service.Logout(c.Request.Context(), uid, sid)
				}
			}
			break
		}
	}

	remaining := sessions.RemoveJarEntry(entries, req.UserID)
	if deviceID != "" {
		h.writeJar(c, deviceID, remaining)
	}

	if activeSess != nil && activeSess.UserID.String() == req.UserID {
		ClearAuthCookies(c, h.cfg)
	}

	httpx.Respond(c, http.StatusOK, gin.H{"removed": true})
}

func (h *Handler) applyLoginCookies(c *gin.Context, result *LoginResult, keepActive bool, authMethod string) {
	if result == nil || result.Tokens == nil || result.DeviceID == "" {
		return
	}
	SetDeviceCookie(c, h.cfg, result.DeviceID)

	entries, activeSess := h.readJarHydrated(c, result.DeviceID)
	if result.User != nil && result.SessionID != uuid.Nil {
		entries = sessions.UpsertJarEntry(entries, sessions.AccountJarEntry{
			UserID:     result.User.ID.String(),
			SessionID:  result.SessionID.String(),
			Email:      result.User.Email,
			Name:       result.User.Name,
			AvatarURL:  result.User.AvatarURL,
			AuthMethod: authMethod,
		})
		h.writeJar(c, result.DeviceID, entries)
	}

	// Keep the existing active dashboard session untouched when adding an account
	// exclusively for an OIDC login flow (keep_active=true) and an active session exists.
	if keepActive && activeSess != nil {
		return
	}
	SetAuthCookies(c, h.cfg, result.Tokens, result.DeviceID)
}

func (h *Handler) readJarHydrated(c *gin.Context, deviceID string) ([]sessions.AccountJarEntry, *sessions.Session) {
	if h.sessions == nil || deviceID == "" {
		return nil, nil
	}

	var entries []sessions.AccountJarEntry
	if raw := sessions.ReadAccountsJarCookie(c, h.cfg); raw != "" {
		if parsed, err := sessions.ParseAccountsJar(h.sessions.KeyRing(), raw, deviceID); err == nil {
			entries = parsed
		}
	}

	var activeSess *sessions.Session
	if accessToken := sessions.ReadAccessTokenCookie(c, h.cfg); accessToken != "" {
		if sess, err := h.sessions.ValidateAccess(c.Request.Context(), accessToken, deviceID); err == nil {
			activeSess = sess
		}
	}
	if activeSess == nil {
		if refreshToken := sessions.ReadRefreshTokenCookie(c, h.cfg); refreshToken != "" {
			if sess, err := h.sessions.ValidateRefreshSession(c.Request.Context(), refreshToken, deviceID); err == nil {
				activeSess = sess
			}
		}
	}

	// Backward compatibility: hydrate jar from existing active session cookie if missing.
	if activeSess != nil {
		found := false
		for _, e := range entries {
			if e.UserID == activeSess.UserID.String() && e.SessionID == activeSess.ID.String() {
				found = true
				break
			}
		}
		if !found {
			if u, err := h.service.GetUser(c.Request.Context(), activeSess.UserID); err == nil {
				entries = sessions.UpsertJarEntry(entries, sessions.AccountJarEntry{
					UserID:    u.ID.String(),
					SessionID: activeSess.ID.String(),
					Email:     u.Email,
					Name:      u.Name,
					AvatarURL: u.AvatarURL,
				})
				h.writeJar(c, deviceID, entries)
			}
		}
	}

	return entries, activeSess
}

func (h *Handler) writeJar(c *gin.Context, deviceID string, entries []sessions.AccountJarEntry) {
	if h.sessions == nil || deviceID == "" {
		return
	}
	if len(entries) == 0 {
		sessions.SetAccountsJarCookie(c, h.cfg, "")
		return
	}
	token, err := sessions.SignAccountsJar(h.sessions.KeyRing(), deviceID, entries, h.cfg.AccountsCookieTTL)
	if err != nil {
		return
	}
	sessions.SetAccountsJarCookie(c, h.cfg, token)
}

// PasswordForgot requests a password reset link
// @Summary      Forgot password
// @Description  Send a password reset email to the user
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        request body PasswordForgotRequest true "Forgot password payload"
// @Success      200  {object}  httpx.Response{data=map[string]bool}
// @Router       /auth/password/forgot [post]
func (h *Handler) PasswordForgot(c *gin.Context) {
	var req PasswordForgotRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	_ = h.service.SendPasswordReset(c.Request.Context(), req.Email)
	httpx.Respond(c, http.StatusOK, gin.H{"sent": true})
}

// PasswordReset resets the password
// @Summary      Reset password
// @Description  Reset password using the token from the reset email
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        request body PasswordResetRequest true "Reset password payload"
// @Success      200  {object}  httpx.Response{data=map[string]bool}
// @Failure      400  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /auth/password/reset [post]
func (h *Handler) PasswordReset(c *gin.Context) {
	var req PasswordResetRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	if err := h.service.ResetPassword(c.Request.Context(), req.Token, req.NewPassword); err != nil {
		h.handleError(c, err)
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		Action:    audit.ActionPasswordReset,
		Status:    audit.StatusSuccess,
		IPAddress: c.ClientIP(),
		UserAgent: c.GetHeader("User-Agent"),
	})

	httpx.Respond(c, http.StatusOK, gin.H{"reset": true})
}

// PasswordChange changes the user password
// @Summary      Change password
// @Description  Change password for an authenticated user
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        request body PasswordChangeRequest true "Change password payload"
// @Success      200  {object}  httpx.Response{data=map[string]bool}
// @Failure      401  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /auth/password/change [post]
func (h *Handler) PasswordChange(c *gin.Context) {
	var req PasswordChangeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	userID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	var currentSessionID uuid.UUID
	if sidVal, ok := c.Get(ctxkeys.SessionIDKey); ok {
		if parsed, err := uuid.Parse(sidVal.(string)); err == nil {
			currentSessionID = parsed
		}
	}

	if err := h.service.ChangePassword(c.Request.Context(), userID, currentSessionID, req.CurrentPassword, req.NewPassword); err != nil {
		h.handleError(c, err)
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &userID,
		Action:      audit.ActionPasswordChanged,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
	})

	httpx.Respond(c, http.StatusOK, gin.H{"updated": true})
}

// PasswordSet sets the password for the first time
// @Summary      Set password
// @Description  Set password for a user who doesn't have one (e.g. OAuth only)
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        request body PasswordSetRequest true "Set password payload"
// @Success      200  {object}  httpx.Response{data=map[string]bool}
// @Failure      401  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /auth/password/set [post]
func (h *Handler) PasswordSet(c *gin.Context) {
	var req PasswordSetRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	userID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	var currentSessionID uuid.UUID
	if sidVal, ok := c.Get(ctxkeys.SessionIDKey); ok {
		if parsed, err := uuid.Parse(sidVal.(string)); err == nil {
			currentSessionID = parsed
		}
	}

	if err := h.service.SetPassword(c.Request.Context(), userID, req.Password, currentSessionID); err != nil {
		h.handleError(c, err)
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &userID,
		Action:      audit.ActionPasswordChanged,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
		Metadata:    map[string]any{"initial_set": true},
	})

	httpx.Respond(c, http.StatusOK, gin.H{"updated": true})
}

// EmailVerify verifies user email
// @Summary      Verify email
// @Description  Verify email using the token from the verification email
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        request body EmailVerifyRequest true "Email verify payload"
// @Success      200  {object}  httpx.Response{data=map[string]bool}
// @Router       /auth/email/verify [post]
func (h *Handler) EmailVerify(c *gin.Context) {
	var req EmailVerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	cookieDeviceID := sessions.ReadDeviceCookie(c, h.cfg)
	res, err := h.service.VerifyEmail(c.Request.Context(), req.Token, cookieDeviceID, c.ClientIP(), c.GetHeader("User-Agent"))
	if err != nil {
		h.handleError(c, err)
		return
	}

	keepActive := res.KeepActive || req.KeepActive
	resp := gin.H{
		"verified":         res.Verified,
		"already_verified": res.AlreadyVerified,
		"email_change":     res.EmailChange,
		"signed_in":        false,
		"keep_active":      keepActive,
	}
	if res.Tx != "" {
		resp["tx"] = res.Tx
	}
	if res.TxExpired {
		resp["tx_expired"] = true
	}

	if res.Login != nil {
		if res.Login.Tokens != nil && res.Login.DeviceID != "" {
			h.applyLoginCookies(c, res.Login, keepActive, "password")
			resp["signed_in"] = true
			if res.Login.User != nil {
				resp["user_id"] = res.Login.User.ID.String()
			}
		} else if res.Login.DeviceID != "" {
			SetDeviceCookie(c, h.cfg, res.Login.DeviceID)
		}
		if res.Login.User != nil {
			resp["user"] = mapUser(res.Login.User)
			uid := res.Login.User.ID
			h.audit.Record(c.Request.Context(), audit.Event{
				ActorUserID: &uid,
				Action:      audit.ActionLoginSuccess,
				Status:      audit.StatusSuccess,
				IPAddress:   c.ClientIP(),
				UserAgent:   c.GetHeader("User-Agent"),
				Metadata:    map[string]any{"via": "email_verify", "mfa_required": res.Login.MFARequired},
			})
		}
		if res.Login.MFARequired {
			resp["mfa_required"] = true
			resp["mfa_token"] = res.Login.MFAToken
			resp["mfa_methods"] = res.Login.MFAMethods
		}
	}

	httpx.Respond(c, http.StatusOK, resp)
}

// EmailVerificationStatus polls and atomically claims a verified email session from the originating browser tab.
func (h *Handler) EmailVerificationStatus(c *gin.Context) {
	var req EmailVerificationStatusRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	cookieDeviceID := sessions.ReadDeviceCookie(c, h.cfg)
	res, err := h.service.CheckAndClaimEmailVerification(c.Request.Context(), req.PollToken, cookieDeviceID, c.ClientIP(), c.GetHeader("User-Agent"))
	if err != nil {
		h.handleError(c, err)
		return
	}

	resp := gin.H{
		"status":      res.Status,
		"signed_in":   false,
		"keep_active": res.KeepActive,
	}
	if res.Tx != "" {
		resp["tx"] = res.Tx
	}
	if res.TxExpired {
		resp["tx_expired"] = true
	}

	if res.Login != nil {
		if res.Login.Tokens != nil && res.Login.DeviceID != "" {
			h.applyLoginCookies(c, res.Login, res.KeepActive, "password")
			resp["signed_in"] = true
			if res.Login.User != nil {
				resp["user_id"] = res.Login.User.ID.String()
			}
		} else if res.Login.DeviceID != "" {
			SetDeviceCookie(c, h.cfg, res.Login.DeviceID)
		}
		if res.Login.User != nil {
			resp["user"] = mapUser(res.Login.User)
			uid := res.Login.User.ID
			h.audit.Record(c.Request.Context(), audit.Event{
				ActorUserID: &uid,
				Action:      audit.ActionLoginSuccess,
				Status:      audit.StatusSuccess,
				IPAddress:   c.ClientIP(),
				UserAgent:   c.GetHeader("User-Agent"),
				Metadata:    map[string]any{"via": "email_verify_poll", "mfa_required": res.Login.MFARequired},
			})
		}
		if res.Login.MFARequired {
			resp["mfa_required"] = true
			resp["mfa_token"] = res.Login.MFAToken
			resp["mfa_methods"] = res.Login.MFAMethods
		}
	}

	httpx.Respond(c, http.StatusOK, resp)
}

// EmailResend resends the verification email
// @Summary      Resend verification email
// @Description  Resend the email verification link to the user
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        request body EmailResendRequest true "Email resend payload"
// @Success      200  {object}  httpx.Response{data=map[string]bool}
// @Router       /auth/email/resend [post]
func (h *Handler) EmailResend(c *gin.Context) {
	var req EmailResendRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	deviceID := sessions.ReadDeviceCookie(c, h.cfg)
	newPollToken, _ := h.service.ResendVerification(c.Request.Context(), req.Email, deviceID, req.Tx, req.KeepActive, req.PollToken)
	resp := gin.H{"sent": true}
	if newPollToken != "" {
		resp["poll_token"] = newPollToken
	}
	httpx.Respond(c, http.StatusOK, resp)
}

// EmailUpdate updates the user email
// @Summary      Update email
// @Description  Update user email address and send new verification link
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        request body EmailUpdateRequest true "Email update payload"
// @Success      200  {object}  httpx.Response{data=map[string]bool}
// @Failure      401  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /auth/email/update [post]
func (h *Handler) EmailUpdate(c *gin.Context) {
	var req EmailUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_payload", err.Error(), nil)
		return
	}

	userID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	if err := h.service.UpdateEmail(c.Request.Context(), userID, req.Email, req.CurrentPassword); err != nil {
		h.handleError(c, err)
		return
	}

	httpx.Respond(c, http.StatusOK, gin.H{"updated": true})
}

// Me returns the current user profile
// @Summary      Get current user
// @Description  Get the profile of the currently authenticated user, including connected clients
// @Tags         auth
// @Produce      json
// @Success      200  {object}  httpx.Response{data=UserResponse}
// @Failure      401  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /auth/me [get]
func (h *Handler) Me(c *gin.Context) {
	userID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	profile, err := h.service.GetProfile(c.Request.Context(), userID)
	if err != nil {
		httpx.RespondError(c, http.StatusNotFound, "user_not_found", "user not found", nil)
		return
	}

	httpx.Respond(c, http.StatusOK, mapProfile(profile))
}

// DisconnectClient disconnects the current user from a client
// @Summary      Disconnect client
// @Description  Disconnect the current user from a client and revoke all client tokens
// @Tags         auth
// @Produce      json
// @Param        id path string true "Client UUID"
// @Success      200  {object}  httpx.Response{data=map[string]bool}
// @Failure      400  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Failure      401  {object}  httpx.Response{error=httpx.ErrorResponse}
// @Router       /auth/me/clients/{id} [delete]
func (h *Handler) DisconnectClient(c *gin.Context) {
	userID, err := getUserID(c)
	if err != nil {
		httpx.RespondError(c, http.StatusUnauthorized, "session_missing", "authentication required", nil)
		return
	}

	clientID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		httpx.RespondError(c, http.StatusBadRequest, "invalid_id", "invalid client id", nil)
		return
	}

	if err := h.service.DisconnectClient(c.Request.Context(), userID, clientID); err != nil {
		httpx.RespondError(c, http.StatusInternalServerError, "disconnect_failed", "failed to disconnect client", nil)
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		ActorUserID: &userID,
		ClientID:    &clientID,
		Action:      audit.ActionOIDCAppDisconnected,
		Status:      audit.StatusSuccess,
		IPAddress:   c.ClientIP(),
		UserAgent:   c.GetHeader("User-Agent"),
	})

	httpx.Respond(c, http.StatusOK, gin.H{"disconnected": true})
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
	case ErrUserExists:
		httpx.RespondError(c, http.StatusConflict, "user_exists", err.Error(), nil)
	case ErrInvalidCredentials:
		httpx.RespondError(c, http.StatusUnauthorized, "invalid_credentials", err.Error(), nil)
	case ErrPasswordDisabled:
		httpx.RespondError(c, http.StatusForbidden, "password_disabled", err.Error(), nil)
	case ErrPasswordAlreadySet:
		httpx.RespondError(c, http.StatusConflict, "password_already_set", err.Error(), nil)
	case ErrEmailNotVerified:
		httpx.RespondError(c, http.StatusForbidden, "email_not_verified", err.Error(), nil)
	case ErrMFANotConfigured:
		httpx.RespondError(c, http.StatusBadRequest, "mfa_not_configured", err.Error(), nil)
	case ErrMFATriggerCooldown:
		httpx.RespondError(c, http.StatusTooManyRequests, "rate_limited", err.Error(), nil)
	case ErrServiceUnavailable:
		httpx.RespondError(c, http.StatusServiceUnavailable, "service_unavailable", err.Error(), nil)
	case mfa.ErrInvalidCode:
		httpx.RespondError(c, http.StatusBadRequest, "mfa_invalid_code", err.Error(), nil)
	case tokens.ErrTokenInvalid:
		httpx.RespondError(c, http.StatusBadRequest, "token_invalid", err.Error(), nil)
	case sessions.ErrDeviceMismatch:
		httpx.RespondError(c, http.StatusUnauthorized, "device_mismatch", err.Error(), nil)
	case sessions.ErrSessionExpired:
		httpx.RespondError(c, http.StatusUnauthorized, "session_expired", err.Error(), nil)
	case sessions.ErrSessionInvalid:
		httpx.RespondError(c, http.StatusUnauthorized, "session_invalid", err.Error(), nil)
	default:
		httpx.RespondError(c, http.StatusBadRequest, "auth_error", err.Error(), nil)
	}
}
