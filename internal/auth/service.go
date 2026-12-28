package auth

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"

	"kael/internal/clients"
	"kael/internal/config"
	"kael/internal/email"
	"kael/internal/mfa"
	"kael/internal/security"
	"kael/internal/sessions"
	"kael/internal/tokens"
	"kael/internal/users"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	emailVerificationTTL               = 24 * time.Hour
	emailVerificationClaimWindow       = 15 * time.Minute
	emailVerificationIdempotencyWindow = 2 * time.Minute
	passwordResetTTL                   = 30 * time.Minute
)

var (
	ErrUserExists         = errors.New("user already exists")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrPasswordDisabled   = errors.New("password login disabled")
	ErrPasswordAlreadySet = errors.New("password already set")
	ErrMFARequired        = errors.New("mfa required")
	ErrMFANotConfigured   = errors.New("mfa not configured")
	ErrMFATriggerCooldown = errors.New("please wait before requesting another verification code")
	ErrServiceUnavailable = errors.New("service temporarily unavailable")
	ErrEmailNotVerified   = errors.New("email not verified")
)

type UserStore interface {
	FindByEmail(ctx context.Context, email string) (*users.User, error)
	FindByID(ctx context.Context, id uuid.UUID) (*users.User, error)
	VerifyEmail(ctx context.Context, userID uuid.UUID) error
	SetPendingEmail(ctx context.Context, userID uuid.UUID, pendingEmail string) error
	ConfirmPendingEmail(ctx context.Context, userID uuid.UUID, newEmail string) error
	SetPassword(ctx context.Context, userID uuid.UUID, hash string, enabled bool) error
	UpdateLastLogin(ctx context.Context, userID uuid.UUID) error
}

type AuthTxStore interface {
	CreateUserWithVerification(ctx context.Context, params users.CreateUserParams, verifyParams tokens.CreateEmailVerificationParams, emailPayload email.TaskPayload) (*users.User, error)
	CreatePasswordResetWithEmail(ctx context.Context, userID uuid.UUID, tokenHash string, expiresAt time.Time, emailPayload email.TaskPayload) error
	StageEmailChangeWithEmail(ctx context.Context, userID uuid.UUID, targetEmail string, tokenHash string, expiresAt time.Time, emailPayload email.TaskPayload) error
	CreateEmailVerificationWithEmail(ctx context.Context, verifyParams tokens.CreateEmailVerificationParams, emailPayload email.TaskPayload) error
}

type SessionManager interface {
	Create(ctx context.Context, userID uuid.UUID, deviceID string, ipAddress string, userAgent string) (*sessions.Session, *sessions.TokenPair, error)
	ValidateAndRotateRefresh(ctx context.Context, refreshToken string, cookieDeviceID string) (*sessions.Session, *sessions.TokenPair, error)
	Revoke(ctx context.Context, userID uuid.UUID, sessionID uuid.UUID) error
	RevokeAll(ctx context.Context, userID uuid.UUID) error
	RevokeAllExcept(ctx context.Context, userID uuid.UUID, keepSessionID uuid.UUID) error
}

type TokenStore interface {
	ConsumeEmailVerification(ctx context.Context, tokenHash string, cookieDeviceID string, idempotencyWindow time.Duration) (*tokens.EmailVerificationToken, error)
	PollAndClaimEmailVerification(ctx context.Context, pollTokenHash string, cookieDeviceID string, claimWindow time.Duration) (*tokens.EmailVerificationPollResult, error)
	ValidatePollToken(ctx context.Context, pollTokenHash string, userID uuid.UUID, cookieDeviceID string, claimWindow time.Duration) (bool, error)
	ConsumePasswordReset(ctx context.Context, tokenHash string) (uuid.UUID, error)
	RevokePendingPasswordResetTokens(ctx context.Context, userID uuid.UUID) error
}

type TxChecker interface {
	IsTransactionActive(ctx context.Context, txID string) bool
}

type MFAService interface {
	ListEnabledMethods(ctx context.Context, userID uuid.UUID) ([]string, error)
	StartChallenge(ctx context.Context, userID uuid.UUID, userEmail string, deviceID string, ipAddress string, userAgent string) (*mfa.ChallengeStartResult, error)
	VerifyChallenge(ctx context.Context, challengeToken string, factor string, code string, cookieDeviceID string) (*mfa.ChallengeVerifyResult, error)
	TriggerChallenge(ctx context.Context, challengeToken string, factor string, cookieDeviceID string) error
}

type BackChannelLogoutNotifier interface {
	NotifyBackChannelLogoutForUserClient(ctx context.Context, userID uuid.UUID, clientPK uuid.UUID)
}

type Deps struct {
	Config            *config.Config
	Users             UserStore
	TxStore           AuthTxStore
	Sessions          SessionManager
	MFA               MFAService
	Tokens            TokenStore
	OAuthLister       OAuthProviderLister
	ClientConnections ClientConnectionStore
	OIDCTokens        OIDCTokenRevoker
	BackChannelLogout BackChannelLogoutNotifier
	UserSync          UserIdentitySync
	TxChecker         TxChecker
}

type Service struct {
	cfg               *config.Config
	usersRepo         UserStore
	txStore           AuthTxStore
	sessions          SessionManager
	mfa               MFAService
	tokensRepo        TokenStore
	oauthLister       OAuthProviderLister
	clientConnections ClientConnectionStore
	oidcTokens        OIDCTokenRevoker
	backChannelLogout BackChannelLogoutNotifier
	userSync          UserIdentitySync
	txChecker         TxChecker
}

type UserIdentitySync interface {
	OnUserCreated(ctx context.Context, userID uuid.UUID, email string) error
	OnUserEmailChanged(ctx context.Context, userID uuid.UUID, newEmail string) error
}

type OAuthProviderLister interface {
	ListProvidersByUser(ctx context.Context, userID uuid.UUID) ([]string, error)
}

type ClientConnectionStore interface {
	ListConnectedByUser(ctx context.Context, userID uuid.UUID) ([]clients.ConnectedClient, error)
	RemoveMember(ctx context.Context, clientPK uuid.UUID, userID uuid.UUID) error
}

type OIDCTokenRevoker interface {
	RevokeTokensByUserAndClient(ctx context.Context, userID uuid.UUID, clientPK uuid.UUID) error
	DeleteConsent(ctx context.Context, userID uuid.UUID, clientPK uuid.UUID) error
}

type Profile struct {
	User          *users.User
	MFAEnabled    []string
	OAuthAccounts []string
	Clients       []clients.ConnectedClient
}

type LoginResult struct {
	User        *users.User
	SessionID   uuid.UUID
	MFARequired bool
	MFAToken    string
	MFAMethods  []string
	Tokens      *sessions.TokenPair
	DeviceID    string
}

type SignupResult struct {
	User      *users.User
	DeviceID  string
	PollToken string
}

type VerifyEmailResult struct {
	Verified        bool
	AlreadyVerified bool
	EmailChange     bool
	Tx              string
	TxExpired       bool
	KeepActive      bool
	Login           *LoginResult
}

type VerificationStatusResult struct {
	Status     string // "pending", "verified", "already_claimed", "expired"
	Tx         string
	TxExpired  bool
	KeepActive bool
	Login      *LoginResult
}

func NewService(deps Deps) *Service {
	return &Service{
		cfg:               deps.Config,
		usersRepo:         deps.Users,
		txStore:           deps.TxStore,
		sessions:          deps.Sessions,
		mfa:               deps.MFA,
		tokensRepo:        deps.Tokens,
		oauthLister:       deps.OAuthLister,
		clientConnections: deps.ClientConnections,
		oidcTokens:        deps.OIDCTokens,
		backChannelLogout: deps.BackChannelLogout,
		userSync:          deps.UserSync,
		txChecker:         deps.TxChecker,
	}
}

func (s *Service) GetUser(ctx context.Context, userID uuid.UUID) (*users.User, error) {
	return s.usersRepo.FindByID(ctx, userID)
}

func (s *Service) GetProfile(ctx context.Context, userID uuid.UUID) (*Profile, error) {
	user, err := s.usersRepo.FindByID(ctx, userID)
	if err != nil {
		return nil, err
	}

	mfaMethods, err := s.mfa.ListEnabledMethods(ctx, userID)
	if err != nil {
		return nil, err
	}

	providers, err := s.oauthLister.ListProvidersByUser(ctx, userID)
	if err != nil {
		return nil, err
	}

	var connected []clients.ConnectedClient
	if s.clientConnections != nil {
		connected, err = s.clientConnections.ListConnectedByUser(ctx, userID)
		if err != nil {
			return nil, err
		}
	}

	return &Profile{
		User:          user,
		MFAEnabled:    mfaMethods,
		OAuthAccounts: providers,
		Clients:       connected,
	}, nil
}

func (s *Service) DisconnectClient(ctx context.Context, userID uuid.UUID, clientID uuid.UUID) error {
	if s.oidcTokens == nil || s.clientConnections == nil {
		return errors.New("client disconnect not configured")
	}
	if err := s.oidcTokens.RevokeTokensByUserAndClient(ctx, userID, clientID); err != nil {
		return err
	}
	if err := s.oidcTokens.DeleteConsent(ctx, userID, clientID); err != nil {
		return err
	}
	if s.backChannelLogout != nil {
		s.backChannelLogout.NotifyBackChannelLogoutForUserClient(ctx, userID, clientID)
	}
	return s.clientConnections.RemoveMember(ctx, clientID, userID)
}

func (s *Service) Signup(ctx context.Context, req SignupRequest, deviceID string) (*SignupResult, error) {
	if err := security.ValidatePassword(req.Password); err != nil {
		return nil, err
	}
	if _, err := s.usersRepo.FindByEmail(ctx, req.Email); err == nil {
		return nil, ErrUserExists
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	deviceID, err := s.ensureDeviceID(deviceID)
	if err != nil {
		return nil, err
	}

	passwordHash, err := security.HashPassword(req.Password, s.cfg.BcryptCost)
	if err != nil {
		return nil, err
	}

	verifyToken, err := security.GenerateToken(32)
	if err != nil {
		return nil, err
	}
	verifyHash := security.HashToken(verifyToken)
	verifyExpires := time.Now().Add(emailVerificationTTL)

	pollToken, err := security.GenerateToken(32)
	if err != nil {
		return nil, err
	}
	pollHash := security.HashToken(pollToken)

	txClean := strings.TrimSpace(req.Tx)
	verifyURL := s.buildVerifyEmailURL(verifyToken, txClean)
	emailPayload := email.TaskPayload{
		To:      req.Email,
		Subject: "Verify your email",
		Text:    fmt.Sprintf("Verify your email: %s", verifyURL),
	}

	var name *string
	if req.Name != "" {
		name = &req.Name
	}
	var deviceIDPtr *string
	if deviceID != "" {
		deviceIDPtr = &deviceID
	}
	var txIDPtr *string
	if txClean != "" {
		txIDPtr = &txClean
	}

	user, err := s.txStore.CreateUserWithVerification(ctx, users.CreateUserParams{
		Email:           req.Email,
		EmailVerified:   false,
		PasswordHash:    &passwordHash,
		PasswordEnabled: true,
		Name:            name,
	}, tokens.CreateEmailVerificationParams{
		TokenHash:     verifyHash,
		ExpiresAt:     verifyExpires,
		DeviceID:      deviceIDPtr,
		TxID:          txIDPtr,
		KeepActive:    req.KeepActive,
		PollTokenHash: &pollHash,
	}, emailPayload)
	if err != nil {
		return nil, err
	}

	// Do not bind pre-registration RBAC assignments until the user verifies email ownership.
	return &SignupResult{
		User:      user,
		DeviceID:  deviceID,
		PollToken: pollToken,
	}, nil
}

// dummyBcryptHash is used to equalize timing when Login is called for a non-existent email.
var dummyBcryptHash = "$2a$12$C6UzMDM.H6dfI/f/IKcEeO7e1nF1u5f/7S0u7R2u8l8l8l8l8l8l8"

func (s *Service) Login(ctx context.Context, req LoginRequest, deviceID string, ipAddress string, userAgent string) (*LoginResult, error) {
	user, err := s.usersRepo.FindByEmail(ctx, req.Email)
	if err != nil {
		_ = security.ComparePassword(dummyBcryptHash, req.Password)
		return nil, ErrInvalidCredentials
	}
	if !user.PasswordEnabled || user.PasswordHash == nil {
		return nil, ErrPasswordDisabled
	}

	if err := security.ComparePassword(*user.PasswordHash, req.Password); err != nil {
		return nil, ErrInvalidCredentials
	}

	return s.CompleteLogin(ctx, user, deviceID, ipAddress, userAgent)
}

func (s *Service) CompleteLogin(ctx context.Context, user *users.User, deviceID string, ipAddress string, userAgent string) (*LoginResult, error) {
	deviceID, err := s.ensureDeviceID(deviceID)
	if err != nil {
		return nil, err
	}

	if !user.EmailVerified {
		return nil, ErrEmailNotVerified
	}

	_ = s.usersRepo.UpdateLastLogin(ctx, user.ID)

	challenge, err := s.mfa.StartChallenge(ctx, user.ID, user.Email, deviceID, ipAddress, userAgent)
	if err != nil {
		return nil, mapMFAError(err)
	}
	if challenge == nil {
		sess, pair, err := s.sessions.Create(ctx, user.ID, deviceID, ipAddress, userAgent)
		if err != nil {
			return nil, err
		}
		return &LoginResult{
			User:      user,
			SessionID: sess.ID,
			Tokens:    pair,
			DeviceID:  deviceID,
		}, nil
	}

	return &LoginResult{
		User:        user,
		MFARequired: true,
		MFAToken:    challenge.Token,
		MFAMethods:  challenge.Methods,
		DeviceID:    deviceID,
	}, nil
}

func (s *Service) VerifyMFA(ctx context.Context, challengeToken string, factor string, code string, cookieDeviceID string) (*LoginResult, error) {
	res, err := s.mfa.VerifyChallenge(ctx, challengeToken, factor, code, cookieDeviceID)
	if err != nil {
		return nil, mapMFAError(err)
	}

	user, err := s.usersRepo.FindByID(ctx, res.UserID)
	if err != nil {
		return nil, err
	}
	if !user.EmailVerified {
		return nil, ErrEmailNotVerified
	}

	if !res.Consumed {
		return &LoginResult{
			User:        user,
			MFARequired: true,
			MFAToken:    challengeToken,
			MFAMethods:  res.RemainingMethods,
			DeviceID:    res.DeviceID,
		}, nil
	}

	if res.DeviceID == "" {
		return nil, ErrMFANotConfigured
	}

	sess, pair, err := s.sessions.Create(ctx, res.UserID, res.DeviceID, res.IPAddress, res.UserAgent)
	if err != nil {
		return nil, err
	}

	return &LoginResult{
		User:      user,
		SessionID: sess.ID,
		Tokens:    pair,
		DeviceID:  res.DeviceID,
	}, nil
}

func (s *Service) TriggerMFA(ctx context.Context, challengeToken string, factor string, cookieDeviceID string) error {
	if err := s.mfa.TriggerChallenge(ctx, challengeToken, factor, cookieDeviceID); err != nil {
		return mapMFAError(err)
	}
	return nil
}

func mapMFAError(err error) error {
	switch {
	case errors.Is(err, mfa.ErrDeviceMismatch):
		return sessions.ErrDeviceMismatch
	case errors.Is(err, mfa.ErrTriggerCooldown):
		return ErrMFATriggerCooldown
	case errors.Is(err, mfa.ErrServiceUnavailable):
		return ErrServiceUnavailable
	case errors.Is(err, mfa.ErrNotConfigured):
		return ErrMFANotConfigured
	default:
		return err
	}
}

func (s *Service) Refresh(ctx context.Context, refreshToken string, deviceID string) (*LoginResult, error) {
	session, pair, err := s.sessions.ValidateAndRotateRefresh(ctx, refreshToken, deviceID)
	if err != nil {
		return nil, err
	}
	user, err := s.usersRepo.FindByID(ctx, session.UserID)
	if err != nil {
		return nil, err
	}
	return &LoginResult{
		User:      user,
		SessionID: session.ID,
		Tokens:    pair,
		DeviceID:  deviceID,
	}, nil
}

func (s *Service) ensureDeviceID(deviceID string) (string, error) {
	if deviceID != "" {
		return deviceID, nil
	}
	return security.GenerateToken(24)
}

func (s *Service) Logout(ctx context.Context, userID uuid.UUID, sessionID uuid.UUID) error {
	return s.sessions.Revoke(ctx, userID, sessionID)
}

func (s *Service) SendPasswordReset(ctx context.Context, emailAddr string) error {
	user, err := s.usersRepo.FindByEmail(ctx, emailAddr)
	if err != nil {
		return nil
	}
	if !user.PasswordEnabled {
		return nil
	}

	resetToken, err := security.GenerateToken(32)
	if err != nil {
		return err
	}

	hash := security.HashToken(resetToken)
	expiresAt := time.Now().Add(passwordResetTTL)
	resetURL := fmt.Sprintf("%s/reset-password?token=%s", s.cfg.FrontendBaseURL, resetToken)
	return s.txStore.CreatePasswordResetWithEmail(ctx, user.ID, hash, expiresAt, email.TaskPayload{
		To:      user.Email,
		Subject: "Reset your password",
		Text:    fmt.Sprintf("Reset your password: %s", resetURL),
	})
}

func (s *Service) ResetPassword(ctx context.Context, token string, newPassword string) error {
	if err := security.ValidatePassword(newPassword); err != nil {
		return err
	}
	hash := security.HashToken(token)
	userID, err := s.tokensRepo.ConsumePasswordReset(ctx, hash)
	if err != nil {
		return err
	}

	passwordHash, err := security.HashPassword(newPassword, s.cfg.BcryptCost)
	if err != nil {
		return err
	}

	if err := s.usersRepo.SetPassword(ctx, userID, passwordHash, true); err != nil {
		return err
	}

	_ = s.tokensRepo.RevokePendingPasswordResetTokens(ctx, userID)
	_ = s.sessions.RevokeAll(ctx, userID)
	return nil
}

func (s *Service) ChangePassword(ctx context.Context, userID uuid.UUID, currentSessionID uuid.UUID, current string, next string) error {
	if err := security.ValidatePassword(next); err != nil {
		return err
	}
	user, err := s.usersRepo.FindByID(ctx, userID)
	if err != nil {
		return err
	}
	if user.PasswordHash == nil {
		return ErrPasswordDisabled
	}
	if err := security.ComparePassword(*user.PasswordHash, current); err != nil {
		return ErrInvalidCredentials
	}

	passwordHash, err := security.HashPassword(next, s.cfg.BcryptCost)
	if err != nil {
		return err
	}
	if err := s.usersRepo.SetPassword(ctx, userID, passwordHash, true); err != nil {
		return err
	}

	_ = s.tokensRepo.RevokePendingPasswordResetTokens(ctx, userID)
	if currentSessionID != uuid.Nil {
		_ = s.sessions.RevokeAllExcept(ctx, userID, currentSessionID)
	} else {
		_ = s.sessions.RevokeAll(ctx, userID)
	}
	return nil
}

func (s *Service) SetPassword(ctx context.Context, userID uuid.UUID, password string, currentSessionID ...uuid.UUID) error {
	if err := security.ValidatePassword(password); err != nil {
		return err
	}
	user, err := s.usersRepo.FindByID(ctx, userID)
	if err != nil {
		return err
	}
	if user.PasswordEnabled {
		return ErrPasswordAlreadySet
	}
	passwordHash, err := security.HashPassword(password, s.cfg.BcryptCost)
	if err != nil {
		return err
	}
	if err := s.usersRepo.SetPassword(ctx, userID, passwordHash, true); err != nil {
		return err
	}
	if s.sessions != nil {
		if len(currentSessionID) > 0 && currentSessionID[0] != uuid.Nil {
			_ = s.sessions.RevokeAllExcept(ctx, userID, currentSessionID[0])
		} else {
			_ = s.sessions.RevokeAll(ctx, userID)
		}
	}
	return nil
}

func (s *Service) VerifyEmail(ctx context.Context, token string, cookieDeviceID string, ipAddress string, userAgent string) (*VerifyEmailResult, error) {
	hash := security.HashToken(token)
	consumed, err := s.tokensRepo.ConsumeEmailVerification(ctx, hash, cookieDeviceID, emailVerificationIdempotencyWindow)
	if err != nil {
		return nil, err
	}
	if consumed.TargetEmail != nil && *consumed.TargetEmail != "" {
		if err := s.usersRepo.ConfirmPendingEmail(ctx, consumed.UserID, *consumed.TargetEmail); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, tokens.ErrTokenInvalid
			}
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return nil, ErrUserExists
			}
			return nil, err
		}
		if s.userSync != nil {
			if err := s.userSync.OnUserEmailChanged(ctx, consumed.UserID, *consumed.TargetEmail); err != nil {
				log.Printf("auth verify_email: failed to sync RBAC email for %s: %v", consumed.UserID, err)
			}
		}
		// Revoke active sessions upon email change confirmation so any hijacked session is terminated.
		if s.sessions != nil {
			_ = s.sessions.RevokeAll(ctx, consumed.UserID)
		}
		return &VerifyEmailResult{Verified: true, EmailChange: true}, nil
	}

	res := &VerifyEmailResult{
		Verified:        true,
		AlreadyVerified: consumed.AlreadyVerified,
		KeepActive:      consumed.KeepActive,
	}
	res.Tx, res.TxExpired = s.resolveActiveTx(ctx, consumed.TxID)

	if consumed.AlreadyVerified {
		return res, nil
	}

	if err := s.usersRepo.VerifyEmail(ctx, consumed.UserID); err != nil {
		return nil, err
	}

	verifiedUser, userErr := s.usersRepo.FindByID(ctx, consumed.UserID)
	if userErr == nil && verifiedUser != nil && s.userSync != nil {
		if err := s.userSync.OnUserCreated(ctx, verifiedUser.ID, verifiedUser.Email); err != nil {
			log.Printf("auth verify_email: failed to bind pending user assignments for %s: %v", verifiedUser.ID, err)
		}
	}

	// Only auto-sign in when this link tab atomically claimed the token on the same browser
	// that initiated signup (matching HttpOnly kael_device_id cookie).
	if consumed.ClaimedByCaller && cookieDeviceID != "" {
		if userErr == nil && verifiedUser != nil {
			verifiedUser.EmailVerified = true
			if loginResult, err := s.CompleteLogin(ctx, verifiedUser, cookieDeviceID, ipAddress, userAgent); err == nil {
				res.Login = loginResult
			}
		}
	}

	return res, nil
}

func (s *Service) CheckAndClaimEmailVerification(ctx context.Context, pollToken string, cookieDeviceID string, ipAddress string, userAgent string) (*VerificationStatusResult, error) {
	if strings.TrimSpace(pollToken) == "" || cookieDeviceID == "" {
		return nil, tokens.ErrTokenInvalid
	}
	pollHash := security.HashToken(pollToken)
	pollRes, err := s.tokensRepo.PollAndClaimEmailVerification(ctx, pollHash, cookieDeviceID, emailVerificationClaimWindow)
	if err != nil {
		return nil, err
	}

	res := &VerificationStatusResult{
		Status:     pollRes.Status,
		KeepActive: pollRes.KeepActive,
	}
	if pollRes.Status != "verified" {
		return res, nil
	}

	res.Tx, res.TxExpired = s.resolveActiveTx(ctx, pollRes.TxID)

	user, err := s.usersRepo.FindByID(ctx, pollRes.UserID)
	if err != nil {
		return nil, err
	}
	user.EmailVerified = true
	loginResult, err := s.CompleteLogin(ctx, user, cookieDeviceID, ipAddress, userAgent)
	if err != nil {
		return nil, err
	}
	res.Login = loginResult
	return res, nil
}

func (s *Service) ResendVerification(ctx context.Context, emailAddr string, deviceID string, txID string, keepActive bool, existingPollToken string) (string, error) {
	user, err := s.usersRepo.FindByEmail(ctx, emailAddr)
	if err != nil {
		return "", nil
	}
	if user.EmailVerified {
		return "", nil
	}

	// Security: only bind device_id + issue a new poll_token when the caller proves
	// possession of an active, device-matching poll_token from signup. Public unauthenticated
	// resends still verify the email but cannot claim passwordless auto-login.
	bindDevice := false
	if existingPollToken != "" && deviceID != "" {
		ok, err := s.tokensRepo.ValidatePollToken(ctx, security.HashToken(existingPollToken), user.ID, deviceID, emailVerificationClaimWindow)
		if err == nil && ok {
			bindDevice = true
		}
	}

	return s.sendVerificationEmail(ctx, user, deviceID, txID, keepActive, bindDevice)
}

func (s *Service) UpdateEmail(ctx context.Context, userID uuid.UUID, emailAddr string, currentPassword ...string) error {
	emailAddr = strings.TrimSpace(emailAddr)
	user, err := s.usersRepo.FindByID(ctx, userID)
	if err != nil {
		return err
	}
	if user.PasswordEnabled && user.PasswordHash != nil {
		pw := ""
		if len(currentPassword) > 0 {
			pw = currentPassword[0]
		}
		if pw == "" || security.ComparePassword(*user.PasswordHash, pw) != nil {
			return ErrInvalidCredentials
		}
	}
	if strings.EqualFold(user.Email, emailAddr) {
		return nil
	}
	if existing, err := s.usersRepo.FindByEmail(ctx, emailAddr); err == nil {
		if existing.ID != userID {
			return ErrUserExists
		}
	}
	verifyToken, err := security.GenerateToken(32)
	if err != nil {
		return err
	}
	hash := security.HashToken(verifyToken)
	expires := time.Now().Add(emailVerificationTTL)
	verifyURL := fmt.Sprintf("%s/verify-email?token=%s", s.cfg.FrontendBaseURL, verifyToken)
	return s.txStore.StageEmailChangeWithEmail(ctx, userID, emailAddr, hash, expires, email.TaskPayload{
		To:      emailAddr,
		Subject: "Confirm your new email address",
		Text:    fmt.Sprintf("Confirm your new email address: %s", verifyURL),
	})
}

func (s *Service) sendVerificationEmail(ctx context.Context, user *users.User, deviceID string, txID string, keepActive bool, bindDevice bool) (string, error) {
	verifyToken, err := security.GenerateToken(32)
	if err != nil {
		return "", err
	}
	hash := security.HashToken(verifyToken)
	expires := time.Now().Add(emailVerificationTTL)
	txClean := strings.TrimSpace(txID)
	verifyURL := s.buildVerifyEmailURL(verifyToken, txClean)

	var deviceIDPtr *string
	var pollToken string
	var pollHashPtr *string
	if bindDevice && deviceID != "" {
		deviceIDPtr = &deviceID
		pt, err := security.GenerateToken(32)
		if err != nil {
			return "", err
		}
		pollToken = pt
		ph := security.HashToken(pt)
		pollHashPtr = &ph
	}
	var txIDPtr *string
	if txClean != "" {
		txIDPtr = &txClean
	}

	err = s.txStore.CreateEmailVerificationWithEmail(ctx, tokens.CreateEmailVerificationParams{
		UserID:        user.ID,
		TokenHash:     hash,
		ExpiresAt:     expires,
		DeviceID:      deviceIDPtr,
		TxID:          txIDPtr,
		KeepActive:    keepActive,
		PollTokenHash: pollHashPtr,
	}, email.TaskPayload{
		To:      user.Email,
		Subject: "Verify your email",
		Text:    fmt.Sprintf("Verify your email: %s", verifyURL),
	})
	if err != nil {
		return "", err
	}
	return pollToken, nil
}

func (s *Service) resolveActiveTx(ctx context.Context, txID *string) (string, bool) {
	if txID == nil || strings.TrimSpace(*txID) == "" {
		return "", false
	}
	clean := strings.TrimSpace(*txID)
	if s.txChecker == nil {
		return clean, false
	}
	if !s.txChecker.IsTransactionActive(ctx, clean) {
		return "", true
	}
	return clean, false
}

func (s *Service) buildVerifyEmailURL(verifyToken string, txID string) string {
	u := fmt.Sprintf("%s/verify-email?token=%s", s.cfg.FrontendBaseURL, url.QueryEscape(verifyToken))
	if txID != "" {
		u += "&tx=" + url.QueryEscape(txID)
	}
	return u
}
