package sessions

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"time"

	"kael/internal/config"
	"kael/internal/outbox"
	"kael/internal/ques"
	"kael/internal/security"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const lastSeenUpdateInterval = 2 * time.Minute

var (
	ErrSessionExpired   = errors.New("session expired")
	ErrSessionInvalid   = errors.New("session invalid")
	ErrTokenExpired     = errors.New("access token expired")
	ErrDeviceMismatch   = errors.New("device id mismatch")
	ErrMFAPending       = errors.New("mfa pending")
	ErrEmailNotVerified = errors.New("email not verified")
)

type TokenPair struct {
	AccessToken   string
	AccessExpiry  time.Time
	RefreshToken  string
	RefreshExpiry time.Time
}

type Service struct {
	repo       *Repository
	cfg        *config.Config
	outboxRepo *outbox.Repository
	keyRing    *KeyRing
}

func NewService(repo *Repository, cfg *config.Config, outboxRepo *outbox.Repository) *Service {
	kr, _ := NewKeyRing(cfg.AuthTokenSecret, cfg.AuthTokenPreviousSecrets)
	return &Service{repo: repo, cfg: cfg, outboxRepo: outboxRepo, keyRing: kr}
}

func (s *Service) KeyRing() *KeyRing {
	return s.keyRing
}

// ValidateSessionByID validates a specific session_id (e.g. from the signed
// browser accounts jar) against Postgres without requiring it to be the active
// access-token cookie.
func (s *Service) ValidateSessionByID(ctx context.Context, userID uuid.UUID, sessionID uuid.UUID, cookieDeviceID string) (*Session, error) {
	if userID == uuid.Nil || sessionID == uuid.Nil || cookieDeviceID == "" {
		return nil, ErrSessionInvalid
	}

	session, err := s.repo.FindByID(ctx, sessionID)
	if err != nil {
		return nil, ErrSessionInvalid
	}

	if session.UserID != userID || !session.IsActive || session.RevokedAt != nil {
		return nil, ErrSessionInvalid
	}

	if subtle.ConstantTimeCompare([]byte(session.DeviceID), []byte(cookieDeviceID)) != 1 {
		return nil, ErrDeviceMismatch
	}

	if session.MFAPending {
		return nil, ErrMFAPending
	}

	if !session.EmailVerified {
		return nil, ErrEmailNotVerified
	}

	now := time.Now()
	if s.cfg.SessionIdleTTL > 0 && now.Sub(session.LastSeenAt) > s.cfg.SessionIdleTTL {
		_ = s.repo.RevokeByIDInternal(ctx, session.ID)
		return nil, ErrSessionExpired
	}

	if now.After(session.ExpiresAt) {
		_ = s.repo.RevokeByIDInternal(ctx, session.ID)
		return nil, ErrSessionExpired
	}

	if now.Sub(session.LastSeenAt) > lastSeenUpdateInterval {
		_ = s.repo.UpdateLastSeen(ctx, session.ID)
	}
	return session, nil
}

// SwitchToSession atomically validates an active session belonging to userID on
// cookieDeviceID, rotates its refresh token hash, and returns a fresh TokenPair
// so the browser can switch its active cookies to that account.
func (s *Service) SwitchToSession(ctx context.Context, userID uuid.UUID, sessionID uuid.UUID, cookieDeviceID string) (*Session, *TokenPair, error) {
	if userID == uuid.Nil || sessionID == uuid.Nil || cookieDeviceID == "" {
		return nil, nil, ErrSessionInvalid
	}

	tx, err := s.repo.BeginTx(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	session, err := s.repo.FindByIDForUpdateTx(ctx, tx, sessionID)
	if err != nil {
		return nil, nil, ErrSessionInvalid
	}

	if session.ID != sessionID || session.UserID != userID || !session.IsActive || session.RevokedAt != nil {
		return nil, nil, ErrSessionInvalid
	}

	if subtle.ConstantTimeCompare([]byte(session.DeviceID), []byte(cookieDeviceID)) != 1 {
		return nil, nil, ErrDeviceMismatch
	}

	if session.MFAPending {
		return nil, nil, ErrMFAPending
	}

	if !session.EmailVerified {
		return nil, nil, ErrEmailNotVerified
	}

	now := time.Now()
	if s.cfg.SessionIdleTTL > 0 && now.Sub(session.LastSeenAt) > s.cfg.SessionIdleTTL {
		_ = s.repo.RevokeByIDInternalTx(ctx, tx, session.ID, now)
		_ = tx.Commit(ctx)
		return nil, nil, ErrSessionExpired
	}
	if now.After(session.ExpiresAt) {
		_ = s.repo.RevokeByIDInternalTx(ctx, tx, session.ID, now)
		_ = tx.Commit(ctx)
		return nil, nil, ErrSessionExpired
	}

	pair, err := s.mintTokenPair(session.UserID, session.ID, cookieDeviceID, now, s.cfg.SessionRefreshTTL)
	if err != nil {
		return nil, nil, err
	}

	newHash := security.HashToken(pair.RefreshToken)
	rotated, err := s.repo.RotateTokenTx(ctx, tx, session.ID, session.TokenHash, newHash, pair.RefreshExpiry, now)
	if err != nil {
		return nil, nil, err
	}
	if !rotated {
		return nil, nil, ErrSessionInvalid
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}

	return session, pair, nil
}

func (s *Service) Create(ctx context.Context, userID uuid.UUID, deviceID string, ipAddress string, userAgent string) (*Session, *TokenPair, error) {
	if deviceID == "" {
		return nil, nil, errors.New("device id required")
	}

	tx, err := s.repo.BeginTx(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	now := time.Now()
	revokedIDs, err := s.repo.RevokeActiveByUserDeviceTx(ctx, tx, userID, deviceID, now)
	if err != nil {
		return nil, nil, err
	}
	for _, sid := range revokedIDs {
		if err := s.enqueueSessionRevokedTx(ctx, tx, userID, sid); err != nil {
			return nil, nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}

	sessionID := uuid.New()
	now = time.Now()
	pair, err := s.mintTokenPair(userID, sessionID, deviceID, now, s.cfg.SessionTTL)
	if err != nil {
		return nil, nil, err
	}

	hash := security.HashToken(pair.RefreshToken)
	var ipPtr *string
	var uaPtr *string
	if ipAddress != "" {
		ipPtr = &ipAddress
	}
	if userAgent != "" {
		if len(userAgent) > 512 {
			userAgent = userAgent[:512]
		}
		uaPtr = &userAgent
	}

	session := Session{
		ID:         sessionID,
		UserID:     userID,
		DeviceID:   deviceID,
		TokenHash:  hash,
		IPAddress:  ipPtr,
		UserAgent:  uaPtr,
		ExpiresAt:  pair.RefreshExpiry,
		IsActive:   true,
		MFAPending: false,
	}

	created, err := s.repo.Create(ctx, session)
	if err != nil {
		return nil, nil, err
	}

	return created, pair, nil
}

func (s *Service) ValidateAccess(ctx context.Context, accessToken string, cookieDeviceID string) (*Session, error) {
	if accessToken == "" || cookieDeviceID == "" {
		return nil, ErrSessionInvalid
	}

	claims, err := VerifyTokenWithKeyRing(s.keyRing, accessToken, TokenTypeAccess)
	if err != nil {
		return nil, err
	}

	if subtle.ConstantTimeCompare([]byte(claims.DeviceID), []byte(cookieDeviceID)) != 1 {
		return nil, ErrDeviceMismatch
	}

	sessionID, err := uuid.Parse(claims.Sid)
	if err != nil {
		return nil, ErrSessionInvalid
	}
	userID, err := uuid.Parse(claims.Sub)
	if err != nil {
		return nil, ErrSessionInvalid
	}

	session, err := s.repo.FindByID(ctx, sessionID)
	if err != nil {
		return nil, ErrSessionInvalid
	}

	if session.UserID != userID || !session.IsActive || session.RevokedAt != nil {
		return nil, ErrSessionInvalid
	}

	if subtle.ConstantTimeCompare([]byte(session.DeviceID), []byte(cookieDeviceID)) != 1 {
		return nil, ErrDeviceMismatch
	}

	if session.MFAPending {
		return nil, ErrMFAPending
	}

	if !session.EmailVerified {
		return nil, ErrEmailNotVerified
	}

	now := time.Now()
	if s.cfg.SessionIdleTTL > 0 && now.Sub(session.LastSeenAt) > s.cfg.SessionIdleTTL {
		_ = s.repo.RevokeByIDInternal(ctx, session.ID)
		return nil, ErrSessionExpired
	}

	if now.After(session.ExpiresAt) {
		_ = s.repo.RevokeByIDInternal(ctx, session.ID)
		return nil, ErrSessionExpired
	}

	if now.Sub(session.LastSeenAt) > lastSeenUpdateInterval {
		_ = s.repo.UpdateLastSeen(ctx, session.ID)
	}
	return session, nil
}

func (s *Service) ValidateAndRotateRefresh(ctx context.Context, refreshToken string, cookieDeviceID string) (*Session, *TokenPair, error) {
	if refreshToken == "" || cookieDeviceID == "" {
		return nil, nil, ErrSessionInvalid
	}

	claims, err := VerifyTokenWithKeyRing(s.keyRing, refreshToken, TokenTypeRefresh)
	if err != nil {
		if errors.Is(err, ErrTokenExpired) {
			return nil, nil, ErrSessionExpired
		}
		return nil, nil, ErrSessionInvalid
	}

	if subtle.ConstantTimeCompare([]byte(claims.DeviceID), []byte(cookieDeviceID)) != 1 {
		return nil, nil, ErrDeviceMismatch
	}

	sessionID, err := uuid.Parse(claims.Sid)
	if err != nil {
		return nil, nil, ErrSessionInvalid
	}
	userID, err := uuid.Parse(claims.Sub)
	if err != nil {
		return nil, nil, ErrSessionInvalid
	}

	hash := security.HashToken(refreshToken)

	tx, err := s.repo.BeginTx(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	session, err := s.repo.FindByIDForUpdateTx(ctx, tx, sessionID)
	if err != nil {
		return nil, nil, ErrSessionInvalid
	}

	if session.ID != sessionID || session.UserID != userID || !session.IsActive || session.RevokedAt != nil {
		return nil, nil, ErrSessionInvalid
	}

	if subtle.ConstantTimeCompare([]byte(session.DeviceID), []byte(cookieDeviceID)) != 1 {
		return nil, nil, ErrDeviceMismatch
	}

	if subtle.ConstantTimeCompare([]byte(session.TokenHash), []byte(hash)) != 1 {
		// Refresh token reuse detected: revoke the entire session and notify OIDC clients.
		now := time.Now()
		_ = s.repo.RevokeByIDInternalTx(ctx, tx, session.ID, now)
		_ = s.enqueueSessionRevokedTx(ctx, tx, session.UserID, session.ID)
		_ = tx.Commit(ctx)
		return nil, nil, ErrSessionInvalid
	}

	if session.MFAPending {
		return nil, nil, ErrMFAPending
	}

	if !session.EmailVerified {
		return nil, nil, ErrEmailNotVerified
	}

	now := time.Now()
	if now.After(session.ExpiresAt) || (s.cfg.SessionIdleTTL > 0 && now.Sub(session.LastSeenAt) > s.cfg.SessionIdleTTL) {
		_ = s.repo.RevokeByIDInternalTx(ctx, tx, session.ID, now)
		_ = tx.Commit(ctx)
		return nil, nil, ErrSessionExpired
	}

	pair, err := s.mintTokenPair(session.UserID, session.ID, cookieDeviceID, now, s.cfg.SessionRefreshTTL)
	if err != nil {
		return nil, nil, err
	}

	newHash := security.HashToken(pair.RefreshToken)
	rotated, err := s.repo.RotateTokenTx(ctx, tx, session.ID, hash, newHash, pair.RefreshExpiry, now)
	if err != nil {
		return nil, nil, err
	}
	if !rotated {
		return nil, nil, ErrSessionInvalid
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}

	return session, pair, nil
}

// ValidateRefreshSession resolves an active session from a valid refresh token cookie
// without rotating it (used by logout flows when the short-lived access token has expired).
func (s *Service) ValidateRefreshSession(ctx context.Context, refreshToken string, cookieDeviceID string) (*Session, error) {
	if s.repo == nil || refreshToken == "" || cookieDeviceID == "" {
		return nil, ErrSessionInvalid
	}

	claims, err := VerifyTokenWithKeyRing(s.keyRing, refreshToken, TokenTypeRefresh)
	if err != nil {
		if errors.Is(err, ErrTokenExpired) {
			return nil, ErrSessionExpired
		}
		return nil, ErrSessionInvalid
	}

	if subtle.ConstantTimeCompare([]byte(claims.DeviceID), []byte(cookieDeviceID)) != 1 {
		return nil, ErrDeviceMismatch
	}

	sessionID, err := uuid.Parse(claims.Sid)
	if err != nil {
		return nil, ErrSessionInvalid
	}
	userID, err := uuid.Parse(claims.Sub)
	if err != nil {
		return nil, ErrSessionInvalid
	}

	session, err := s.repo.FindByID(ctx, sessionID)
	if err != nil {
		return nil, ErrSessionInvalid
	}

	if session.ID != sessionID || session.UserID != userID || !session.IsActive || session.RevokedAt != nil {
		return nil, ErrSessionInvalid
	}

	if subtle.ConstantTimeCompare([]byte(session.DeviceID), []byte(cookieDeviceID)) != 1 {
		return nil, ErrDeviceMismatch
	}

	hash := security.HashToken(refreshToken)
	if subtle.ConstantTimeCompare([]byte(session.TokenHash), []byte(hash)) != 1 {
		return nil, ErrSessionInvalid
	}

	if session.MFAPending {
		return nil, ErrMFAPending
	}

	if !session.EmailVerified {
		return nil, ErrEmailNotVerified
	}

	now := time.Now()
	if s.cfg.SessionIdleTTL > 0 && now.Sub(session.LastSeenAt) > s.cfg.SessionIdleTTL {
		_ = s.repo.RevokeByIDInternal(ctx, session.ID)
		return nil, ErrSessionExpired
	}

	if now.After(session.ExpiresAt) {
		_ = s.repo.RevokeByIDInternal(ctx, session.ID)
		return nil, ErrSessionExpired
	}

	return session, nil
}

func (s *Service) mintTokenPair(userID uuid.UUID, sessionID uuid.UUID, deviceID string, now time.Time, refreshTTL time.Duration) (*TokenPair, error) {
	accessExp := now.Add(s.cfg.AccessTokenTTL)
	refreshExp := now.Add(refreshTTL)

	accessToken, err := SignTokenWithKeyRing(s.keyRing, TokenClaims{
		Sub:      userID.String(),
		Sid:      sessionID.String(),
		DeviceID: deviceID,
		Jti:      uuid.NewString(),
		Typ:      TokenTypeAccess,
		Iat:      now.Unix(),
		Exp:      accessExp.Unix(),
	})
	if err != nil {
		return nil, err
	}

	refreshToken, err := SignTokenWithKeyRing(s.keyRing, TokenClaims{
		Sub:      userID.String(),
		Sid:      sessionID.String(),
		DeviceID: deviceID,
		Jti:      uuid.NewString(),
		Typ:      TokenTypeRefresh,
		Iat:      now.Unix(),
		Exp:      refreshExp.Unix(),
	})
	if err != nil {
		return nil, err
	}

	return &TokenPair{
		AccessToken:   accessToken,
		AccessExpiry:  accessExp,
		RefreshToken:  refreshToken,
		RefreshExpiry: refreshExp,
	}, nil
}

func (s *Service) Revoke(ctx context.Context, userID uuid.UUID, sessionID uuid.UUID) error {
	tx, err := s.repo.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	revoked, err := s.repo.RevokeByIDTx(ctx, tx, userID, sessionID, time.Now())
	if err != nil {
		return err
	}
	if revoked {
		if err := s.enqueueSessionRevokedTx(ctx, tx, userID, sessionID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Service) RevokeAll(ctx context.Context, userID uuid.UUID) error {
	tx, err := s.repo.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	ids, err := s.repo.RevokeAllByUserTx(ctx, tx, userID, time.Now())
	if err != nil {
		return err
	}
	for _, sid := range ids {
		if err := s.enqueueSessionRevokedTx(ctx, tx, userID, sid); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Service) RevokeAllExcept(ctx context.Context, userID uuid.UUID, keepSessionID uuid.UUID) error {
	tx, err := s.repo.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	ids, err := s.repo.RevokeAllByUserExceptTx(ctx, tx, userID, keepSessionID, time.Now())
	if err != nil {
		return err
	}
	for _, sid := range ids {
		if err := s.enqueueSessionRevokedTx(ctx, tx, userID, sid); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Service) enqueueSessionRevokedTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, sessionID uuid.UUID) error {
	if s.outboxRepo == nil {
		return nil
	}
	payload, err := json.Marshal(ques.SessionRevokedPayload{
		UserID:    userID.String(),
		SessionID: sessionID.String(),
	})
	if err != nil {
		return err
	}
	return s.outboxRepo.InsertTx(ctx, tx, ques.TaskSessionRevoked, ques.QueueDefault, payload)
}

func (s *Service) List(ctx context.Context, userID uuid.UUID) ([]Session, error) {
	return s.repo.ListByUser(ctx, userID)
}
