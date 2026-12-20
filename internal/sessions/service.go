package sessions

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"kael/internal/config"
	"kael/internal/security"

	"github.com/google/uuid"
)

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
	repo *Repository
	cfg  *config.Config
}

func NewService(repo *Repository, cfg *config.Config) *Service {
	return &Service{repo: repo, cfg: cfg}
}

func (s *Service) Create(ctx context.Context, userID uuid.UUID, deviceID string, ipAddress string, userAgent string) (*Session, *TokenPair, error) {
	if deviceID == "" {
		return nil, nil, errors.New("device id required")
	}

	if err := s.repo.RevokeActiveByUserDevice(ctx, userID, deviceID); err != nil {
		return nil, nil, err
	}

	sessionID := uuid.New()
	now := time.Now()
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

	claims, err := VerifyToken([]byte(s.cfg.AuthTokenSecret), accessToken, TokenTypeAccess)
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

	_ = s.repo.UpdateLastSeen(ctx, session.ID)
	return session, nil
}

func (s *Service) ValidateAndRotateRefresh(ctx context.Context, refreshToken string, cookieDeviceID string) (*Session, *TokenPair, error) {
	if refreshToken == "" || cookieDeviceID == "" {
		return nil, nil, ErrSessionInvalid
	}

	claims, err := VerifyToken([]byte(s.cfg.AuthTokenSecret), refreshToken, TokenTypeRefresh)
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
	session, err := s.repo.FindByTokenHash(ctx, hash)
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
		_ = s.repo.RevokeByIDInternal(ctx, session.ID)
		return nil, nil, ErrSessionExpired
	}

	if now.After(session.ExpiresAt) {
		_ = s.repo.RevokeByIDInternal(ctx, session.ID)
		return nil, nil, ErrSessionExpired
	}

	pair, err := s.mintTokenPair(session.UserID, session.ID, cookieDeviceID, now, s.cfg.SessionRefreshTTL)
	if err != nil {
		return nil, nil, err
	}

	newHash := security.HashToken(pair.RefreshToken)
	if err := s.repo.RotateToken(ctx, session.ID, newHash, pair.RefreshExpiry); err != nil {
		return nil, nil, err
	}

	return session, pair, nil
}

func (s *Service) mintTokenPair(userID uuid.UUID, sessionID uuid.UUID, deviceID string, now time.Time, refreshTTL time.Duration) (*TokenPair, error) {
	secret := []byte(s.cfg.AuthTokenSecret)
	accessExp := now.Add(s.cfg.AccessTokenTTL)
	refreshExp := now.Add(refreshTTL)

	accessToken, err := SignToken(secret, TokenClaims{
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

	refreshToken, err := SignToken(secret, TokenClaims{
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
	return s.repo.RevokeByID(ctx, userID, sessionID)
}

func (s *Service) RevokeByToken(ctx context.Context, token string) error {
	hash := security.HashToken(token)
	return s.repo.RevokeByTokenHash(ctx, hash)
}

func (s *Service) List(ctx context.Context, userID uuid.UUID) ([]Session, error) {
	return s.repo.ListByUser(ctx, userID)
}
