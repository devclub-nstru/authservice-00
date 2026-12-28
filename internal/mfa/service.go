package mfa

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"kael/internal/config"
	"kael/internal/email"
	"kael/internal/ques"
	"kael/internal/security"
	"kael/internal/users"

	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
)

const (
	maxEmailMFASetupAttempts = 5
	maxMFAChallengeAttempts  = 5
	mfaTriggerCooldown       = 30 * time.Second
	mfaEmailHourlyLimit      = 10
	mfaEmailHourlyWindow     = time.Hour
)

var (
	ErrInvalidCode        = errors.New("invalid mfa code")
	ErrNotConfigured      = errors.New("mfa not configured")
	ErrTOTPUnavailable    = errors.New("totp not configured")
	ErrAlreadyEnabled     = errors.New("mfa factor already enabled")
	ErrStepUpRequired     = errors.New("re-authentication required to disable mfa")
	ErrDeviceMismatch     = errors.New("device id mismatch")
	ErrTriggerCooldown    = errors.New("please wait before requesting another verification code")
	ErrSetupExpired       = errors.New("verification code expired or not requested")
	ErrTooManyAttempts    = errors.New("too many failed attempts; please request a new code")
	ErrUnsupportedFactor  = errors.New("unsupported factor trigger")
	ErrServiceUnavailable = errors.New("service temporarily unavailable")
)

type emailSetupChallenge struct {
	ChallengeID string `json:"challenge_id"`
	CodeHash    string `json:"code_hash"`
	Attempts    int    `json:"attempts"`
}

type ChallengeStartResult struct {
	Token   string
	Methods []string
}

type ChallengeVerifyResult struct {
	UserID           uuid.UUID
	DeviceID         string
	IPAddress        string
	UserAgent        string
	Consumed         bool
	RemainingMethods []string
}

type SessionRevoker interface {
	RevokeAllExcept(ctx context.Context, userID uuid.UUID, keepSessionID uuid.UUID) error
}

type Service struct {
	repo     *Repository
	users    *users.Repository
	cfg      *config.Config
	redis    *redis.Client
	asynq    *asynq.Client
	totpKey  []byte
	sessions SessionRevoker
}

func (s *Service) SetSessionRevoker(revoker SessionRevoker) {
	s.sessions = revoker
}

func NewService(repo *Repository, usersRepo *users.Repository, cfg *config.Config, redisClient *redis.Client, asynqClient *asynq.Client) (*Service, error) {
	var key []byte
	var err error
	if cfg.TOTPEncryptionKey != "" {
		key, err = security.DecodeBase64Key(cfg.TOTPEncryptionKey)
		if err != nil {
			return nil, err
		}
	}
	return &Service{
		repo:    repo,
		users:   usersRepo,
		cfg:     cfg,
		redis:   redisClient,
		asynq:   asynqClient,
		totpKey: key,
	}, nil
}

// --- Pure TOTP Helpers ---

func GenerateTOTPSecret(emailAddr string) (string, string, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Kael",
		AccountName: emailAddr,
		Algorithm:   otp.AlgorithmSHA1,
		Digits:      otp.DigitsSix,
		Period:      30,
	})
	if err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

func VerifyTOTP(secret string, code string) bool {
	return totp.Validate(code, secret)
}

// --- Enrollment & Management ---

func (s *Service) StartTOTPSetup(ctx context.Context, userID uuid.UUID) (string, string, error) {
	if s.totpKey == nil {
		return "", "", ErrTOTPUnavailable
	}
	if existing, err := s.repo.GetFactor(ctx, userID, "totp"); err == nil && existing.Enabled {
		return "", "", ErrAlreadyEnabled
	}
	user, err := s.users.FindByID(ctx, userID)
	if err != nil {
		return "", "", err
	}
	secret, url, err := GenerateTOTPSecret(user.Email)
	if err != nil {
		return "", "", err
	}
	enc, err := security.Encrypt(s.totpKey, []byte(secret))
	if err != nil {
		return "", "", err
	}
	if _, err := s.repo.UpsertFactor(ctx, userID, "totp", enc, false); err != nil {
		return "", "", err
	}
	return secret, url, nil
}

func (s *Service) ConfirmTOTPSetup(ctx context.Context, userID uuid.UUID, code string, currentSessionID ...uuid.UUID) error {
	if s.totpKey == nil {
		return ErrTOTPUnavailable
	}
	factor, err := s.repo.GetFactor(ctx, userID, "totp")
	if err != nil || len(factor.SecretEncrypted) == 0 {
		return ErrNotConfigured
	}
	secret, err := security.Decrypt(s.totpKey, factor.SecretEncrypted)
	if err != nil {
		return err
	}
	if !s.verifyTOTPNoReplay(ctx, userID, string(secret), code) {
		return ErrInvalidCode
	}
	if err := s.repo.Enable(ctx, userID, "totp"); err != nil {
		return err
	}
	if s.sessions != nil && len(currentSessionID) > 0 && currentSessionID[0] != uuid.Nil {
		_ = s.sessions.RevokeAllExcept(ctx, userID, currentSessionID[0])
	}
	return nil
}

func (s *Service) StartEmailSetup(ctx context.Context, userID uuid.UUID) error {
	if s.redis == nil || s.asynq == nil {
		return ErrServiceUnavailable
	}
	user, err := s.users.FindByID(ctx, userID)
	if err != nil {
		return err
	}
	code, err := security.GenerateNumericCode(6)
	if err != nil {
		return err
	}

	challengeID := uuid.NewString()
	hash := security.HashToken(code + ":" + userID.String() + ":" + challengeID)
	challengeBytes, err := json.Marshal(emailSetupChallenge{
		ChallengeID: challengeID,
		CodeHash:    hash,
		Attempts:    0,
	})
	if err != nil {
		return err
	}

	ttl := s.cfg.EmailOTPTTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	key := emailMFASetupKey(userID)
	if err := s.redis.Set(ctx, key, challengeBytes, ttl).Err(); err != nil {
		return ErrServiceUnavailable
	}

	if err := s.enqueueEmailOTP(ctx, user.Email, "Verify Email MFA Setup", "Your verification code is: "+code); err != nil {
		_ = s.redis.Del(ctx, key).Err()
		return ErrServiceUnavailable
	}
	return nil
}

var emailSetupVerifyScript = redis.NewScript(`
local key = KEYS[1]
local expected_hash = ARGV[1]
local max_attempts = tonumber(ARGV[2])

local raw = redis.call("GET", key)
if not raw then
	return {-1, ""}
end

local challenge = cjson.decode(raw)
if not challenge or not challenge.challenge_id or not challenge.code_hash then
	redis.call("DEL", key)
	return {-1, ""}
end

local attempts = tonumber(challenge.attempts) or 0
if attempts >= max_attempts then
	redis.call("DEL", key)
	return {-2, ""}
end

-- If expected_hash is empty, caller is only fetching challenge_id to compute salted hash.
if expected_hash == "" then
	return {0, challenge.challenge_id}
end

if challenge.code_hash == expected_hash then
	redis.call("DEL", key)
	return {1, ""}
end

attempts = attempts + 1
if attempts >= max_attempts then
	redis.call("DEL", key)
	return {-2, ""}
end
challenge.attempts = attempts
local ttl = redis.call("PTTL", key)
if ttl and ttl > 0 then
	redis.call("SET", key, cjson.encode(challenge), "PX", ttl)
else
	redis.call("SET", key, cjson.encode(challenge))
end
return {-3, ""}
`)

func (s *Service) verifyAndConsumeEmailOTP(ctx context.Context, userID uuid.UUID, code string) error {
	if s.redis == nil {
		return ErrServiceUnavailable
	}
	key := emailMFASetupKey(userID)

	// Step 1: Peek challenge_id without mutating attempts.
	peekRes, err := emailSetupVerifyScript.Run(ctx, s.redis, []string{key}, "", maxEmailMFASetupAttempts).Slice()
	if err != nil || len(peekRes) != 2 {
		return ErrServiceUnavailable
	}
	status, _ := peekRes[0].(int64)
	switch status {
	case -1:
		return ErrSetupExpired
	case -2:
		return ErrTooManyAttempts
	}
	challengeID, _ := peekRes[1].(string)
	if challengeID == "" {
		return ErrSetupExpired
	}

	// Step 2: Atomically verify hash and increment/delete in Redis.
	computed := security.HashToken(code + ":" + userID.String() + ":" + challengeID)
	verifyRes, err := emailSetupVerifyScript.Run(ctx, s.redis, []string{key}, computed, maxEmailMFASetupAttempts).Slice()
	if err != nil || len(verifyRes) != 2 {
		return ErrServiceUnavailable
	}
	vStatus, _ := verifyRes[0].(int64)
	switch vStatus {
	case 1:
		return nil
	case -1:
		return ErrSetupExpired
	case -2:
		return ErrTooManyAttempts
	default:
		return ErrInvalidCode
	}
}

func (s *Service) verifyTOTPNoReplay(ctx context.Context, userID uuid.UUID, secret string, code string) bool {
	if !VerifyTOTP(secret, code) {
		return false
	}
	if s.redis != nil {
		replayKey := fmt.Sprintf("mfa:totp:used:%s:%s", userID.String(), security.HashToken(code))
		acquired, err := s.redis.SetNX(ctx, replayKey, "1", 90*time.Second).Result()
		if err != nil || !acquired {
			return false
		}
	}
	return true
}

func (s *Service) ConfirmEmailSetup(ctx context.Context, userID uuid.UUID, code string, currentSessionID ...uuid.UUID) error {
	if err := s.verifyAndConsumeEmailOTP(ctx, userID, code); err != nil {
		return err
	}

	if _, err := s.repo.UpsertFactor(ctx, userID, "email", nil, true); err != nil {
		return err
	}
	if s.sessions != nil && len(currentSessionID) > 0 && currentSessionID[0] != uuid.Nil {
		_ = s.sessions.RevokeAllExcept(ctx, userID, currentSessionID[0])
	}
	return nil
}

func (s *Service) DisableFactor(ctx context.Context, userID uuid.UUID, factorType string) error {
	if err := s.repo.Disable(ctx, userID, factorType); err != nil {
		return err
	}
	_ = s.repo.InvalidatePendingChallenges(ctx, userID)
	return nil
}

func (s *Service) DisableFactorWithStepUp(ctx context.Context, userID uuid.UUID, factorType string, password string, code string) error {
	user, err := s.users.FindByID(ctx, userID)
	if err != nil {
		return err
	}
	if user.PasswordEnabled && user.PasswordHash != nil {
		if password == "" || security.ComparePassword(*user.PasswordHash, password) != nil {
			return ErrStepUpRequired
		}
	} else if factorType == "totp" {
		if s.totpKey == nil || code == "" {
			return ErrStepUpRequired
		}
		factorRecord, err := s.repo.GetFactor(ctx, userID, "totp")
		if err != nil || !factorRecord.Enabled || len(factorRecord.SecretEncrypted) == 0 {
			return ErrNotConfigured
		}
		secret, err := security.Decrypt(s.totpKey, factorRecord.SecretEncrypted)
		if err != nil || !s.verifyTOTPNoReplay(ctx, userID, string(secret), code) {
			return ErrStepUpRequired
		}
	} else {
		// Passwordless / OAuth-only user disabling email MFA: require a valid
		// TOTP code (if enrolled) or a freshly verified email OTP code.
		if code == "" {
			return ErrStepUpRequired
		}
		stepUpOK := false
		if s.totpKey != nil {
			if totpFactor, err := s.repo.GetFactor(ctx, userID, "totp"); err == nil && totpFactor.Enabled && len(totpFactor.SecretEncrypted) > 0 {
				if secret, err := security.Decrypt(s.totpKey, totpFactor.SecretEncrypted); err == nil && s.verifyTOTPNoReplay(ctx, userID, string(secret), code) {
					stepUpOK = true
				}
			}
		}
		if !stepUpOK {
			if err := s.verifyAndConsumeEmailOTP(ctx, userID, code); err == nil {
				stepUpOK = true
			}
		}
		if !stepUpOK {
			return ErrStepUpRequired
		}
	}
	return s.DisableFactor(ctx, userID, factorType)
}

// --- Login Challenges & Profile ---

func (s *Service) ListEnabledMethods(ctx context.Context, userID uuid.UUID) ([]string, error) {
	factors, err := s.repo.ListEnabled(ctx, userID)
	if err != nil {
		return nil, err
	}
	methods := make([]string, 0, len(factors))
	for _, f := range factors {
		methods = append(methods, f.FactorType)
	}
	return methods, nil
}

// StartChallenge checks whether userID has enabled MFA factors and, if so, creates
// a login MFA challenge (returning nil, nil when no MFA factors are enabled).
func (s *Service) StartChallenge(ctx context.Context, userID uuid.UUID, userEmail string, deviceID string, ipAddress string, userAgent string) (*ChallengeStartResult, error) {
	factors, err := s.repo.ListEnabled(ctx, userID)
	if err != nil {
		return nil, err
	}
	if len(factors) == 0 {
		return nil, nil
	}

	challengeToken, err := security.GenerateToken(24)
	if err != nil {
		return nil, err
	}

	var methods []string
	var emailCodeHash *string
	hasOtherFactors := false
	for _, factor := range factors {
		if factor.FactorType != "email" {
			hasOtherFactors = true
			break
		}
	}

	for _, factor := range factors {
		methods = append(methods, factor.FactorType)
		if factor.FactorType == "email" {
			code, err := security.GenerateNumericCode(6)
			if err != nil {
				return nil, err
			}
			hash := security.HashToken(code + ":" + challengeToken)
			emailCodeHash = &hash

			// Only send immediately if email is the only factor
			if !hasOtherFactors {
				if err := s.checkEmailOTPRateLimit(ctx, userID); err != nil {
					return nil, err
				}
				if err := s.enqueueEmailOTP(ctx, userEmail, "Your login code", fmt.Sprintf("Your login code is %s", code)); err != nil {
					return nil, err
				}
			}
		}
	}

	device := deviceID
	ip := ipAddress
	ua := userAgent

	challenge := Challenge{
		UserID:          userID,
		TokenHash:       security.HashToken(challengeToken),
		RequiredFactors: methods,
		VerifiedFactors: []string{},
		EmailCodeHash:   emailCodeHash,
		ExpiresAt:       time.Now().Add(s.cfg.EmailOTPTTL),
		DeviceID:        &device,
		IPAddress:       &ip,
		UserAgent:       &ua,
	}

	if _, err := s.repo.CreateChallenge(ctx, challenge); err != nil {
		return nil, err
	}

	return &ChallengeStartResult{
		Token:   challengeToken,
		Methods: methods,
	}, nil
}

func (s *Service) VerifyChallenge(ctx context.Context, challengeToken string, factor string, code string, cookieDeviceID string) (*ChallengeVerifyResult, error) {
	challengeHash := security.HashToken(challengeToken)

	tx, err := s.repo.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	challenge, err := s.repo.FindChallengeByTokenHashForUpdateTx(ctx, tx, challengeHash)
	if err != nil {
		return nil, ErrNotConfigured
	}

	if challenge.DeviceID != nil && *challenge.DeviceID != "" {
		if cookieDeviceID == "" || subtle.ConstantTimeCompare([]byte(*challenge.DeviceID), []byte(cookieDeviceID)) != 1 {
			return nil, ErrDeviceMismatch
		}
	}

	if challenge.ConsumedAt != nil || time.Now().After(challenge.ExpiresAt) || challenge.Attempts >= maxMFAChallengeAttempts {
		return nil, ErrNotConfigured
	}

	if !containsFactor(challenge.RequiredFactors, factor) || containsFactor(challenge.VerifiedFactors, factor) {
		return nil, ErrNotConfigured
	}

	switch factor {
	case "email":
		factorRecord, err := s.repo.GetFactor(ctx, challenge.UserID, "email")
		if err != nil || !factorRecord.Enabled {
			return nil, ErrNotConfigured
		}
		if challenge.EmailCodeHash == nil {
			return nil, ErrNotConfigured
		}
		computed := security.HashToken(code + ":" + challengeToken)
		if subtle.ConstantTimeCompare([]byte(computed), []byte(*challenge.EmailCodeHash)) != 1 {
			_, _ = s.repo.IncrementChallengeAttemptsTx(ctx, tx, challenge.ID, maxMFAChallengeAttempts)
			_ = tx.Commit(ctx)
			return nil, ErrInvalidCode
		}
	case "totp":
		if s.totpKey == nil {
			return nil, ErrNotConfigured
		}
		factorRecord, err := s.repo.GetFactor(ctx, challenge.UserID, "totp")
		if err != nil || !factorRecord.Enabled || len(factorRecord.SecretEncrypted) == 0 {
			return nil, ErrNotConfigured
		}
		secret, err := security.Decrypt(s.totpKey, factorRecord.SecretEncrypted)
		if err != nil {
			return nil, err
		}
		if !s.verifyTOTPNoReplay(ctx, challenge.UserID, string(secret), code) {
			_, _ = s.repo.IncrementChallengeAttemptsTx(ctx, tx, challenge.ID, maxMFAChallengeAttempts)
			_ = tx.Commit(ctx)
			return nil, ErrInvalidCode
		}
	default:
		return nil, ErrNotConfigured
	}

	updated := append(challenge.VerifiedFactors, factor)
	var consumedAt *time.Time
	// Any single verified factor satisfies the MFA requirement
	if len(updated) > 0 {
		now := time.Now()
		consumedAt = &now
	}

	consumed, err := s.repo.ConsumeChallengeTx(ctx, tx, challenge.ID, updated, consumedAt, maxMFAChallengeAttempts)
	if err != nil {
		return nil, err
	}
	if !consumed {
		return nil, ErrNotConfigured
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	var deviceID, ipAddress, userAgent string
	if challenge.DeviceID != nil {
		deviceID = *challenge.DeviceID
	}
	if challenge.IPAddress != nil {
		ipAddress = *challenge.IPAddress
	}
	if challenge.UserAgent != nil {
		userAgent = *challenge.UserAgent
	}

	return &ChallengeVerifyResult{
		UserID:           challenge.UserID,
		DeviceID:         deviceID,
		IPAddress:        ipAddress,
		UserAgent:        userAgent,
		Consumed:         consumedAt != nil,
		RemainingMethods: remainingFactors(challenge.RequiredFactors, updated),
	}, nil
}

func (s *Service) TriggerChallenge(ctx context.Context, challengeToken string, factor string, cookieDeviceID string) error {
	challengeHash := security.HashToken(challengeToken)
	challenge, err := s.repo.FindChallengeByTokenHash(ctx, challengeHash)
	if err != nil {
		return ErrNotConfigured
	}

	if challenge.DeviceID != nil && *challenge.DeviceID != "" {
		if cookieDeviceID == "" || subtle.ConstantTimeCompare([]byte(*challenge.DeviceID), []byte(cookieDeviceID)) != 1 {
			return ErrDeviceMismatch
		}
	}

	if challenge.ConsumedAt != nil || time.Now().After(challenge.ExpiresAt) || challenge.Attempts >= maxMFAChallengeAttempts {
		return ErrNotConfigured
	}

	if factor != "email" {
		return ErrUnsupportedFactor
	}
	if !containsFactor(challenge.RequiredFactors, "email") {
		return ErrNotConfigured
	}
	if factorRecord, err := s.repo.GetFactor(ctx, challenge.UserID, "email"); err != nil || !factorRecord.Enabled {
		return ErrNotConfigured
	}

	if err := s.checkEmailOTPRateLimit(ctx, challenge.UserID); err != nil {
		return err
	}

	user, err := s.users.FindByID(ctx, challenge.UserID)
	if err != nil {
		return err
	}

	code, err := security.GenerateNumericCode(6)
	if err != nil {
		return err
	}

	hash := security.HashToken(code + ":" + challengeToken)
	if err := s.repo.UpdateEmailCode(ctx, challenge.ID, hash); err != nil {
		return err
	}

	return s.enqueueEmailOTP(ctx, user.Email, "Your login code", fmt.Sprintf("Your login code is %s", code))
}

func (s *Service) enqueueEmailOTP(ctx context.Context, to string, subject string, text string) error {
	if s.asynq == nil {
		return ErrServiceUnavailable
	}
	data, err := json.Marshal(email.TaskPayload{
		To:      to,
		Subject: subject,
		Text:    text,
	})
	if err != nil {
		return err
	}
	_, err = s.asynq.EnqueueContext(ctx, asynq.NewTask(ques.TaskEmailOTP, data), asynq.Queue(ques.QueueDefault), asynq.MaxRetry(5))
	return err
}

func (s *Service) checkEmailOTPRateLimit(ctx context.Context, userID uuid.UUID) error {
	if s.redis == nil {
		return nil
	}

	cooldownKey := fmt.Sprintf("mfa:email:cooldown:user:%s", userID.String())
	acquired, err := s.redis.SetNX(ctx, cooldownKey, "1", mfaTriggerCooldown).Result()
	if err != nil {
		return ErrServiceUnavailable
	}
	if !acquired {
		return ErrTriggerCooldown
	}

	hourlyKey := fmt.Sprintf("mfa:email:hourly:user:%s", userID.String())
	count, err := s.redis.Incr(ctx, hourlyKey).Result()
	if err != nil {
		return ErrServiceUnavailable
	}
	if count == 1 {
		_ = s.redis.Expire(ctx, hourlyKey, mfaEmailHourlyWindow).Err()
	}
	if count > mfaEmailHourlyLimit {
		return ErrTriggerCooldown
	}
	return nil
}

func emailMFASetupKey(userID uuid.UUID) string {
	return fmt.Sprintf("mfa:email:setup:%s", userID.String())
}

func containsFactor(items []string, factor string) bool {
	for _, item := range items {
		if item == factor {
			return true
		}
	}
	return false
}

func remainingFactors(required []string, verified []string) []string {
	var remaining []string
	for _, item := range required {
		if !containsFactor(verified, item) {
			remaining = append(remaining, item)
		}
	}
	return remaining
}
