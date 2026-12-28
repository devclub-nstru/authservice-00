package tokens

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrTokenInvalid = errors.New("token invalid")

// Repository manages verification and password reset tokens.
type Repository struct {
	db *pgxpool.Pool
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db}
}

// CreateEmailVerificationParams holds parameters for creating an email verification token.
type CreateEmailVerificationParams struct {
	UserID        uuid.UUID
	TokenHash     string
	ExpiresAt     time.Time
	DeviceID      *string
	TxID          *string
	KeepActive    bool
	PollTokenHash *string
}

// EmailVerificationToken holds the metadata returned when consuming an email verification token.
type EmailVerificationToken struct {
	UserID          uuid.UUID
	TargetEmail     *string
	DeviceID        *string
	TxID            *string
	KeepActive      bool
	AlreadyVerified bool
	ClaimedByCaller bool
}

// EmailVerificationPollResult holds the outcome of polling/claiming an email verification from the originating tab.
type EmailVerificationPollResult struct {
	Status     string // "pending", "verified", "already_claimed", "expired"
	UserID     uuid.UUID
	TxID       *string
	KeepActive bool
}

func (r *Repository) CreateEmailVerification(ctx context.Context, params CreateEmailVerificationParams) error {
	query := `
		INSERT INTO email_verification_tokens (user_id, token_hash, expires_at, device_id, tx_id, keep_active, poll_token_hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`
	_, err := r.db.Exec(ctx, query,
		params.UserID, params.TokenHash, params.ExpiresAt,
		params.DeviceID, params.TxID, params.KeepActive, params.PollTokenHash,
	)
	return err
}

func (r *Repository) CreateEmailVerificationTx(ctx context.Context, tx pgx.Tx, params CreateEmailVerificationParams) error {
	query := `
		INSERT INTO email_verification_tokens (user_id, token_hash, expires_at, device_id, tx_id, keep_active, poll_token_hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`
	_, err := tx.Exec(ctx, query,
		params.UserID, params.TokenHash, params.ExpiresAt,
		params.DeviceID, params.TxID, params.KeepActive, params.PollTokenHash,
	)
	return err
}

func (r *Repository) CreateEmailChangeVerification(ctx context.Context, userID uuid.UUID, targetEmail string, tokenHash string, expiresAt time.Time) error {
	query := `
		INSERT INTO email_verification_tokens (user_id, token_hash, expires_at, target_email)
		VALUES ($1, $2, $3, $4)`
	_, err := r.db.Exec(ctx, query, userID, tokenHash, expiresAt, targetEmail)
	return err
}

func (r *Repository) RevokePendingEmailChangeTokensTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	query := `
		UPDATE email_verification_tokens
		SET used_at = $2
		WHERE user_id = $1 AND target_email IS NOT NULL AND used_at IS NULL`
	_, err := tx.Exec(ctx, query, userID, time.Now())
	return err
}

func (r *Repository) RevokePendingSignupVerificationTokensTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	query := `
		UPDATE email_verification_tokens
		SET used_at = COALESCE(used_at, $2),
		    claimed_at = COALESCE(claimed_at, $2),
		    poll_token_hash = NULL
		WHERE user_id = $1 AND target_email IS NULL AND used_at IS NULL`
	_, err := tx.Exec(ctx, query, userID, time.Now())
	return err
}

func (r *Repository) CreateEmailChangeVerificationTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, targetEmail string, tokenHash string, expiresAt time.Time) error {
	query := `
		INSERT INTO email_verification_tokens (user_id, token_hash, expires_at, target_email)
		VALUES ($1, $2, $3, $4)`
	_, err := tx.Exec(ctx, query, userID, tokenHash, expiresAt, targetEmail)
	return err
}

func (r *Repository) ConsumeEmailVerification(ctx context.Context, tokenHash string, cookieDeviceID string, idempotencyWindow time.Duration) (*EmailVerificationToken, error) {
	query := `
		SELECT id, user_id, target_email, device_id, tx_id, keep_active, expires_at, used_at, claimed_at
		FROM email_verification_tokens
		WHERE token_hash = $1
		FOR UPDATE`

	var (
		id          uuid.UUID
		userID      uuid.UUID
		targetEmail *string
		deviceID    *string
		txID        *string
		keepActive  bool
		expiresAt   time.Time
		usedAt      *time.Time
		claimedAt   *time.Time
	)

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	row := tx.QueryRow(ctx, query, tokenHash)
	if err := row.Scan(&id, &userID, &targetEmail, &deviceID, &txID, &keepActive, &expiresAt, &usedAt, &claimedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrTokenInvalid
		}
		return nil, err
	}

	now := time.Now()
	if now.After(expiresAt) {
		return nil, ErrTokenInvalid
	}

	if usedAt != nil {
		if targetEmail == nil && idempotencyWindow > 0 && now.Sub(*usedAt) <= idempotencyWindow {
			if err := tx.Commit(ctx); err != nil {
				return nil, err
			}
			return &EmailVerificationToken{
				UserID:          userID,
				TargetEmail:     targetEmail,
				DeviceID:        deviceID,
				TxID:            txID,
				KeepActive:      keepActive,
				AlreadyVerified: true,
				ClaimedByCaller: false,
			}, nil
		}
		return nil, ErrTokenInvalid
	}

	sameDevice := targetEmail == nil &&
		deviceID != nil && *deviceID != "" && cookieDeviceID != "" &&
		subtle.ConstantTimeCompare([]byte(*deviceID), []byte(cookieDeviceID)) == 1

	claimedByCaller := sameDevice && claimedAt == nil
	if claimedByCaller {
		if _, err := tx.Exec(ctx, `UPDATE email_verification_tokens SET used_at = $2, claimed_at = $2 WHERE id = $1`, id, now); err != nil {
			return nil, err
		}
	} else {
		if _, err := tx.Exec(ctx, `UPDATE email_verification_tokens SET used_at = $2 WHERE id = $1`, id, now); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return &EmailVerificationToken{
		UserID:          userID,
		TargetEmail:     targetEmail,
		DeviceID:        deviceID,
		TxID:            txID,
		KeepActive:      keepActive,
		AlreadyVerified: false,
		ClaimedByCaller: claimedByCaller,
	}, nil
}

func (r *Repository) PollAndClaimEmailVerification(ctx context.Context, pollTokenHash string, cookieDeviceID string, claimWindow time.Duration) (*EmailVerificationPollResult, error) {
	query := `
		SELECT id, user_id, device_id, tx_id, keep_active, expires_at, used_at, claimed_at, created_at
		FROM email_verification_tokens
		WHERE poll_token_hash = $1
		FOR UPDATE`

	var (
		id         uuid.UUID
		userID     uuid.UUID
		deviceID   *string
		txID       *string
		keepActive bool
		expiresAt  time.Time
		usedAt     *time.Time
		claimedAt  *time.Time
		createdAt  time.Time
	)

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	row := tx.QueryRow(ctx, query, pollTokenHash)
	if err := row.Scan(&id, &userID, &deviceID, &txID, &keepActive, &expiresAt, &usedAt, &claimedAt, &createdAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrTokenInvalid
		}
		return nil, err
	}

	if deviceID == nil || *deviceID == "" || cookieDeviceID == "" ||
		subtle.ConstantTimeCompare([]byte(*deviceID), []byte(cookieDeviceID)) != 1 {
		return nil, ErrTokenInvalid
	}

	if claimedAt != nil {
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &EmailVerificationPollResult{Status: "already_claimed"}, nil
	}

	now := time.Now()
	if now.After(expiresAt) || (claimWindow > 0 && now.Sub(createdAt) > claimWindow) {
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &EmailVerificationPollResult{Status: "expired"}, nil
	}

	if usedAt == nil {
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &EmailVerificationPollResult{Status: "pending"}, nil
	}

	if _, err := tx.Exec(ctx, `UPDATE email_verification_tokens SET claimed_at = $2 WHERE id = $1`, id, now); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return &EmailVerificationPollResult{
		Status:     "verified",
		UserID:     userID,
		TxID:       txID,
		KeepActive: keepActive,
	}, nil
}

func (r *Repository) ValidatePollToken(ctx context.Context, pollTokenHash string, userID uuid.UUID, cookieDeviceID string, claimWindow time.Duration) (bool, error) {
	query := `
		SELECT user_id, device_id, expires_at, claimed_at, created_at
		FROM email_verification_tokens
		WHERE poll_token_hash = $1`

	var (
		rowUserID uuid.UUID
		deviceID  *string
		expiresAt time.Time
		claimedAt *time.Time
		createdAt time.Time
	)

	if err := r.db.QueryRow(ctx, query, pollTokenHash).Scan(&rowUserID, &deviceID, &expiresAt, &claimedAt, &createdAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}

	now := time.Now()
	if rowUserID != userID || claimedAt != nil || now.After(expiresAt) || (claimWindow > 0 && now.Sub(createdAt) > claimWindow) {
		return false, nil
	}
	if deviceID == nil || *deviceID == "" || cookieDeviceID == "" ||
		subtle.ConstantTimeCompare([]byte(*deviceID), []byte(cookieDeviceID)) != 1 {
		return false, nil
	}
	return true, nil
}

func (r *Repository) CreatePasswordReset(ctx context.Context, userID uuid.UUID, tokenHash string, expiresAt time.Time) error {
	query := `
		INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
		VALUES ($1, $2, $3)`
	_, err := r.db.Exec(ctx, query, userID, tokenHash, expiresAt)
	return err
}

func (r *Repository) CreatePasswordResetTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, tokenHash string, expiresAt time.Time) error {
	query := `
		INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
		VALUES ($1, $2, $3)`
	_, err := tx.Exec(ctx, query, userID, tokenHash, expiresAt)
	return err
}

func (r *Repository) RevokePendingPasswordResetTokens(ctx context.Context, userID uuid.UUID) error {
	_, err := r.db.Exec(ctx, `
		UPDATE password_reset_tokens
		SET used_at = $2
		WHERE user_id = $1 AND used_at IS NULL`, userID, time.Now())
	return err
}

func (r *Repository) RevokePendingPasswordResetTokensTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	_, err := tx.Exec(ctx, `
		UPDATE password_reset_tokens
		SET used_at = $2
		WHERE user_id = $1 AND used_at IS NULL`, userID, time.Now())
	return err
}

func (r *Repository) ConsumePasswordReset(ctx context.Context, tokenHash string) (uuid.UUID, error) {
	return r.consumeToken(ctx, "password_reset_tokens", tokenHash)
}

func (r *Repository) consumeToken(ctx context.Context, table string, tokenHash string) (uuid.UUID, error) {
	query := `
		SELECT id, user_id, expires_at, used_at
		FROM ` + table + `
		WHERE token_hash = $1
		FOR UPDATE`

	var (
		id        uuid.UUID
		userID    uuid.UUID
		expiresAt time.Time
		usedAt    *time.Time
	)

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	row := tx.QueryRow(ctx, query, tokenHash)
	if err := row.Scan(&id, &userID, &expiresAt, &usedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, ErrTokenInvalid
		}
		return uuid.Nil, err
	}

	if usedAt != nil || time.Now().After(expiresAt) {
		return uuid.Nil, ErrTokenInvalid
	}

	update := `UPDATE ` + table + ` SET used_at = $2 WHERE id = $1`
	if _, err := tx.Exec(ctx, update, id, time.Now()); err != nil {
		return uuid.Nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, err
	}

	return userID, nil
}
