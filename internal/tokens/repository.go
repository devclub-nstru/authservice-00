package tokens

import (
	"context"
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

// EmailVerificationToken holds the metadata returned when consuming an email verification token.
type EmailVerificationToken struct {
	UserID      uuid.UUID
	TargetEmail *string
	DeviceID    *string
	TxID        *string
}

func (r *Repository) CreateEmailVerification(ctx context.Context, userID uuid.UUID, tokenHash string, expiresAt time.Time, deviceID *string, txID *string) error {
	query := `
		INSERT INTO email_verification_tokens (user_id, token_hash, expires_at, device_id, tx_id)
		VALUES ($1, $2, $3, $4, $5)`
	_, err := r.db.Exec(ctx, query, userID, tokenHash, expiresAt, deviceID, txID)
	return err
}

func (r *Repository) CreateEmailVerificationTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, tokenHash string, expiresAt time.Time, deviceID *string, txID *string) error {
	query := `
		INSERT INTO email_verification_tokens (user_id, token_hash, expires_at, device_id, tx_id)
		VALUES ($1, $2, $3, $4, $5)`
	_, err := tx.Exec(ctx, query, userID, tokenHash, expiresAt, deviceID, txID)
	return err
}

func (r *Repository) CreateEmailChangeVerification(ctx context.Context, userID uuid.UUID, targetEmail string, tokenHash string, expiresAt time.Time) error {
	query := `
		INSERT INTO email_verification_tokens (user_id, token_hash, expires_at, target_email)
		VALUES ($1, $2, $3, $4)`
	_, err := r.db.Exec(ctx, query, userID, tokenHash, expiresAt, targetEmail)
	return err
}

func (r *Repository) CreateEmailChangeVerificationTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, targetEmail string, tokenHash string, expiresAt time.Time) error {
	query := `
		INSERT INTO email_verification_tokens (user_id, token_hash, expires_at, target_email)
		VALUES ($1, $2, $3, $4)`
	_, err := tx.Exec(ctx, query, userID, tokenHash, expiresAt, targetEmail)
	return err
}

func (r *Repository) ConsumeEmailVerification(ctx context.Context, tokenHash string) (*EmailVerificationToken, error) {
	query := `
		SELECT id, user_id, target_email, device_id, tx_id, expires_at, used_at
		FROM email_verification_tokens
		WHERE token_hash = $1
		FOR UPDATE`

	var (
		id          uuid.UUID
		userID      uuid.UUID
		targetEmail *string
		deviceID    *string
		txID        *string
		expiresAt   time.Time
		usedAt      *time.Time
	)

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	row := tx.QueryRow(ctx, query, tokenHash)
	if err := row.Scan(&id, &userID, &targetEmail, &deviceID, &txID, &expiresAt, &usedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrTokenInvalid
		}
		return nil, err
	}

	if usedAt != nil || time.Now().After(expiresAt) {
		return nil, ErrTokenInvalid
	}

	if _, err := tx.Exec(ctx, `UPDATE email_verification_tokens SET used_at = $2 WHERE id = $1`, id, time.Now()); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return &EmailVerificationToken{
		UserID:      userID,
		TargetEmail: targetEmail,
		DeviceID:    deviceID,
		TxID:        txID,
	}, nil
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
