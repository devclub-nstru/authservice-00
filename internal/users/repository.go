package users

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Repository struct {
	db *pgxpool.Pool
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db}
}

func (r *Repository) Create(ctx context.Context, params CreateUserParams) (*User, error) {
	return r.createWith(ctx, r.db, params)
}

func (r *Repository) CreateTx(ctx context.Context, tx pgx.Tx, params CreateUserParams) (*User, error) {
	return r.createWith(ctx, tx, params)
}

type queryExecer interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

func (r *Repository) createWith(ctx context.Context, q queryExecer, params CreateUserParams) (*User, error) {
	query := `
		INSERT INTO users (email, email_verified, password_hash, password_enabled, name, avatar_url)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, email, pending_email, email_verified, password_hash, password_enabled, name, avatar_url, created_at, updated_at, last_login_at`

	row := q.QueryRow(ctx, query, params.Email, params.EmailVerified, params.PasswordHash, params.PasswordEnabled, params.Name, params.AvatarURL)
	user, err := scanUser(row)
	if err != nil {
		return nil, err
	}

	return user, nil
}

func (r *Repository) FindByEmail(ctx context.Context, email string) (*User, error) {
	query := `
		SELECT id, email, pending_email, email_verified, password_hash, password_enabled, name, avatar_url, created_at, updated_at, last_login_at
		FROM users WHERE email = $1`
	row := r.db.QueryRow(ctx, query, email)
	return scanUser(row)
}

func (r *Repository) FindByID(ctx context.Context, id uuid.UUID) (*User, error) {
	query := `
		SELECT id, email, pending_email, email_verified, password_hash, password_enabled, name, avatar_url, created_at, updated_at, last_login_at
		FROM users WHERE id = $1`
	row := r.db.QueryRow(ctx, query, id)
	return scanUser(row)
}

func (r *Repository) VerifyEmail(ctx context.Context, userID uuid.UUID) error {
	query := `
		UPDATE users
		SET email_verified = true, updated_at = $2
		WHERE id = $1`
	_, err := r.db.Exec(ctx, query, userID, time.Now())
	return err
}

func (r *Repository) SetPendingEmail(ctx context.Context, userID uuid.UUID, pendingEmail string) error {
	query := `
		UPDATE users
		SET pending_email = $2, updated_at = $3
		WHERE id = $1`
	_, err := r.db.Exec(ctx, query, userID, pendingEmail, time.Now())
	return err
}

func (r *Repository) SetPendingEmailTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, pendingEmail string) error {
	query := `
		UPDATE users
		SET pending_email = $2, updated_at = $3
		WHERE id = $1`
	_, err := tx.Exec(ctx, query, userID, pendingEmail, time.Now())
	return err
}

func (r *Repository) ConfirmPendingEmail(ctx context.Context, userID uuid.UUID, newEmail string) error {
	query := `
		UPDATE users
		SET email = $2, pending_email = NULL, email_verified = true, updated_at = $3
		WHERE id = $1 AND pending_email = $2`
	tag, err := r.db.Exec(ctx, query, userID, newEmail, time.Now())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (r *Repository) SetPassword(ctx context.Context, userID uuid.UUID, hash string, enabled bool) error {
	query := `
		UPDATE users
		SET password_hash = $2, password_enabled = $3, updated_at = $4
		WHERE id = $1`
	_, err := r.db.Exec(ctx, query, userID, hash, enabled, time.Now())
	return err
}

func (r *Repository) UpdateLastLogin(ctx context.Context, userID uuid.UUID) error {
	query := `
		UPDATE users
		SET last_login_at = $2, updated_at = $2
		WHERE id = $1`
	_, err := r.db.Exec(ctx, query, userID, time.Now())
	return err
}

func scanUser(row pgx.Row) (*User, error) {
	var user User
	if err := row.Scan(
		&user.ID,
		&user.Email,
		&user.PendingEmail,
		&user.EmailVerified,
		&user.PasswordHash,
		&user.PasswordEnabled,
		&user.Name,
		&user.AvatarURL,
		&user.CreatedAt,
		&user.UpdatedAt,
		&user.LastLoginAt,
	); err != nil {
		return nil, err
	}
	return &user, nil
}
