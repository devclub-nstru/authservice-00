package oauth

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Repository struct {
	db *pgxpool.Pool
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db}
}

func (r *Repository) Create(ctx context.Context, account Account) (*Account, error) {
	query := `
		INSERT INTO oauth_accounts (user_id, provider, provider_user_id, email, email_verified)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, user_id, provider, provider_user_id, email, email_verified, created_at, updated_at`

	row := r.db.QueryRow(ctx, query, account.UserID, account.Provider, account.ProviderUserID, account.Email, account.EmailVerified)
	return scanAccount(row)
}

// LinkAndClaimUnverified links an OAuth account to userID inside a single
// transaction. If the user's email is still unverified when the row is locked,
// any pre-existing password, pending email, active sessions, MFA factors, and
// unconsumed verification/reset tokens are wiped so a pre-hijacked account cannot
// retain attacker-chosen credentials. Returns claimed=true when the wipe ran.
func (r *Repository) LinkAndClaimUnverified(ctx context.Context, account Account) (*Account, bool, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	claimed, err := claimUnverifiedUserTx(ctx, tx, account.UserID, time.Now())
	if err != nil {
		return nil, false, err
	}

	query := `
		INSERT INTO oauth_accounts (user_id, provider, provider_user_id, email, email_verified)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, user_id, provider, provider_user_id, email, email_verified, created_at, updated_at`
	created, err := scanAccount(tx.QueryRow(ctx, query, account.UserID, account.Provider, account.ProviderUserID, account.Email, account.EmailVerified))
	if err != nil {
		return nil, false, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, false, err
	}
	return created, claimed, nil
}

// ClaimUnverifiedUser atomically marks an unverified user as verified and wipes
// any pre-existing password, pending email, sessions, MFA factors, and tokens.
// Returns claimed=true when the wipe ran.
func (r *Repository) ClaimUnverifiedUser(ctx context.Context, userID uuid.UUID, keepAccountID ...uuid.UUID) (bool, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	claimed, err := claimUnverifiedUserTx(ctx, tx, userID, time.Now(), keepAccountID...)
	if err != nil {
		return false, err
	}

	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return claimed, nil
}

func claimUnverifiedUserTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, now time.Time, keepAccountID ...uuid.UUID) (bool, error) {
	var emailVerified bool
	if err := tx.QueryRow(ctx, `SELECT email_verified FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&emailVerified); err != nil {
		return false, err
	}
	if emailVerified {
		return false, nil
	}

	if _, err := tx.Exec(ctx, `
		UPDATE users
		SET email_verified = true,
		    password_hash = NULL,
		    password_enabled = false,
		    pending_email = NULL,
		    updated_at = $2
		WHERE id = $1`, userID, now); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE sessions
		SET is_active = false, revoked_at = $2
		WHERE user_id = $1 AND is_active = true`, userID, now); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE email_verification_tokens
		SET used_at = COALESCE(used_at, $2),
		    claimed_at = COALESCE(claimed_at, $2),
		    poll_token_hash = NULL
		WHERE user_id = $1 AND (used_at IS NULL OR claimed_at IS NULL OR poll_token_hash IS NOT NULL)`, userID, now); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE password_reset_tokens
		SET used_at = $2
		WHERE user_id = $1 AND used_at IS NULL`, userID, now); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mfa_factors WHERE user_id = $1`, userID); err != nil {
		return false, err
	}
	if len(keepAccountID) > 0 && keepAccountID[0] != uuid.Nil {
		if _, err := tx.Exec(ctx, `DELETE FROM oauth_accounts WHERE user_id = $1 AND id <> $2`, userID, keepAccountID[0]); err != nil {
			return false, err
		}
	} else {
		if _, err := tx.Exec(ctx, `DELETE FROM oauth_accounts WHERE user_id = $1`, userID); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (r *Repository) FindByProviderUserID(ctx context.Context, provider string, providerUserID string) (*Account, error) {
	query := `
		SELECT id, user_id, provider, provider_user_id, email, email_verified, created_at, updated_at
		FROM oauth_accounts
		WHERE provider = $1 AND provider_user_id = $2`
	row := r.db.QueryRow(ctx, query, provider, providerUserID)
	return scanAccount(row)
}

func (r *Repository) FindByUserProvider(ctx context.Context, userID uuid.UUID, provider string) (*Account, error) {
	query := `
		SELECT id, user_id, provider, provider_user_id, email, email_verified, created_at, updated_at
		FROM oauth_accounts
		WHERE user_id = $1 AND provider = $2`
	row := r.db.QueryRow(ctx, query, userID, provider)
	return scanAccount(row)
}

func (r *Repository) ListByUser(ctx context.Context, userID uuid.UUID) ([]Account, error) {
	query := `
		SELECT id, user_id, provider, provider_user_id, email, email_verified, created_at, updated_at
		FROM oauth_accounts
		WHERE user_id = $1`
	rows, err := r.db.Query(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var accounts []Account
	for rows.Next() {
		account, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, *account)
	}
	return accounts, rows.Err()
}

func (r *Repository) Touch(ctx context.Context, id uuid.UUID) error {
	query := `UPDATE oauth_accounts SET updated_at = $2 WHERE id = $1`
	_, err := r.db.Exec(ctx, query, id, time.Now())
	return err
}

func scanAccount(row pgx.Row) (*Account, error) {
	var account Account
	if err := row.Scan(
		&account.ID,
		&account.UserID,
		&account.Provider,
		&account.ProviderUserID,
		&account.Email,
		&account.EmailVerified,
		&account.CreatedAt,
		&account.UpdatedAt,
	); err != nil {
		return nil, err
	}
	return &account, nil
}
