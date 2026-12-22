package oidc

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrConsentNotFound     = errors.New("consent not found")
	ErrTransactionNotFound = errors.New("authorization transaction not found")
)

type Repository struct {
	db *pgxpool.Pool
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db}
}

// Authorization code operations

func (r *Repository) CreateAuthCode(ctx context.Context, code AuthorizationCode) (*AuthorizationCode, error) {
	query := `
		INSERT INTO oidc_authorization_codes
			(code_hash, client_id, user_id, session_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		RETURNING id, code_hash, client_id, user_id, session_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, expires_at, consumed_at, created_at`

	row := r.db.QueryRow(ctx, query,
		code.CodeHash, code.ClientPK, code.UserID, code.SessionID,
		code.RedirectURI, code.Scope, code.State, code.Nonce,
		code.CodeChallenge, code.CodeChallengeMethod, code.ExpiresAt,
	)
	return scanAuthCode(row)
}

func (r *Repository) FindAuthCodeByHash(ctx context.Context, codeHash string) (*AuthorizationCode, error) {
	query := `
		SELECT id, code_hash, client_id, user_id, session_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, expires_at, consumed_at, created_at
		FROM oidc_authorization_codes
		WHERE code_hash = $1`
	return scanAuthCode(r.db.QueryRow(ctx, query, codeHash))
}

func (r *Repository) ConsumeAuthCode(ctx context.Context, id uuid.UUID) (bool, error) {
	tag, err := r.db.Exec(ctx,
		`UPDATE oidc_authorization_codes SET consumed_at = $2 WHERE id = $1 AND consumed_at IS NULL`,
		id, time.Now(),
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// Token operations

func (r *Repository) CreateToken(ctx context.Context, token OIDCToken) (*OIDCToken, error) {
	query := `
		INSERT INTO oidc_tokens
			(client_id, user_id, session_id, access_token_hash, refresh_token_hash, scope, access_expires_at, refresh_expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, client_id, user_id, session_id, access_token_hash, refresh_token_hash, scope, access_expires_at, refresh_expires_at, revoked_at, created_at`

	row := r.db.QueryRow(ctx, query,
		token.ClientPK, token.UserID, token.SessionID,
		token.AccessTokenHash, token.RefreshTokenHash, token.Scope,
		token.AccessExpiresAt, token.RefreshExpiresAt,
	)
	return scanOIDCToken(row)
}

func (r *Repository) FindTokenByAccessHash(ctx context.Context, hash string) (*OIDCToken, error) {
	query := `
		SELECT id, client_id, user_id, session_id, access_token_hash, refresh_token_hash, scope, access_expires_at, refresh_expires_at, revoked_at, created_at
		FROM oidc_tokens
		WHERE access_token_hash = $1`
	return scanOIDCToken(r.db.QueryRow(ctx, query, hash))
}

func (r *Repository) FindTokenByRefreshHash(ctx context.Context, hash string) (*OIDCToken, error) {
	query := `
		SELECT id, client_id, user_id, session_id, access_token_hash, refresh_token_hash, scope, access_expires_at, refresh_expires_at, revoked_at, created_at
		FROM oidc_tokens
		WHERE refresh_token_hash = $1`
	return scanOIDCToken(r.db.QueryRow(ctx, query, hash))
}

func (r *Repository) RevokeToken(ctx context.Context, id uuid.UUID) (bool, error) {
	tag, err := r.db.Exec(ctx,
		`UPDATE oidc_tokens SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`,
		id, time.Now(),
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (r *Repository) RevokeTokenByAccessHashForClient(ctx context.Context, hash string, clientPK uuid.UUID) (bool, error) {
	tag, err := r.db.Exec(ctx,
		`UPDATE oidc_tokens SET revoked_at = $3 WHERE access_token_hash = $1 AND client_id = $2 AND revoked_at IS NULL`,
		hash, clientPK, time.Now(),
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (r *Repository) RevokeTokenByRefreshHashForClient(ctx context.Context, hash string, clientPK uuid.UUID) (bool, error) {
	tag, err := r.db.Exec(ctx,
		`UPDATE oidc_tokens SET revoked_at = $3 WHERE refresh_token_hash = $1 AND client_id = $2 AND revoked_at IS NULL`,
		hash, clientPK, time.Now(),
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (r *Repository) RevokeTokensByUserAndClient(ctx context.Context, userID uuid.UUID, clientPK uuid.UUID) error {
	_, err := r.db.Exec(ctx,
		`UPDATE oidc_tokens SET revoked_at = $3 WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`,
		userID, clientPK, time.Now(),
	)
	return err
}

func (r *Repository) ListActiveClientIDsBySession(ctx context.Context, sessionID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := r.db.Query(ctx, `
		SELECT DISTINCT client_id
		FROM oidc_tokens
		WHERE session_id = $1 AND revoked_at IS NULL`,
		sessionID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var clientIDs []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		clientIDs = append(clientIDs, id)
	}
	return clientIDs, rows.Err()
}

func (r *Repository) RevokeTokensBySession(ctx context.Context, sessionID uuid.UUID) error {
	_, err := r.db.Exec(ctx, `
		UPDATE oidc_tokens
		SET revoked_at = $2
		WHERE session_id = $1 AND revoked_at IS NULL`,
		sessionID, time.Now(),
	)
	return err
}

// IsSessionActive checks if the linked platform session is active and unexpired
// (used during initial authorization code exchange).
func (r *Repository) IsSessionActive(ctx context.Context, sessionID uuid.UUID) (bool, error) {
	var isActive bool
	var revokedAt *time.Time
	var expiresAt time.Time

	err := r.db.QueryRow(ctx,
		`SELECT is_active, revoked_at, expires_at FROM sessions WHERE id = $1`,
		sessionID,
	).Scan(&isActive, &revokedAt, &expiresAt)
	if err != nil {
		return false, err
	}

	if !isActive || revokedAt != nil || time.Now().After(expiresAt) {
		return false, nil
	}
	return true, nil
}

// IsSessionNotRevoked checks that the linked platform session has not been explicitly
// revoked (used for refresh tokens, userinfo, and introspection so long-lived refresh
// tokens are not prematurely invalidated by a shorter platform cookie TTL, while still
// honoring explicit logout / Single Logout immediately).
func (r *Repository) IsSessionNotRevoked(ctx context.Context, sessionID uuid.UUID) (bool, error) {
	var isActive bool
	var revokedAt *time.Time

	err := r.db.QueryRow(ctx,
		`SELECT is_active, revoked_at FROM sessions WHERE id = $1`,
		sessionID,
	).Scan(&isActive, &revokedAt)
	if err != nil {
		return false, err
	}

	if !isActive || revokedAt != nil {
		return false, nil
	}
	return true, nil
}

// Consent operations

func (r *Repository) GetConsent(ctx context.Context, userID uuid.UUID, clientPK uuid.UUID) (*OIDCConsent, error) {
	query := `
		SELECT id, user_id, client_id, scopes, created_at, updated_at
		FROM oidc_consents
		WHERE user_id = $1 AND client_id = $2`

	var c OIDCConsent
	err := r.db.QueryRow(ctx, query, userID, clientPK).Scan(
		&c.ID, &c.UserID, &c.ClientPK, &c.Scopes, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrConsentNotFound
		}
		return nil, err
	}
	return &c, nil
}

func (r *Repository) UpsertConsent(ctx context.Context, userID uuid.UUID, clientPK uuid.UUID, scopes string) (*OIDCConsent, error) {
	query := `
		INSERT INTO oidc_consents (user_id, client_id, scopes, updated_at)
		VALUES ($1, $2, $3, now())
		ON CONFLICT (user_id, client_id)
		DO UPDATE SET scopes = EXCLUDED.scopes, updated_at = now()
		RETURNING id, user_id, client_id, scopes, created_at, updated_at`

	var c OIDCConsent
	err := r.db.QueryRow(ctx, query, userID, clientPK, scopes).Scan(
		&c.ID, &c.UserID, &c.ClientPK, &c.Scopes, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (r *Repository) DeleteConsent(ctx context.Context, userID uuid.UUID, clientPK uuid.UUID) error {
	_, err := r.db.Exec(ctx,
		`DELETE FROM oidc_consents WHERE user_id = $1 AND client_id = $2`,
		userID, clientPK,
	)
	return err
}

// Transaction operations

func (r *Repository) CreateTransaction(ctx context.Context, tx OIDCAuthorizationTransaction) (*OIDCAuthorizationTransaction, error) {
	query := `
		INSERT INTO oidc_authorization_transactions
			(client_id, user_id, session_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, response_type, status, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING id, client_id, user_id, session_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, response_type, status, expires_at, created_at`

	row := r.db.QueryRow(ctx, query,
		tx.ClientPK, tx.UserID, tx.SessionID, tx.RedirectURI, tx.Scope, tx.State, tx.Nonce,
		tx.CodeChallenge, tx.CodeChallengeMethod, tx.ResponseType, tx.Status, tx.ExpiresAt,
	)
	return scanTransaction(row)
}

func (r *Repository) FindTransactionByID(ctx context.Context, id uuid.UUID) (*OIDCAuthorizationTransaction, error) {
	query := `
		SELECT id, client_id, user_id, session_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, response_type, status, expires_at, created_at
		FROM oidc_authorization_transactions
		WHERE id = $1`

	tx, err := scanTransaction(r.db.QueryRow(ctx, query, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrTransactionNotFound
		}
		return nil, err
	}
	return tx, nil
}

// IsTransactionActive reports whether txID refers to a pending, unexpired OIDC authorization transaction.
func (r *Repository) IsTransactionActive(ctx context.Context, txID string) bool {
	parsed, err := uuid.Parse(txID)
	if err != nil {
		return false
	}
	tx, err := r.FindTransactionByID(ctx, parsed)
	if err != nil {
		return false
	}
	return tx.Status == "pending" && time.Now().Before(tx.ExpiresAt)
}

func (r *Repository) UpdateTransactionUserID(ctx context.Context, id uuid.UUID, userID uuid.UUID) error {
	_, err := r.db.Exec(ctx,
		`UPDATE oidc_authorization_transactions SET user_id = $2 WHERE id = $1`,
		id, userID,
	)
	return err
}

func (r *Repository) UpdateTransactionSelection(ctx context.Context, id uuid.UUID, userID uuid.UUID, sessionID uuid.UUID) error {
	_, err := r.db.Exec(ctx,
		`UPDATE oidc_authorization_transactions SET user_id = $2, session_id = $3 WHERE id = $1`,
		id, userID, sessionID,
	)
	return err
}

func (r *Repository) UpdateTransactionStatus(ctx context.Context, id uuid.UUID, status string) error {
	_, err := r.db.Exec(ctx,
		`UPDATE oidc_authorization_transactions SET status = $2 WHERE id = $1`,
		id, status,
	)
	return err
}

func (r *Repository) UpdateTransactionStatusIfPending(ctx context.Context, id uuid.UUID, status string) (bool, error) {
	tag, err := r.db.Exec(ctx,
		`UPDATE oidc_authorization_transactions SET status = $2 WHERE id = $1 AND status = 'pending'`,
		id, status,
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func scanAuthCode(row pgx.Row) (*AuthorizationCode, error) {
	var ac AuthorizationCode
	if err := row.Scan(
		&ac.ID, &ac.CodeHash, &ac.ClientPK, &ac.UserID, &ac.SessionID,
		&ac.RedirectURI, &ac.Scope, &ac.State, &ac.Nonce,
		&ac.CodeChallenge, &ac.CodeChallengeMethod,
		&ac.ExpiresAt, &ac.ConsumedAt, &ac.CreatedAt,
	); err != nil {
		return nil, err
	}
	return &ac, nil
}

func scanOIDCToken(row pgx.Row) (*OIDCToken, error) {
	var t OIDCToken
	if err := row.Scan(
		&t.ID, &t.ClientPK, &t.UserID, &t.SessionID,
		&t.AccessTokenHash, &t.RefreshTokenHash, &t.Scope,
		&t.AccessExpiresAt, &t.RefreshExpiresAt,
		&t.RevokedAt, &t.CreatedAt,
	); err != nil {
		return nil, err
	}
	return &t, nil
}

func scanTransaction(row pgx.Row) (*OIDCAuthorizationTransaction, error) {
	var tx OIDCAuthorizationTransaction
	if err := row.Scan(
		&tx.ID, &tx.ClientPK, &tx.UserID, &tx.SessionID, &tx.RedirectURI, &tx.Scope,
		&tx.State, &tx.Nonce, &tx.CodeChallenge, &tx.CodeChallengeMethod,
		&tx.ResponseType, &tx.Status, &tx.ExpiresAt, &tx.CreatedAt,
	); err != nil {
		return nil, err
	}
	return &tx, nil
}
