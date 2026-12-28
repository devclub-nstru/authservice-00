package sessions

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

func (r *Repository) Create(ctx context.Context, session Session) (*Session, error) {
	query := `
		WITH inserted AS (
			INSERT INTO sessions (id, user_id, device_id, session_token_hash, ip_address, user_agent, expires_at, is_active, mfa_pending)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			RETURNING id, user_id, device_id, session_token_hash, ip_address, user_agent, created_at, last_seen_at, expires_at, revoked_at, is_active, mfa_pending
		)
		SELECT i.*, u.email_verified
		FROM inserted i
		JOIN users u ON i.user_id = u.id`

	row := r.db.QueryRow(ctx, query,
		session.ID,
		session.UserID,
		session.DeviceID,
		session.TokenHash,
		session.IPAddress,
		session.UserAgent,
		session.ExpiresAt,
		session.IsActive,
		session.MFAPending,
	)
	return scanSession(row)
}

func (r *Repository) RevokeActiveByUserDevice(ctx context.Context, userID uuid.UUID, deviceID string) error {
	query := `
		UPDATE sessions
		SET revoked_at = $3, is_active = false
		WHERE user_id = $1 AND device_id = $2 AND is_active = true`
	_, err := r.db.Exec(ctx, query, userID, deviceID, time.Now())
	return err
}

func (r *Repository) RevokeActiveByUserDeviceTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, deviceID string, now time.Time) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `
		UPDATE sessions
		SET revoked_at = $3, is_active = false
		WHERE user_id = $1 AND device_id = $2 AND is_active = true
		RETURNING id`, userID, deviceID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (r *Repository) FindByTokenHash(ctx context.Context, tokenHash string) (*Session, error) {
	query := `
		SELECT s.id, s.user_id, s.device_id, s.session_token_hash, s.ip_address, s.user_agent, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at, s.is_active, s.mfa_pending, u.email_verified
		FROM sessions s
		JOIN users u ON s.user_id = u.id
		WHERE s.session_token_hash = $1`
	row := r.db.QueryRow(ctx, query, tokenHash)
	return scanSession(row)
}

func (r *Repository) BeginTx(ctx context.Context) (pgx.Tx, error) {
	return r.db.Begin(ctx)
}

func (r *Repository) FindByID(ctx context.Context, sessionID uuid.UUID) (*Session, error) {
	query := `
		SELECT s.id, s.user_id, s.device_id, s.session_token_hash, s.ip_address, s.user_agent, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at, s.is_active, s.mfa_pending, u.email_verified
		FROM sessions s
		JOIN users u ON s.user_id = u.id
		WHERE s.id = $1`
	row := r.db.QueryRow(ctx, query, sessionID)
	return scanSession(row)
}

func (r *Repository) FindByIDForUpdateTx(ctx context.Context, tx pgx.Tx, sessionID uuid.UUID) (*Session, error) {
	query := `
		SELECT s.id, s.user_id, s.device_id, s.session_token_hash, s.ip_address, s.user_agent, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at, s.is_active, s.mfa_pending, u.email_verified
		FROM sessions s
		JOIN users u ON s.user_id = u.id
		WHERE s.id = $1
		FOR UPDATE OF s`
	row := tx.QueryRow(ctx, query, sessionID)
	return scanSession(row)
}

func (r *Repository) ListByUser(ctx context.Context, userID uuid.UUID) ([]Session, error) {
	query := `
		SELECT s.id, s.user_id, s.device_id, s.session_token_hash, s.ip_address, s.user_agent, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at, s.is_active, s.mfa_pending, u.email_verified
		FROM sessions s
		JOIN users u ON s.user_id = u.id
		WHERE s.user_id = $1 ORDER BY s.created_at DESC`

	rows, err := r.db.Query(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sessions []Session
	for rows.Next() {
		session, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, *session)
	}
	return sessions, rows.Err()
}

func (r *Repository) RevokeByIDTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, sessionID uuid.UUID, now time.Time) (bool, error) {
	query := `
		UPDATE sessions
		SET revoked_at = $3, is_active = false
		WHERE id = $1 AND user_id = $2 AND is_active = true`
	tag, err := tx.Exec(ctx, query, sessionID, userID, now)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (r *Repository) RevokeAllByUserTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, now time.Time) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `
		UPDATE sessions
		SET revoked_at = $2, is_active = false
		WHERE user_id = $1 AND is_active = true
		RETURNING id`, userID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (r *Repository) RevokeAllByUserExceptTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, keepSessionID uuid.UUID, now time.Time) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `
		UPDATE sessions
		SET revoked_at = $3, is_active = false
		WHERE user_id = $1 AND id <> $2 AND is_active = true
		RETURNING id`, userID, keepSessionID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (r *Repository) UpdateLastSeen(ctx context.Context, sessionID uuid.UUID) error {
	query := `UPDATE sessions SET last_seen_at = $2 WHERE id = $1`
	_, err := r.db.Exec(ctx, query, sessionID, time.Now())
	return err
}

func (r *Repository) RotateToken(ctx context.Context, sessionID uuid.UUID, tokenHash string, expiresAt time.Time) error {
	query := `
		UPDATE sessions
		SET session_token_hash = $2, expires_at = $3, last_seen_at = $4
		WHERE id = $1`
	_, err := r.db.Exec(ctx, query, sessionID, tokenHash, expiresAt, time.Now())
	return err
}

func (r *Repository) RotateTokenTx(ctx context.Context, tx pgx.Tx, sessionID uuid.UUID, oldTokenHash string, newTokenHash string, expiresAt time.Time, now time.Time) (bool, error) {
	query := `
		UPDATE sessions
		SET session_token_hash = $2, expires_at = $3, last_seen_at = $4
		WHERE id = $1 AND session_token_hash = $5`
	tag, err := tx.Exec(ctx, query, sessionID, newTokenHash, expiresAt, now, oldTokenHash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (r *Repository) MarkConsumed(ctx context.Context, sessionID uuid.UUID) error {
	query := `UPDATE sessions SET mfa_pending = false, is_active = true WHERE id = $1`
	_, err := r.db.Exec(ctx, query, sessionID)
	return err
}

func (r *Repository) RevokeByTokenHash(ctx context.Context, tokenHash string) error {
	query := `UPDATE sessions SET revoked_at = $2, is_active = false WHERE session_token_hash = $1`
	_, err := r.db.Exec(ctx, query, tokenHash, time.Now())
	return err
}

func (r *Repository) RevokeByIDInternal(ctx context.Context, sessionID uuid.UUID) error {
	query := `UPDATE sessions SET revoked_at = $2, is_active = false WHERE id = $1`
	_, err := r.db.Exec(ctx, query, sessionID, time.Now())
	return err
}

func (r *Repository) RevokeByIDInternalTx(ctx context.Context, tx pgx.Tx, sessionID uuid.UUID, now time.Time) error {
	query := `UPDATE sessions SET revoked_at = $2, is_active = false WHERE id = $1`
	_, err := tx.Exec(ctx, query, sessionID, now)
	return err
}

func scanSession(row pgx.Row) (*Session, error) {
	var session Session
	if err := row.Scan(
		&session.ID,
		&session.UserID,
		&session.DeviceID,
		&session.TokenHash,
		&session.IPAddress,
		&session.UserAgent,
		&session.CreatedAt,
		&session.LastSeenAt,
		&session.ExpiresAt,
		&session.RevokedAt,
		&session.IsActive,
		&session.MFAPending,
		&session.EmailVerified,
	); err != nil {
		return nil, err
	}
	return &session, nil
}
