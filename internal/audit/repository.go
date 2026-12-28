package audit

import (
	"context"
	"encoding/json"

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

func (r *Repository) Insert(ctx context.Context, ev Event) error {
	status := ev.Status
	if status == "" {
		status = StatusSuccess
	}

	meta := ev.Metadata
	if meta == nil {
		meta = map[string]any{}
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return err
	}

	var ipPtr, uaPtr *string
	if ev.IPAddress != "" {
		ip := ev.IPAddress
		ipPtr = &ip
	}
	if ev.UserAgent != "" {
		ua := ev.UserAgent
		if len(ua) > 512 {
			ua = ua[:512]
		}
		uaPtr = &ua
	}

	_, err = r.db.Exec(ctx, `
		INSERT INTO audit_logs (actor_user_id, client_id, action, status, ip_address, user_agent, metadata)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		ev.ActorUserID, ev.ClientID, ev.Action, status, ipPtr, uaPtr, metaJSON,
	)
	return err
}

func (r *Repository) ListByUser(ctx context.Context, userID uuid.UUID, limit int, offset int) ([]AuditLog, error) {
	rows, err := r.db.Query(ctx, `
		SELECT id, actor_user_id, client_id, action, status, ip_address, user_agent, metadata, created_at
		FROM audit_logs
		WHERE actor_user_id = $1
		ORDER BY created_at DESC
		LIMIT $2 OFFSET $3`,
		userID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanAuditLogs(rows)
}

func (r *Repository) ListByClient(ctx context.Context, clientPK uuid.UUID, limit int, offset int) ([]AuditLog, error) {
	rows, err := r.db.Query(ctx, `
		SELECT id, actor_user_id, client_id, action, status, ip_address, user_agent, metadata, created_at
		FROM audit_logs
		WHERE client_id = $1
		ORDER BY created_at DESC
		LIMIT $2 OFFSET $3`,
		clientPK, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanAuditLogs(rows)
}

func scanAuditLogs(rows pgx.Rows) ([]AuditLog, error) {
	var logs []AuditLog
	for rows.Next() {
		var item AuditLog
		var metaBytes []byte
		if err := rows.Scan(
			&item.ID, &item.ActorUserID, &item.ClientID,
			&item.Action, &item.Status, &item.IPAddress, &item.UserAgent,
			&metaBytes, &item.CreatedAt,
		); err != nil {
			return nil, err
		}
		if len(metaBytes) > 0 {
			_ = json.Unmarshal(metaBytes, &item.Metadata)
		}
		logs = append(logs, item)
	}
	return logs, rows.Err()
}
