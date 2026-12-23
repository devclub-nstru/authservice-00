package outbox

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Event struct {
	ID            uuid.UUID
	TaskType      string
	Queue         string
	Payload       []byte
	Attempts      int
	MaxAttempts   int
	NextAttemptAt time.Time
	PublishedAt   *time.Time
	LastError     *string
	CreatedAt     time.Time
}

type Repository struct {
	db *pgxpool.Pool
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db}
}

func (r *Repository) InsertTx(ctx context.Context, tx pgx.Tx, taskType string, queue string, payload []byte) error {
	if queue == "" {
		queue = "default"
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO outbox_events (task_type, queue, payload)
		VALUES ($1, $2, $3)
	`, taskType, queue, payload)
	return err
}

func (r *Repository) ClaimPendingTx(ctx context.Context, tx pgx.Tx, limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := tx.Query(ctx, `
		SELECT id, task_type, queue, payload, attempts, max_attempts, next_attempt_at, published_at, last_error, created_at
		FROM outbox_events
		WHERE published_at IS NULL
		  AND attempts < max_attempts
		  AND next_attempt_at <= NOW()
		ORDER BY next_attempt_at ASC, created_at ASC
		FOR UPDATE SKIP LOCKED
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []Event
	for rows.Next() {
		var evt Event
		if err := rows.Scan(
			&evt.ID,
			&evt.TaskType,
			&evt.Queue,
			&evt.Payload,
			&evt.Attempts,
			&evt.MaxAttempts,
			&evt.NextAttemptAt,
			&evt.PublishedAt,
			&evt.LastError,
			&evt.CreatedAt,
		); err != nil {
			return nil, err
		}
		events = append(events, evt)
	}
	return events, rows.Err()
}

func (r *Repository) MarkPublishedTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	_, err := tx.Exec(ctx, `
		UPDATE outbox_events
		SET published_at = NOW(), last_error = NULL, payload = '{}'::jsonb
		WHERE id = $1
	`, id)
	return err
}

func (r *Repository) MarkFailedTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, errMsg string, nextAttemptAt time.Time) error {
	_, err := tx.Exec(ctx, `
		UPDATE outbox_events
		SET attempts = attempts + 1,
		    last_error = $2,
		    next_attempt_at = $3
		WHERE id = $1
	`, id, errMsg, nextAttemptAt)
	return err
}

func (r *Repository) PrunePublished(ctx context.Context, olderThan time.Duration) (int64, error) {
	cutoff := time.Now().Add(-olderThan)
	tag, err := r.db.Exec(ctx, `
		DELETE FROM outbox_events
		WHERE published_at IS NOT NULL
		  AND published_at < $1
	`, cutoff)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
