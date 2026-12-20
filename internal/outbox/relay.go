package outbox

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	defaultPollInterval = 1 * time.Second
	defaultBatchSize    = 50
	maxRetryBackoff     = 5 * time.Minute
	pruneInterval       = 1 * time.Hour
	publishedRetention  = 7 * 24 * time.Hour
)

type Relay struct {
	pool         *pgxpool.Pool
	repo         *Repository
	asynqClient  *asynq.Client
	pollInterval time.Duration
	batchSize    int
}

func NewRelay(pool *pgxpool.Pool, repo *Repository, asynqClient *asynq.Client, pollInterval time.Duration, batchSize int) *Relay {
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	if batchSize <= 0 {
		batchSize = defaultBatchSize
	}
	return &Relay{
		pool:         pool,
		repo:         repo,
		asynqClient:  asynqClient,
		pollInterval: pollInterval,
		batchSize:    batchSize,
	}
}

// Start runs the outbox relay loop until ctx is cancelled.
func (r *Relay) Start(ctx context.Context) {
	pollTicker := time.NewTicker(r.pollInterval)
	defer pollTicker.Stop()

	pruneTicker := time.NewTicker(pruneInterval)
	defer pruneTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-pollTicker.C:
			for {
				n, err := r.DrainOnce(ctx)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					log.Printf("outbox relay drain error: %v", err)
					break
				}
				if n < r.batchSize {
					break
				}
			}
		case <-pruneTicker.C:
			if deleted, err := r.repo.PrunePublished(ctx, publishedRetention); err != nil {
				log.Printf("outbox relay prune error: %v", err)
			} else if deleted > 0 {
				log.Printf("outbox relay pruned %d published events", deleted)
			}
		}
	}
}

// DrainOnce claims a batch of pending outbox events under FOR UPDATE SKIP LOCKED,
// enqueues each to Asynq with a deterministic TaskID for idempotency, and commits.
func (r *Relay) DrainOnce(ctx context.Context) (int, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	events, err := r.repo.ClaimPendingTx(ctx, tx, r.batchSize)
	if err != nil {
		return 0, err
	}
	if len(events) == 0 {
		return 0, nil
	}

	for _, evt := range events {
		task := asynq.NewTask(evt.TaskType, evt.Payload)
		_, enqueueErr := r.asynqClient.EnqueueContext(
			ctx,
			task,
			asynq.Queue(evt.Queue),
			asynq.TaskID("outbox:"+evt.ID.String()),
			asynq.MaxRetry(5),
		)

		// ErrTaskIDConflict means this outbox event was already enqueued in a previous
		// attempt whose DB commit didn't complete — safe to mark published.
		if enqueueErr == nil || errors.Is(enqueueErr, asynq.ErrTaskIDConflict) {
			if err := r.repo.MarkPublishedTx(ctx, tx, evt.ID); err != nil {
				return 0, err
			}
			continue
		}

		backoff := computeBackoff(evt.Attempts)
		if err := r.repo.MarkFailedTx(ctx, tx, evt.ID, enqueueErr.Error(), time.Now().Add(backoff)); err != nil {
			return 0, err
		}
		log.Printf("outbox event %s (%s) enqueue failed (attempt %d/%d): %v", evt.ID, evt.TaskType, evt.Attempts+1, evt.MaxAttempts, enqueueErr)
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return len(events), nil
}

func computeBackoff(attempts int) time.Duration {
	if attempts < 0 {
		attempts = 0
	}
	if attempts > 10 {
		attempts = 10
	}
	d := time.Duration(1<<attempts) * 2 * time.Second
	if d > maxRetryBackoff {
		return maxRetryBackoff
	}
	return d
}
