package auth

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"kael/internal/email"
	"kael/internal/outbox"
	"kael/internal/ques"
	"kael/internal/tokens"
	"kael/internal/users"

	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresSignupStore executes atomic user creation + email verification token +
// transactional outbox insertion inside a single Postgres transaction.
type PostgresSignupStore struct {
	db         *pgxpool.Pool
	usersRepo  *users.Repository
	tokensRepo *tokens.Repository
	outboxRepo *outbox.Repository
}

func NewPostgresSignupStore(db *pgxpool.Pool, usersRepo *users.Repository, tokensRepo *tokens.Repository, outboxRepo *outbox.Repository) *PostgresSignupStore {
	return &PostgresSignupStore{
		db:         db,
		usersRepo:  usersRepo,
		tokensRepo: tokensRepo,
		outboxRepo: outboxRepo,
	}
}

func (s *PostgresSignupStore) CreateUserWithVerification(ctx context.Context, params users.CreateUserParams, verifyHash string, verifyExpires time.Time, emailPayload email.TaskPayload) (*users.User, error) {
	payloadBytes, err := json.Marshal(emailPayload)
	if err != nil {
		return nil, err
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	user, err := s.usersRepo.CreateTx(ctx, tx, params)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrUserExists
		}
		return nil, err
	}

	if err := s.tokensRepo.CreateEmailVerificationTx(ctx, tx, user.ID, verifyHash, verifyExpires); err != nil {
		return nil, err
	}

	if err := s.outboxRepo.InsertTx(ctx, tx, ques.TaskEmailVerification, ques.QueueDefault, payloadBytes); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return user, nil
}

// AsynqEmailEnqueuer dispatches transactional emails to Asynq.
type AsynqEmailEnqueuer struct {
	client *asynq.Client
}

func NewAsynqEmailEnqueuer(client *asynq.Client) *AsynqEmailEnqueuer {
	return &AsynqEmailEnqueuer{client: client}
}

func (e *AsynqEmailEnqueuer) Enqueue(ctx context.Context, taskType string, payload email.TaskPayload) error {
	if e == nil || e.client == nil {
		return errors.New("asynq not configured")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = e.client.EnqueueContext(ctx, asynq.NewTask(taskType, data), asynq.Queue(ques.QueueDefault), asynq.MaxRetry(5))
	return err
}
