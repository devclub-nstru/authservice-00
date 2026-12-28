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

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresAuthTxStore executes multi-table auth token + transactional outbox writes
// inside single Postgres transactions so no auth flow leaves orphaned tokens on Redis outages.
type PostgresAuthTxStore struct {
	db         *pgxpool.Pool
	usersRepo  *users.Repository
	tokensRepo *tokens.Repository
	outboxRepo *outbox.Repository
}

func NewPostgresAuthTxStore(db *pgxpool.Pool, usersRepo *users.Repository, tokensRepo *tokens.Repository, outboxRepo *outbox.Repository) *PostgresAuthTxStore {
	return &PostgresAuthTxStore{
		db:         db,
		usersRepo:  usersRepo,
		tokensRepo: tokensRepo,
		outboxRepo: outboxRepo,
	}
}

func (s *PostgresAuthTxStore) CreateUserWithVerification(ctx context.Context, params users.CreateUserParams, verifyParams tokens.CreateEmailVerificationParams, emailPayload email.TaskPayload) (*users.User, error) {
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

	verifyParams.UserID = user.ID
	if err := s.tokensRepo.CreateEmailVerificationTx(ctx, tx, verifyParams); err != nil {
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

func (s *PostgresAuthTxStore) CreatePasswordResetWithEmail(ctx context.Context, userID uuid.UUID, tokenHash string, expiresAt time.Time, emailPayload email.TaskPayload) error {
	payloadBytes, err := json.Marshal(emailPayload)
	if err != nil {
		return err
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if err := s.tokensRepo.RevokePendingPasswordResetTokensTx(ctx, tx, userID); err != nil {
		return err
	}

	if err := s.tokensRepo.CreatePasswordResetTx(ctx, tx, userID, tokenHash, expiresAt); err != nil {
		return err
	}

	if err := s.outboxRepo.InsertTx(ctx, tx, ques.TaskPasswordReset, ques.QueueDefault, payloadBytes); err != nil {
		return err
	}

	return tx.Commit(ctx)
}

func (s *PostgresAuthTxStore) StageEmailChangeWithEmail(ctx context.Context, userID uuid.UUID, targetEmail string, tokenHash string, expiresAt time.Time, emailPayload email.TaskPayload) error {
	payloadBytes, err := json.Marshal(emailPayload)
	if err != nil {
		return err
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if err := s.tokensRepo.RevokePendingEmailChangeTokensTx(ctx, tx, userID); err != nil {
		return err
	}

	if err := s.usersRepo.SetPendingEmailTx(ctx, tx, userID, targetEmail); err != nil {
		return err
	}

	if err := s.tokensRepo.CreateEmailChangeVerificationTx(ctx, tx, userID, targetEmail, tokenHash, expiresAt); err != nil {
		return err
	}

	if err := s.outboxRepo.InsertTx(ctx, tx, ques.TaskEmailVerification, ques.QueueDefault, payloadBytes); err != nil {
		return err
	}

	return tx.Commit(ctx)
}

func (s *PostgresAuthTxStore) CreateEmailVerificationWithEmail(ctx context.Context, verifyParams tokens.CreateEmailVerificationParams, emailPayload email.TaskPayload) error {
	payloadBytes, err := json.Marshal(emailPayload)
	if err != nil {
		return err
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if err := s.tokensRepo.RevokePendingSignupVerificationTokensTx(ctx, tx, verifyParams.UserID); err != nil {
		return err
	}

	if err := s.tokensRepo.CreateEmailVerificationTx(ctx, tx, verifyParams); err != nil {
		return err
	}

	if err := s.outboxRepo.InsertTx(ctx, tx, ques.TaskEmailVerification, ques.QueueDefault, payloadBytes); err != nil {
		return err
	}

	return tx.Commit(ctx)
}
