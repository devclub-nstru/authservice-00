package cleanup

import (
	"context"
	"fmt"
	"log"
	"time"

	"kael/internal/config"
	"kael/internal/ques"

	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Consumer struct {
	db  *pgxpool.Pool
	cfg *config.Config
}

func NewConsumer(db *pgxpool.Pool, cfg *config.Config) *Consumer {
	return &Consumer{db: db, cfg: cfg}
}

func (c *Consumer) Register(mux *asynq.ServeMux) {
	mux.HandleFunc(ques.TaskCleanupFast, c.handleFastCleanup)
	mux.HandleFunc(ques.TaskCleanupDaily, c.handleDailyCleanup)
}

func (c *Consumer) handleFastCleanup(ctx context.Context, _ *asynq.Task) error {
	now := time.Now()
	cutoff := now.Add(-c.cfg.CleanupFastRetention)

	codesDeleted, err := c.execDelete(ctx, `
		DELETE FROM oidc_authorization_codes
		WHERE expires_at < $1
		   OR (consumed_at IS NOT NULL AND consumed_at < $2)`,
		now, cutoff,
	)
	if err != nil {
		return fmt.Errorf("cleanup oidc_authorization_codes: %w", err)
	}

	txDeleted, err := c.execDelete(ctx, `
		DELETE FROM oidc_authorization_transactions
		WHERE expires_at < $1
		   OR (status IN ('approved', 'denied', 'expired') AND created_at < $2)`,
		now, cutoff,
	)
	if err != nil {
		return fmt.Errorf("cleanup oidc_authorization_transactions: %w", err)
	}

	mfaDeleted, err := c.execDelete(ctx, `
		DELETE FROM mfa_challenges
		WHERE expires_at < $1
		   OR (consumed_at IS NOT NULL AND consumed_at < $2)`,
		now, cutoff,
	)
	if err != nil {
		return fmt.Errorf("cleanup mfa_challenges: %w", err)
	}

	pwResetDeleted, err := c.execDelete(ctx, `
		DELETE FROM password_reset_tokens
		WHERE expires_at < $1
		   OR (used_at IS NOT NULL AND used_at < $2)`,
		now, cutoff,
	)
	if err != nil {
		return fmt.Errorf("cleanup password_reset_tokens: %w", err)
	}

	log.Printf("[cleanup:fast] pruned auth_codes=%d transactions=%d mfa_challenges=%d password_resets=%d",
		codesDeleted, txDeleted, mfaDeleted, pwResetDeleted)
	return nil
}

func (c *Consumer) handleDailyCleanup(ctx context.Context, _ *asynq.Task) error {
	now := time.Now()
	cutoff := now.Add(-c.cfg.CleanupDailyRetention)

	emailVerifyDeleted, err := c.execDelete(ctx, `
		DELETE FROM email_verification_tokens
		WHERE expires_at < $1
		   OR (used_at IS NOT NULL AND used_at < $2)`,
		now, cutoff,
	)
	if err != nil {
		return fmt.Errorf("cleanup email_verification_tokens: %w", err)
	}

	tokensDeleted, err := c.execDelete(ctx, `
		DELETE FROM oidc_tokens
		WHERE (revoked_at IS NOT NULL AND revoked_at < $2)
		   OR (access_expires_at < $1 AND (refresh_expires_at IS NULL OR refresh_expires_at < $1))`,
		now, cutoff,
	)
	if err != nil {
		return fmt.Errorf("cleanup oidc_tokens: %w", err)
	}

	// Never delete a session that still has an active, unexpired OIDC token referencing it,
	// since oidc_tokens.session_id has ON DELETE CASCADE.
	sessionsDeleted, err := c.execDelete(ctx, `
		DELETE FROM sessions s
		WHERE (
			(s.revoked_at IS NOT NULL AND s.revoked_at < $2)
			OR (s.is_active = false AND s.last_seen_at < $2)
			OR (s.expires_at < $2)
		)
		AND NOT EXISTS (
			SELECT 1 FROM oidc_tokens t
			WHERE t.session_id = s.id
			  AND t.revoked_at IS NULL
			  AND (
				  t.access_expires_at > $1
				  OR (t.refresh_expires_at IS NOT NULL AND t.refresh_expires_at > $1)
			  )
		)`,
		now, cutoff,
	)
	if err != nil {
		return fmt.Errorf("cleanup sessions: %w", err)
	}

	outboxDeleted, err := c.execDelete(ctx, `
		DELETE FROM outbox_events
		WHERE (published_at IS NOT NULL AND published_at < $1)
		   OR (published_at IS NULL AND attempts >= max_attempts AND next_attempt_at < $1)`,
		cutoff,
	)
	if err != nil {
		return fmt.Errorf("cleanup outbox_events: %w", err)
	}

	var auditDeleted int64
	if c.cfg.AuditLogRetention > 0 {
		auditCutoff := now.Add(-c.cfg.AuditLogRetention)
		auditDeleted, err = c.execDelete(ctx, `
			DELETE FROM audit_logs
			WHERE created_at < $1`,
			auditCutoff,
		)
		if err != nil {
			return fmt.Errorf("cleanup audit_logs: %w", err)
		}
	}

	log.Printf("[cleanup:daily] pruned email_verifications=%d oidc_tokens=%d sessions=%d outbox=%d audit_logs=%d",
		emailVerifyDeleted, tokensDeleted, sessionsDeleted, outboxDeleted, auditDeleted)
	return nil
}

func (c *Consumer) execDelete(ctx context.Context, query string, args ...any) (int64, error) {
	tag, err := c.db.Exec(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
