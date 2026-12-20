package workers

import (
	"context"
	"fmt"
	"log"
	"time"

	"kael/internal/cleanup"
	"kael/internal/config"
	"kael/internal/email"
	"kael/internal/oidc"
	"kael/internal/outbox"
	"kael/internal/ques"

	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5/pgxpool"
)

func Run(cfg *config.Config, mailer *email.Client, pool *pgxpool.Pool) error {
	server, err := ques.NewServer(cfg)
	if err != nil {
		return err
	}

	scheduler, err := ques.NewScheduler(cfg)
	if err != nil {
		return err
	}

	if _, err := scheduler.Register(
		cfg.CleanupFastCron,
		asynq.NewTask(ques.TaskCleanupFast, nil),
		asynq.Queue(ques.QueueLow),
		asynq.Unique(25*time.Minute),
	); err != nil {
		return fmt.Errorf("failed to register fast cleanup schedule (%q): %w", cfg.CleanupFastCron, err)
	}

	if _, err := scheduler.Register(
		cfg.CleanupDailyCron,
		asynq.NewTask(ques.TaskCleanupDaily, nil),
		asynq.Queue(ques.QueueLow),
		asynq.Unique(23*time.Hour),
	); err != nil {
		return fmt.Errorf("failed to register daily cleanup schedule (%q): %w", cfg.CleanupDailyCron, err)
	}

	if err := scheduler.Start(); err != nil {
		return fmt.Errorf("failed to start scheduler: %w", err)
	}
	defer scheduler.Shutdown()

	log.Printf("Cleanup scheduler started (fast=%q, daily=%q)", cfg.CleanupFastCron, cfg.CleanupDailyCron)

	asynqClient, err := ques.NewClient(cfg)
	if err != nil {
		return fmt.Errorf("failed to create asynq client for outbox relay: %w", err)
	}
	defer asynqClient.Close()

	relayCtx, cancelRelay := context.WithCancel(context.Background())
	relayDone := make(chan struct{})
	relay := outbox.NewRelay(pool, outbox.NewRepository(pool), asynqClient, 1*time.Second, 50)
	go func() {
		defer close(relayDone)
		relay.Start(relayCtx)
	}()
	defer func() {
		cancelRelay()
		<-relayDone
	}()
	log.Println("Outbox relay started")

	mux := asynq.NewServeMux()
	emailConsumer := email.NewConsumer(mailer)
	emailConsumer.Register(mux)

	cleanupConsumer := cleanup.NewConsumer(pool, cfg)
	cleanupConsumer.Register(mux)

	backChannelLogoutConsumer := oidc.NewBackChannelLogoutConsumer()
	backChannelLogoutConsumer.Register(mux)

	return server.Run(mux)
}
