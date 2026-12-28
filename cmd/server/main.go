package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"kael/internal/audit"
	"kael/internal/auth"
	"kael/internal/clients"
	"kael/internal/config"
	"kael/internal/database"
	"kael/internal/health"
	"kael/internal/mfa"
	"kael/internal/middleware"
	"kael/internal/oauth"
	"kael/internal/oidc"
	"kael/internal/outbox"
	"kael/internal/ques"
	"kael/internal/rbac"
	"kael/internal/sessions"
	"kael/internal/tokens"
	"kael/internal/users"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// @title           Kael API
// @version         1.0
// @description     Auth API for DevClub services.
// @BasePath        /
func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatal("Unable to load config:", err)
	}

	pool, err := database.Connect(cfg)
	if err != nil {
		log.Fatal("Unable to connect to db:", err)
	}
	defer pool.Close()

	redisClient, err := database.ConnectRedis(cfg)
	if err != nil {
		log.Fatal("Unable to connect to redis:", err)
	}
	defer redisClient.Close()

	asynqClient, err := ques.NewClient(cfg)
	if err != nil {
		log.Fatal("Unable to create asynq client:", err)
	}
	defer asynqClient.Close()

	usersRepo := users.NewRepository(pool)
	outboxRepo := outbox.NewRepository(pool)
	sessionsRepo := sessions.NewRepository(pool)
	sessionsService := sessions.NewService(sessionsRepo, cfg, outboxRepo)
	mfaRepo := mfa.NewRepository(pool)
	tokensRepo := tokens.NewRepository(pool)
	oauthRepo := oauth.NewRepository(pool)
	clientsRepo := clients.NewRepository(pool)
	oidcRepo := oidc.NewRepository(pool)
	rbacRepo := rbac.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)

	clientsService := clients.NewService(clientsRepo, usersRepo, redisClient, oidcRepo)
	authorizeClientManager := func(ctx context.Context, clientPK uuid.UUID, actorUserID uuid.UUID) error {
		_, err := clientsService.AuthorizeManagement(ctx, clientPK, actorUserID)
		return err
	}

	auditService := audit.NewService(auditRepo, func(ctx context.Context, clientPK uuid.UUID, actorUserID uuid.UUID) error {
		if _, err := clientsService.AuthorizeManagement(ctx, clientPK, actorUserID); err != nil {
			if errors.Is(err, clients.ErrNotOwner) {
				return audit.ErrNotOwner
			}
			return audit.ErrClientNotFound
		}
		return nil
	})
	auditHandler := audit.NewHandler(auditService)
	clientsHandler := clients.NewHandler(clientsService, auditService)

	mfaService, err := mfa.NewService(mfaRepo, usersRepo, cfg, redisClient, asynqClient)
	if err != nil {
		log.Fatal("Unable to initialize mfa service:", err)
	}
	mfaService.SetSessionRevoker(sessionsService)
	rbacService := rbac.NewService(rbacRepo, usersRepo)
	rbacHandler := rbac.NewHandler(rbacService)

	oidcService, err := oidc.NewService(cfg, oidcRepo, clientsRepo, usersRepo, asynqClient)
	if err != nil {
		log.Fatal("Unable to initialize OIDC service:", err)
	}
	clientsService.SetBackChannelLogoutNotifier(oidcService)

	oauthService := oauth.NewService(cfg, oauthRepo, usersRepo, redisClient, rbacService)
	authService := auth.NewService(auth.Deps{
		Config:            cfg,
		Users:             usersRepo,
		TxStore:           auth.NewPostgresAuthTxStore(pool, usersRepo, tokensRepo, outboxRepo),
		Sessions:          sessionsService,
		MFA:               mfaService,
		Tokens:            tokensRepo,
		OAuthLister:       oauthService,
		ClientConnections: clientsRepo,
		OIDCTokens:        oidcRepo,
		BackChannelLogout: oidcService,
		UserSync:          rbacService,
		TxChecker:         oidcRepo,
	})
	rateLimiter := middleware.NewRateLimiter(redisClient)
	oidcHandler := oidc.NewHandler(oidcService, cfg, sessionsService, auditService, rateLimiter)

	authHandler := auth.NewHandler(authService, sessionsService, cfg, auditService)
	oauthHandler := oauth.NewHandler(oauthService, authService, sessionsService, cfg, auditService)
	sessionsHandler := sessions.NewHandler(sessionsService, cfg)
	mfaHandler := mfa.NewHandler(mfaService, auditService)

	r := gin.Default()
	if err := r.SetTrustedProxies(cfg.TrustedProxies); err != nil {
		log.Fatal("Failed to configure trusted proxies:", err)
	}
	r.Use(middleware.SecurityHeaders())
	r.Use(middleware.MaxBodyBytes(1 << 20))
	r.Use(middleware.CORS(cfg, redisClient, pool))
	health.RegisterRoutes(r, pool, cfg, rateLimiter)
	auth.RegisterRoutes(r, authHandler, cfg, sessionsService, rateLimiter)
	oauth.RegisterRoutes(r, oauthHandler, cfg, sessionsService, rateLimiter)
	sessions.RegisterRoutes(r, sessionsHandler, middleware.RequireSession(cfg, sessionsService, rateLimiter),
		rateLimiter.RateLimit("rl:sessions:user", cfg.SessionRateLimitPerMinute, time.Minute, middleware.ExtractUser()),
		rateLimiter.RateLimit("rl:sessions:flood:ip", cfg.AuthedIPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
	)
	mfa.RegisterRoutes(r, mfaHandler, cfg, sessionsService, rateLimiter)
	clients.RegisterRoutes(r, clientsHandler, middleware.RequireSession(cfg, sessionsService, rateLimiter),
		rateLimiter.RateLimit("rl:clients:user", cfg.ClientRateLimitPerMinute, time.Minute, middleware.ExtractUser()),
		rateLimiter.RateLimit("rl:clients:flood:ip", cfg.AuthedIPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
	)
	audit.RegisterRoutes(r, auditHandler, middleware.RequireSession(cfg, sessionsService, rateLimiter),
		rateLimiter.RateLimit("rl:audit:user", cfg.ClientRateLimitPerMinute, time.Minute, middleware.ExtractUser()),
		rateLimiter.RateLimit("rl:audit:flood:ip", cfg.AuthedIPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
	)
	oidc.RegisterRoutes(r, oidcHandler, cfg, rateLimiter)
	rbac.RegisterRoutes(r, rbacHandler, clientsRepo, cfg, rateLimiter)
	rbac.RegisterConsoleRoutes(r, rbacHandler, authorizeClientManager, middleware.RequireSession(cfg, sessionsService, rateLimiter),
		rateLimiter.RateLimit("rl:clients:user", cfg.ClientRateLimitPerMinute, time.Minute, middleware.ExtractUser()),
		rateLimiter.RateLimit("rl:clients:flood:ip", cfg.AuthedIPFloodRateLimitPerMinute, time.Minute, middleware.ExtractIP()),
	)

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           r,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("Server starting on port %s", cfg.Port)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatal("Failed to start server:", err)
		}
	case <-ctx.Done():
		log.Println("Shutdown signal received, draining in-flight requests...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("Graceful shutdown error: %v", err)
		} else {
			log.Println("Server stopped cleanly")
		}
	}
}
