package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"kael/internal/ques"

	"github.com/google/uuid"
	"github.com/hibiken/asynq"
)

var errRestrictedIP = errors.New("restricted IP address")

type BackChannelLogoutPayload struct {
	ClientID       string `json:"client_id"`
	BackChannelURI string `json:"backchannel_uri"`
	LogoutToken    string `json:"logout_token"`
}

type BackChannelLogoutConsumer struct {
	client *http.Client
}

func NewBackChannelLogoutConsumer() *BackChannelLogoutConsumer {
	return &BackChannelLogoutConsumer{
		client: newSSRFSafeHTTPClient(5 * time.Second),
	}
}

func (c *BackChannelLogoutConsumer) Register(mux *asynq.ServeMux) {
	mux.HandleFunc(ques.TaskOIDCBackChannelLogout, c.handleBackChannelLogout)
}

func (c *BackChannelLogoutConsumer) handleBackChannelLogout(ctx context.Context, task *asynq.Task) error {
	var payload BackChannelLogoutPayload
	if err := json.Unmarshal(task.Payload(), &payload); err != nil {
		return fmt.Errorf("invalid backchannel logout payload: %w: %v", asynq.SkipRetry, err)
	}
	if payload.BackChannelURI == "" || payload.LogoutToken == "" {
		return fmt.Errorf("missing backchannel logout fields: %w", asynq.SkipRetry)
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	form := url.Values{}
	form.Set("logout_token", payload.LogoutToken)

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, payload.BackChannelURI, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("invalid backchannel logout URI for client %s: %w: %v", payload.ClientID, asynq.SkipRetry, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.client.Do(req)
	if err != nil {
		if errors.Is(err, errRestrictedIP) {
			log.Printf("oidc backchannel logout blocked (restricted IP) for client %s: %v", payload.ClientID, err)
			return fmt.Errorf("%w: %v", asynq.SkipRetry, err)
		}
		return fmt.Errorf("backchannel logout request failed for client %s: %w", payload.ClientID, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}

	// Retry transient errors (5xx, 408, 429); skip retry on permanent 4xx rejections.
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests {
		return fmt.Errorf("backchannel logout for client %s returned transient status %d", payload.ClientID, resp.StatusCode)
	}

	log.Printf("oidc backchannel logout permanently rejected for client %s with status %d", payload.ClientID, resp.StatusCode)
	return fmt.Errorf("backchannel logout for client %s returned status %d: %w", payload.ClientID, resp.StatusCode, asynq.SkipRetry)
}

// SessionRevokedConsumer handles durable session:revoked outbox events by
// revoking linked OIDC tokens and enqueueing back-channel logout deliveries.
type SessionRevokedConsumer struct {
	oidcService *Service
}

func NewSessionRevokedConsumer(oidcService *Service) *SessionRevokedConsumer {
	return &SessionRevokedConsumer{oidcService: oidcService}
}

func (c *SessionRevokedConsumer) Register(mux *asynq.ServeMux) {
	mux.HandleFunc(ques.TaskSessionRevoked, c.handleSessionRevoked)
}

func (c *SessionRevokedConsumer) handleSessionRevoked(ctx context.Context, task *asynq.Task) error {
	var payload ques.SessionRevokedPayload
	if err := json.Unmarshal(task.Payload(), &payload); err != nil {
		return fmt.Errorf("invalid session revoked payload: %w: %v", asynq.SkipRetry, err)
	}
	userID, err := uuid.Parse(payload.UserID)
	if err != nil {
		return fmt.Errorf("invalid user_id in session revoked payload: %w: %v", asynq.SkipRetry, err)
	}
	sessionID, err := uuid.Parse(payload.SessionID)
	if err != nil {
		return fmt.Errorf("invalid session_id in session revoked payload: %w: %v", asynq.SkipRetry, err)
	}
	return c.oidcService.PerformSingleLogout(ctx, userID, sessionID)
}
