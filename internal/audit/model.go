package audit

import (
	"time"

	"github.com/google/uuid"
)

const (
	StatusSuccess = "success"
	StatusFailure = "failure"

	// Auth events
	ActionLoginSuccess    = "auth.login"
	ActionLoginFailed     = "auth.login_failed"
	ActionLogout          = "auth.logout"
	ActionMFAVerified     = "auth.mfa_verified"
	ActionMFAFailed       = "auth.mfa_failed"
	ActionPasswordChanged = "auth.password_changed"
	ActionPasswordReset   = "auth.password_reset"

	// MFA management events
	ActionMFAEnabled  = "mfa.enabled"
	ActionMFADisabled = "mfa.disabled"

	// Client management events
	ActionClientCreated       = "client.created"
	ActionClientUpdated       = "client.updated"
	ActionClientDeleted       = "client.deleted"
	ActionClientSecretRotated = "client.secret_rotated"
	ActionClientMemberAdded   = "client.member_added"
	ActionClientMemberRemoved = "client.member_removed"
	ActionClientInviteRemoved = "client.invite_removed"

	// OIDC events
	ActionOIDCAccessDenied    = "oidc.access_denied"
	ActionOIDCAppAuthorized   = "oidc.app_authorized"
	ActionOIDCAppDenied       = "oidc.app_denied"
	ActionOIDCAppDisconnected = "oidc.app_disconnected"
	ActionOIDCTokenRevoked    = "oidc.token_revoked"
	ActionOIDCLogout          = "oidc.logout"
)

type AuditLog struct {
	ID          uuid.UUID      `json:"id"`
	ActorUserID *uuid.UUID     `json:"actor_user_id,omitempty"`
	ClientID    *uuid.UUID     `json:"client_id,omitempty"`
	Action      string         `json:"action"`
	Status      string         `json:"status"`
	IPAddress   *string        `json:"ip_address,omitempty"`
	UserAgent   *string        `json:"user_agent,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
}

type Event struct {
	ActorUserID *uuid.UUID
	ClientID    *uuid.UUID
	Action      string
	Status      string
	IPAddress   string
	UserAgent   string
	Metadata    map[string]any
}
