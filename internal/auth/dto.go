package auth

import (
	"time"

	"kael/internal/clients"
	"kael/internal/users"
)

type SignupRequest struct {
	Email      string `json:"email" binding:"required,email,max=254"`
	Password   string `json:"password" binding:"required,min=8,max=72"`
	Name       string `json:"name" binding:"omitempty,max=120"`
	Tx         string `json:"tx" binding:"omitempty,max=128"`
	KeepActive bool   `json:"keep_active" binding:"omitempty"`
}

type LoginRequest struct {
	Email      string `json:"email" binding:"required,email"`
	Password   string `json:"password" binding:"required"`
	KeepActive bool   `json:"keep_active" binding:"omitempty"`
}

type PasswordForgotRequest struct {
	Email string `json:"email" binding:"required,email"`
}

type PasswordResetRequest struct {
	Token       string `json:"token" binding:"required"`
	NewPassword string `json:"new_password" binding:"required,min=8"`
}

type PasswordChangeRequest struct {
	CurrentPassword string `json:"current_password" binding:"required"`
	NewPassword     string `json:"new_password" binding:"required,min=8"`
}

type PasswordSetRequest struct {
	Password string `json:"password" binding:"required,min=8"`
}

type EmailVerifyRequest struct {
	Token      string `json:"token" binding:"required"`
	KeepActive bool   `json:"keep_active" binding:"omitempty"`
}

type EmailResendRequest struct {
	Email      string `json:"email" binding:"required,email"`
	Tx         string `json:"tx" binding:"omitempty"`
	KeepActive bool   `json:"keep_active" binding:"omitempty"`
	PollToken  string `json:"poll_token" binding:"omitempty"`
}

type EmailVerificationStatusRequest struct {
	PollToken string `json:"poll_token" binding:"required"`
}

type EmailUpdateRequest struct {
	Email           string `json:"email" binding:"required,email,max=254"`
	CurrentPassword string `json:"current_password" binding:"omitempty,max=72"`
}

type MFAVerifyRequest struct {
	ChallengeToken string `json:"challenge_token" binding:"required"`
	Factor         string `json:"factor" binding:"required"`
	Code           string `json:"code" binding:"required"`
	KeepActive     bool   `json:"keep_active" binding:"omitempty"`
}

type BrowserAccountResponse struct {
	UserID     string  `json:"user_id"`
	Email      string  `json:"email"`
	Name       *string `json:"name,omitempty"`
	AvatarURL  *string `json:"avatar_url,omitempty"`
	AuthMethod string  `json:"auth_method,omitempty"`
	Status     string  `json:"status"` // "active" or "signed_out"
	IsActive   bool    `json:"is_active"`
}

type SwitchAccountRequest struct {
	UserID string `json:"user_id" binding:"required"`
}

type RemoveAccountRequest struct {
	UserID string `json:"user_id" binding:"required"`
}

type LogoutRequest struct {
	UserID string `json:"user_id" binding:"omitempty"`
}

type MFATriggerRequest struct {
	ChallengeToken string `json:"challenge_token" binding:"required"`
	Factor         string `json:"factor" binding:"required"`
}

type UserResponse struct {
	ID            string                    `json:"id"`
	Email         string                    `json:"email"`
	PendingEmail  *string                   `json:"pending_email,omitempty"`
	EmailVerified bool                      `json:"email_verified"`
	Name          *string                   `json:"name,omitempty"`
	AvatarURL     *string                   `json:"avatar_url,omitempty"`
	MFAEnabled    []string                  `json:"mfa_enabled"`
	OAuthAccounts []string                  `json:"oauth_accounts"`
	Clients       []ConnectedClientResponse `json:"clients"`
}

type ConnectedClientResponse struct {
	ID          string    `json:"id"`
	ClientID    string    `json:"client_id"`
	Name        string    `json:"name"`
	AvatarURL   *string   `json:"avatar_url,omitempty"`
	Role        string    `json:"role"`
	ConnectedAt time.Time `json:"connected_at"`
}

type AuthResponse struct {
	User         UserResponse `json:"user"`
	MFARequired  bool         `json:"mfa_required"`
	MFAToken     string       `json:"mfa_token,omitempty"`
	MFAMethods   []string     `json:"mfa_methods,omitempty"`
	PollToken    string       `json:"poll_token,omitempty"`
	SessionToken string       `json:"-"`
}

func mapUser(user *users.User) UserResponse {
	return UserResponse{
		ID:            user.ID.String(),
		Email:         user.Email,
		PendingEmail:  user.PendingEmail,
		EmailVerified: user.EmailVerified,
		Name:          user.Name,
		AvatarURL:     user.AvatarURL,
		MFAEnabled:    []string{},
		OAuthAccounts: []string{},
		Clients:       []ConnectedClientResponse{},
	}
}

func mapProfile(profile *Profile) UserResponse {
	res := mapUser(profile.User)
	res.MFAEnabled = profile.MFAEnabled
	res.OAuthAccounts = profile.OAuthAccounts
	res.Clients = mapConnectedClients(profile.Clients)
	return res
}

func mapConnectedClients(clientsList []clients.ConnectedClient) []ConnectedClientResponse {
	if clientsList == nil {
		return []ConnectedClientResponse{}
	}
	resp := make([]ConnectedClientResponse, 0, len(clientsList))
	for _, item := range clientsList {
		resp = append(resp, ConnectedClientResponse{
			ID:          item.ID.String(),
			ClientID:    item.ClientID,
			Name:        item.Name,
			AvatarURL:   item.AvatarURL,
			Role:        item.Role,
			ConnectedAt: item.ConnectedAt,
		})
	}
	return resp
}
