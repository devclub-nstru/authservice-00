package clients

import "time"

type CreateClientRequest struct {
	Name                   string   `json:"name" binding:"required"`
	AvatarURL              *string  `json:"avatar_url"`
	AccessMode             string   `json:"access_mode"`
	RedirectURIs           []string `json:"redirect_uris" binding:"required,min=1"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
	AllowedOrigins         []string `json:"allowed_origins"`
	AllowedDomains         []string `json:"allowed_domains"`
	FrontChannelLogoutURI  *string  `json:"frontchannel_logout_uri"`
	BackChannelLogoutURI   *string  `json:"backchannel_logout_uri"`
}

type UpdateClientRequest struct {
	Name                   *string  `json:"name"`
	AvatarURL              *string  `json:"avatar_url"`
	AccessMode             *string  `json:"access_mode"`
	RedirectURIs           []string `json:"redirect_uris"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
	AllowedOrigins         []string `json:"allowed_origins"`
	AllowedDomains         []string `json:"allowed_domains"`
	FrontChannelLogoutURI  *string  `json:"frontchannel_logout_uri"`
	BackChannelLogoutURI   *string  `json:"backchannel_logout_uri"`
}

type AddMemberRequest struct {
	Email string `json:"email" binding:"required,email"`
	Role  string `json:"role" binding:"omitempty"`
}

type AddMemberResponse struct {
	Status string         `json:"status"` // "active" or "pending"
	Member *MemberProfile `json:"member,omitempty"`
	Invite *PendingInvite `json:"invite,omitempty"`
}

type ClientResponse struct {
	ID                    string    `json:"id"`
	ClientID              string    `json:"client_id"`
	Name                  string    `json:"name"`
	AvatarURL             *string   `json:"avatar_url,omitempty"`
	AccessMode             string    `json:"access_mode"`
	RedirectURIs           []string  `json:"redirect_uris"`
	PostLogoutRedirectURIs []string  `json:"post_logout_redirect_uris"`
	AllowedOrigins         []string  `json:"allowed_origins"`
	AllowedDomains         []string  `json:"allowed_domains"`
	FrontChannelLogoutURI *string   `json:"frontchannel_logout_uri,omitempty"`
	BackChannelLogoutURI  *string   `json:"backchannel_logout_uri,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

type CreateClientResponse struct {
	Client       ClientResponse `json:"client"`
	ClientSecret string         `json:"client_secret"`
}

type RotateSecretResponse struct {
	ClientSecret string `json:"client_secret"`
}
