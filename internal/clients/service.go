package clients

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"kael/internal/security"
	"kael/internal/users"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

var (
	ErrClientNotFound = errors.New("client not found")
	ErrNotOwner       = errors.New("not the client owner")
	ErrNoRedirectURIs = errors.New("at least one redirect URI required")
	ErrInvalidURI     = errors.New("invalid redirect URI")
	ErrUserNotFound   = errors.New("user not found")
	ErrAlreadyMember  = errors.New("user is already a member")
)

type Service struct {
	repo        *Repository
	usersRepo   *users.Repository
	redisClient *redis.Client
}

func NewService(repo *Repository, usersRepo *users.Repository, redisClient *redis.Client) *Service {
	return &Service{repo: repo, usersRepo: usersRepo, redisClient: redisClient}
}

func (s *Service) Create(ctx context.Context, ownerID uuid.UUID, req CreateClientRequest) (*Client, string, []string, []string, error) {
	if len(req.RedirectURIs) == 0 {
		return nil, "", nil, nil, ErrNoRedirectURIs
	}
	for _, uri := range req.RedirectURIs {
		if err := validateRedirectURI(uri); err != nil {
			return nil, "", nil, nil, fmt.Errorf("%w: %s (%v)", ErrInvalidURI, uri, err)
		}
	}
	for _, origin := range req.AllowedOrigins {
		if err := validateAllowedOrigin(origin); err != nil {
			return nil, "", nil, nil, fmt.Errorf("%w: %s (%v)", ErrInvalidURI, origin, err)
		}
	}
	if req.FrontChannelLogoutURI != nil && *req.FrontChannelLogoutURI != "" {
		if err := validateLogoutURI(*req.FrontChannelLogoutURI, false); err != nil {
			return nil, "", nil, nil, fmt.Errorf("%w: %s (%v)", ErrInvalidURI, *req.FrontChannelLogoutURI, err)
		}
	}
	if req.BackChannelLogoutURI != nil && *req.BackChannelLogoutURI != "" {
		if err := validateLogoutURI(*req.BackChannelLogoutURI, true); err != nil {
			return nil, "", nil, nil, fmt.Errorf("%w: %s (%v)", ErrInvalidURI, *req.BackChannelLogoutURI, err)
		}
	}

	clientIDSuffix, err := security.GenerateToken(24)
	if err != nil {
		return nil, "", nil, nil, err
	}
	clientID := "kael_" + clientIDSuffix

	rawSecret, err := security.GenerateToken(48)
	if err != nil {
		return nil, "", nil, nil, err
	}
	clientSecret := "kaelsec_" + rawSecret
	secretHash := security.HashToken(clientSecret)

	client := Client{
		OwnerID:               ownerID,
		ClientID:              clientID,
		ClientSecretHash:      secretHash,
		Name:                  req.Name,
		AvatarURL:             req.AvatarURL,
		FrontChannelLogoutURI: req.FrontChannelLogoutURI,
		BackChannelLogoutURI:  req.BackChannelLogoutURI,
	}

	created, err := s.repo.Create(ctx, client, req.RedirectURIs, req.AllowedOrigins)
	if err != nil {
		return nil, "", nil, nil, err
	}

	// Invalidate CORS cache
	s.redisClient.Del(ctx, "cors:allowed_origins")

	return created, clientSecret, req.RedirectURIs, req.AllowedOrigins, nil
}

func (s *Service) Get(ctx context.Context, id uuid.UUID, ownerID uuid.UUID) (*Client, []string, []string, error) {
	client, err := s.repo.FindByID(ctx, id)
	if err != nil {
		return nil, nil, nil, ErrClientNotFound
	}
	if client.OwnerID != ownerID {
		return nil, nil, nil, ErrNotOwner
	}
	uris, err := s.repo.ListRedirectURIs(ctx, client.ID)
	if err != nil {
		return nil, nil, nil, err
	}
	origins, err := s.repo.ListAllowedOrigins(ctx, client.ID)
	if err != nil {
		return nil, nil, nil, err
	}
	return client, uris, origins, nil
}

func (s *Service) List(ctx context.Context, ownerID uuid.UUID) ([]Client, error) {
	return s.repo.ListByOwner(ctx, ownerID)
}

func (s *Service) Update(ctx context.Context, id uuid.UUID, ownerID uuid.UUID, req UpdateClientRequest) error {
	client, err := s.repo.FindByID(ctx, id)
	if err != nil {
		return ErrClientNotFound
	}
	if client.OwnerID != ownerID {
		return ErrNotOwner
	}

	if req.RedirectURIs != nil {
		if len(req.RedirectURIs) == 0 {
			return ErrNoRedirectURIs
		}
		for _, uri := range req.RedirectURIs {
			if err := validateRedirectURI(uri); err != nil {
				return fmt.Errorf("%w: %s (%v)", ErrInvalidURI, uri, err)
			}
		}
	}
	for _, origin := range req.AllowedOrigins {
		if err := validateAllowedOrigin(origin); err != nil {
			return fmt.Errorf("%w: %s (%v)", ErrInvalidURI, origin, err)
		}
	}
	if req.FrontChannelLogoutURI != nil && *req.FrontChannelLogoutURI != "" {
		if err := validateLogoutURI(*req.FrontChannelLogoutURI, false); err != nil {
			return fmt.Errorf("%w: %s (%v)", ErrInvalidURI, *req.FrontChannelLogoutURI, err)
		}
	}
	if req.BackChannelLogoutURI != nil && *req.BackChannelLogoutURI != "" {
		if err := validateLogoutURI(*req.BackChannelLogoutURI, true); err != nil {
			return fmt.Errorf("%w: %s (%v)", ErrInvalidURI, *req.BackChannelLogoutURI, err)
		}
	}

	err = s.repo.Update(ctx, id, req.Name, req.AvatarURL, req.RedirectURIs, req.AllowedOrigins, req.FrontChannelLogoutURI, req.BackChannelLogoutURI)
	if err == nil {
		// Invalidate CORS cache
		s.redisClient.Del(ctx, "cors:allowed_origins")
	}
	return err
}

func (s *Service) RotateSecret(ctx context.Context, id uuid.UUID, ownerID uuid.UUID) (string, error) {
	client, err := s.repo.FindByID(ctx, id)
	if err != nil {
		return "", ErrClientNotFound
	}
	if client.OwnerID != ownerID {
		return "", ErrNotOwner
	}

	rawSecret, err := security.GenerateToken(48)
	if err != nil {
		return "", err
	}
	clientSecret := "kaelsec_" + rawSecret
	secretHash := security.HashToken(clientSecret)

	if err := s.repo.UpdateSecretHash(ctx, id, secretHash); err != nil {
		return "", err
	}
	return clientSecret, nil
}

func (s *Service) Delete(ctx context.Context, id uuid.UUID, ownerID uuid.UUID) error {
	client, err := s.repo.FindByID(ctx, id)
	if err != nil {
		return ErrClientNotFound
	}
	if client.OwnerID != ownerID {
		return ErrNotOwner
	}
	err = s.repo.Delete(ctx, id)
	if err == nil {
		// Invalidate CORS cache
		s.redisClient.Del(ctx, "cors:allowed_origins")
	}
	return err
}

func (s *Service) AddMember(ctx context.Context, clientPK uuid.UUID, ownerID uuid.UUID, email string, role string) (*MemberProfile, error) {
	client, err := s.repo.FindByID(ctx, clientPK)
	if err != nil {
		return nil, ErrClientNotFound
	}
	if client.OwnerID != ownerID {
		return nil, ErrNotOwner
	}

	user, err := s.usersRepo.FindByEmail(ctx, email)
	if err != nil {
		return nil, ErrUserNotFound
	}

	membership, err := s.repo.AddMember(ctx, clientPK, user.ID, role)
	if err != nil {
		return nil, ErrAlreadyMember
	}

	return &MemberProfile{
		UserID:    user.ID,
		Email:     user.Email,
		Name:      user.Name,
		AvatarURL: user.AvatarURL,
		Role:      membership.Role,
		JoinedAt:  membership.CreatedAt,
	}, nil
}

func (s *Service) RemoveMember(ctx context.Context, clientPK uuid.UUID, ownerID uuid.UUID, userID uuid.UUID) error {
	client, err := s.repo.FindByID(ctx, clientPK)
	if err != nil {
		return ErrClientNotFound
	}
	if client.OwnerID != ownerID {
		return ErrNotOwner
	}
	return s.repo.RemoveMember(ctx, clientPK, userID)
}

func (s *Service) ListMembers(ctx context.Context, clientPK uuid.UUID, ownerID uuid.UUID) ([]MemberProfile, error) {
	client, err := s.repo.FindByID(ctx, clientPK)
	if err != nil {
		return nil, ErrClientNotFound
	}
	if client.OwnerID != ownerID {
		return nil, ErrNotOwner
	}
	return s.repo.ListMembers(ctx, clientPK)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(host)
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func isPrivateOrRestrictedIP(ip net.IP) bool {
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

func validateRedirectURI(rawURI string) error {
	if strings.Contains(rawURI, "#") {
		return errors.New("redirect URI must not contain fragment")
	}
	u, err := url.Parse(rawURI)
	if err != nil {
		return err
	}
	if u.Scheme == "" || u.Host == "" {
		return errors.New("redirect URI must have scheme and host")
	}
	if u.User != nil {
		return errors.New("redirect URI must not contain userinfo")
	}
	if u.Fragment != "" {
		return errors.New("redirect URI must not contain fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(scheme == "http" && isLoopbackHost(u.Hostname())) {
		return errors.New("redirect URI must use https (or http for localhost)")
	}
	return nil
}

func validateLogoutURI(rawURI string, isBackChannel bool) error {
	if err := validateRedirectURI(rawURI); err != nil {
		return err
	}
	if isBackChannel {
		u, _ := url.ParseRequestURI(rawURI)
		host := u.Hostname()
		if ip := net.ParseIP(host); ip != nil && isPrivateOrRestrictedIP(ip) {
			return errors.New("backchannel logout URI must not target private or loopback IPs")
		}
		if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".local") || strings.HasSuffix(strings.ToLower(host), ".internal") {
			return errors.New("backchannel logout URI must not target local/internal hostnames")
		}
	}
	return nil
}

func validateAllowedOrigin(rawOrigin string) error {
	if strings.Contains(rawOrigin, "#") {
		return errors.New("origin must not contain fragment")
	}
	u, err := url.Parse(rawOrigin)
	if err != nil {
		return err
	}
	if u.Scheme == "" || u.Host == "" {
		return errors.New("origin must have scheme and host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("origin must not contain path, query, fragment, or userinfo")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(scheme == "http" && isLoopbackHost(u.Hostname())) {
		return errors.New("origin must use https (or http for localhost)")
	}
	return nil
}
