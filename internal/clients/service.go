package clients

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"strings"

	"kael/internal/security"
	"kael/internal/users"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	maxClientURIListLen = 50
	maxClientURILen     = 2048
	maxClientNameLen    = 120
)

var (
	ErrClientNotFound    = errors.New("client not found")
	ErrNotOwner          = errors.New("not the client owner")
	ErrNoRedirectURIs    = errors.New("at least one redirect URI required")
	ErrInvalidURI        = errors.New("invalid redirect URI")
	ErrInvalidAccessMode = errors.New("access_mode must be 'open' or 'restricted'")
	ErrInvalidDomain     = errors.New("invalid email domain")
	ErrInvalidEmail      = errors.New("invalid email address")
	ErrUserNotFound      = errors.New("user not found")
	ErrAlreadyMember     = errors.New("user is already a member or already invited")
	ErrInviteNotFound    = errors.New("invite not found")
)

type TokenAndConsentRevoker interface {
	RevokeTokensByUserAndClient(ctx context.Context, userID uuid.UUID, clientPK uuid.UUID) error
	DeleteConsent(ctx context.Context, userID uuid.UUID, clientPK uuid.UUID) error
}

type BackChannelLogoutNotifier interface {
	NotifyBackChannelLogoutForUserClient(ctx context.Context, userID uuid.UUID, clientPK uuid.UUID)
}

type Service struct {
	repo              *Repository
	usersRepo         *users.Repository
	redisClient       *redis.Client
	revoker           TokenAndConsentRevoker
	backChannelLogout BackChannelLogoutNotifier
}

func (s *Service) SetBackChannelLogoutNotifier(notifier BackChannelLogoutNotifier) {
	s.backChannelLogout = notifier
}

func NewService(repo *Repository, usersRepo *users.Repository, redisClient *redis.Client, revoker TokenAndConsentRevoker) *Service {
	return &Service{
		repo:        repo,
		usersRepo:   usersRepo,
		redisClient: redisClient,
		revoker:     revoker,
	}
}

func (s *Service) Create(ctx context.Context, ownerID uuid.UUID, req CreateClientRequest) (*Client, string, []string, []string, []string, []string, error) {
	if len(strings.TrimSpace(req.Name)) == 0 || len(req.Name) > maxClientNameLen {
		return nil, "", nil, nil, nil, nil, fmt.Errorf("client name must be between 1 and %d characters", maxClientNameLen)
	}
	if len(req.RedirectURIs) == 0 {
		return nil, "", nil, nil, nil, nil, ErrNoRedirectURIs
	}
	if len(req.RedirectURIs) > maxClientURIListLen || len(req.PostLogoutRedirectURIs) > maxClientURIListLen ||
		len(req.AllowedOrigins) > maxClientURIListLen || len(req.AllowedDomains) > maxClientURIListLen ||
		len(req.AllowedEmails) > maxClientURIListLen {
		return nil, "", nil, nil, nil, nil, fmt.Errorf("at most %d items allowed per URI/origin/domain/email list", maxClientURIListLen)
	}
	accessMode, err := validateAccessMode(req.AccessMode)
	if err != nil {
		return nil, "", nil, nil, nil, nil, err
	}
	for _, uri := range req.RedirectURIs {
		if err := validateRedirectURI(uri); err != nil {
			return nil, "", nil, nil, nil, nil, fmt.Errorf("%w: %s (%v)", ErrInvalidURI, uri, err)
		}
	}
	for _, uri := range req.PostLogoutRedirectURIs {
		if err := validateRedirectURI(uri); err != nil {
			return nil, "", nil, nil, nil, nil, fmt.Errorf("%w: %s (%v)", ErrInvalidURI, uri, err)
		}
	}
	for _, origin := range req.AllowedOrigins {
		if err := validateAllowedOrigin(origin); err != nil {
			return nil, "", nil, nil, nil, nil, fmt.Errorf("%w: %s (%v)", ErrInvalidURI, origin, err)
		}
	}
	normalizedDomains, err := normalizeDomains(req.AllowedDomains)
	if err != nil {
		return nil, "", nil, nil, nil, nil, err
	}
	normalizedEmails, err := normalizeEmails(req.AllowedEmails)
	if err != nil {
		return nil, "", nil, nil, nil, nil, err
	}
	if req.AvatarURL != nil && *req.AvatarURL != "" {
		if err := validateAvatarURL(*req.AvatarURL); err != nil {
			return nil, "", nil, nil, nil, nil, fmt.Errorf("%w: %s (%v)", ErrInvalidURI, *req.AvatarURL, err)
		}
	}
	if req.BackChannelLogoutURI != nil && *req.BackChannelLogoutURI != "" {
		if err := validateLogoutURI(*req.BackChannelLogoutURI, true); err != nil {
			return nil, "", nil, nil, nil, nil, fmt.Errorf("%w: %s (%v)", ErrInvalidURI, *req.BackChannelLogoutURI, err)
		}
	}

	clientIDSuffix, err := security.GenerateToken(24)
	if err != nil {
		return nil, "", nil, nil, nil, nil, err
	}
	clientID := "kael_" + clientIDSuffix

	rawSecret, err := security.GenerateToken(48)
	if err != nil {
		return nil, "", nil, nil, nil, nil, err
	}
	clientSecret := "kaelsec_" + rawSecret
	secretHash := security.HashToken(clientSecret)

	client := Client{
		OwnerID:               ownerID,
		ClientID:              clientID,
		ClientSecretHash:      secretHash,
		Name:                  req.Name,
		AvatarURL:             req.AvatarURL,
		AccessMode:           accessMode,
		BackChannelLogoutURI: req.BackChannelLogoutURI,
	}

	created, err := s.repo.Create(ctx, client, req.RedirectURIs, req.PostLogoutRedirectURIs, req.AllowedOrigins, normalizedDomains)
	if err != nil {
		return nil, "", nil, nil, nil, nil, err
	}

	for _, addr := range normalizedEmails {
		if _, err := s.repo.AddAllowedEmail(ctx, created.ID, addr, "member"); err != nil {
			return nil, "", nil, nil, nil, nil, err
		}
	}

	// Invalidate CORS cache
	s.redisClient.Del(ctx, "cors:allowed_origins")

	return created, clientSecret, req.RedirectURIs, req.PostLogoutRedirectURIs, req.AllowedOrigins, normalizedDomains, nil
}

// AuthorizeManagement is the single source of truth for whether actorUserID
// is permitted to view or modify client id.
func (s *Service) AuthorizeManagement(ctx context.Context, id uuid.UUID, actorUserID uuid.UUID) (*Client, error) {
	client, err := s.repo.FindByID(ctx, id)
	if err != nil {
		return nil, ErrClientNotFound
	}
	if client.OwnerID != actorUserID {
		return nil, ErrNotOwner
	}
	return client, nil
}

func (s *Service) Get(ctx context.Context, id uuid.UUID, ownerID uuid.UUID) (*Client, []string, []string, []string, []string, error) {
	client, err := s.AuthorizeManagement(ctx, id, ownerID)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	uris, err := s.repo.ListRedirectURIs(ctx, client.ID)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	postLogoutURIs, err := s.repo.ListPostLogoutRedirectURIs(ctx, client.ID)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	origins, err := s.repo.ListAllowedOrigins(ctx, client.ID)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	domains, err := s.repo.ListAllowedDomains(ctx, client.ID)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	return client, uris, postLogoutURIs, origins, domains, nil
}

func (s *Service) List(ctx context.Context, ownerID uuid.UUID) ([]Client, error) {
	return s.repo.ListByOwner(ctx, ownerID)
}

func (s *Service) Update(ctx context.Context, id uuid.UUID, ownerID uuid.UUID, req UpdateClientRequest) error {
	if _, err := s.AuthorizeManagement(ctx, id, ownerID); err != nil {
		return err
	}

	if req.Name != nil && (len(strings.TrimSpace(*req.Name)) == 0 || len(*req.Name) > maxClientNameLen) {
		return fmt.Errorf("client name must be between 1 and %d characters", maxClientNameLen)
	}
	if len(req.RedirectURIs) > maxClientURIListLen || len(req.PostLogoutRedirectURIs) > maxClientURIListLen ||
		len(req.AllowedOrigins) > maxClientURIListLen || len(req.AllowedDomains) > maxClientURIListLen {
		return fmt.Errorf("at most %d items allowed per URI/origin/domain list", maxClientURIListLen)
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
	for _, uri := range req.PostLogoutRedirectURIs {
		if err := validateRedirectURI(uri); err != nil {
			return fmt.Errorf("%w: %s (%v)", ErrInvalidURI, uri, err)
		}
	}
	for _, origin := range req.AllowedOrigins {
		if err := validateAllowedOrigin(origin); err != nil {
			return fmt.Errorf("%w: %s (%v)", ErrInvalidURI, origin, err)
		}
	}
	var accessModePtr *string
	if req.AccessMode != nil {
		validated, err := validateAccessMode(*req.AccessMode)
		if err != nil {
			return err
		}
		accessModePtr = &validated
	}

	var normalizedDomains []string
	if req.AllowedDomains != nil {
		var err error
		normalizedDomains, err = normalizeDomains(req.AllowedDomains)
		if err != nil {
			return err
		}
	}

	if req.AvatarURL != nil && *req.AvatarURL != "" {
		if err := validateAvatarURL(*req.AvatarURL); err != nil {
			return fmt.Errorf("%w: %s (%v)", ErrInvalidURI, *req.AvatarURL, err)
		}
	}
	if req.BackChannelLogoutURI != nil && *req.BackChannelLogoutURI != "" {
		if err := validateLogoutURI(*req.BackChannelLogoutURI, true); err != nil {
			return fmt.Errorf("%w: %s (%v)", ErrInvalidURI, *req.BackChannelLogoutURI, err)
		}
	}

	err := s.repo.Update(ctx, id, req.Name, req.AvatarURL, accessModePtr, req.RedirectURIs, req.PostLogoutRedirectURIs, req.AllowedOrigins, normalizedDomains, req.BackChannelLogoutURI)
	if err == nil {
		// Invalidate CORS cache
		s.redisClient.Del(ctx, "cors:allowed_origins")
	}
	return err
}

func (s *Service) RotateSecret(ctx context.Context, id uuid.UUID, ownerID uuid.UUID) (string, error) {
	if _, err := s.AuthorizeManagement(ctx, id, ownerID); err != nil {
		return "", err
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
	if _, err := s.AuthorizeManagement(ctx, id, ownerID); err != nil {
		return err
	}
	err := s.repo.Delete(ctx, id)
	if err == nil {
		// Invalidate CORS cache
		s.redisClient.Del(ctx, "cors:allowed_origins")
	}
	return err
}

func (s *Service) AddMember(ctx context.Context, clientPK uuid.UUID, ownerID uuid.UUID, email string, role string) (*AddMemberResponse, error) {
	if _, err := s.AuthorizeManagement(ctx, clientPK, ownerID); err != nil {
		return nil, err
	}

	normalizedEmail := strings.ToLower(strings.TrimSpace(email))
	if role == "" {
		role = "member"
	}

	// Always create a pending pre-authorization without probing global users or
	// attaching an unsolicited client_memberships row; OIDC authorization promotes
	// the invite once the target user actively signs in and consents.
	invite, err := s.repo.AddAllowedEmail(ctx, clientPK, normalizedEmail, role)
	if err != nil {
		return nil, ErrAlreadyMember
	}

	return &AddMemberResponse{
		Status: "pending",
		Invite: invite,
	}, nil
}

func (s *Service) ListInvites(ctx context.Context, clientPK uuid.UUID, ownerID uuid.UUID) ([]PendingInvite, error) {
	if _, err := s.AuthorizeManagement(ctx, clientPK, ownerID); err != nil {
		return nil, err
	}
	return s.repo.ListAllowedEmails(ctx, clientPK)
}

func (s *Service) RemoveInvite(ctx context.Context, clientPK uuid.UUID, ownerID uuid.UUID, inviteID uuid.UUID) error {
	if _, err := s.AuthorizeManagement(ctx, clientPK, ownerID); err != nil {
		return err
	}
	removed, err := s.repo.RemoveAllowedEmail(ctx, clientPK, inviteID)
	if err != nil {
		return err
	}
	if !removed {
		return ErrInviteNotFound
	}
	return nil
}

func (s *Service) RemoveMember(ctx context.Context, clientPK uuid.UUID, ownerID uuid.UUID, userID uuid.UUID) error {
	if _, err := s.AuthorizeManagement(ctx, clientPK, ownerID); err != nil {
		return err
	}
	if err := s.repo.RemoveMember(ctx, clientPK, userID); err != nil {
		return err
	}
	if s.revoker != nil {
		_ = s.revoker.RevokeTokensByUserAndClient(ctx, userID, clientPK)
		_ = s.revoker.DeleteConsent(ctx, userID, clientPK)
	}
	if s.backChannelLogout != nil {
		s.backChannelLogout.NotifyBackChannelLogoutForUserClient(ctx, userID, clientPK)
	}
	return nil
}

func (s *Service) ListMembers(ctx context.Context, clientPK uuid.UUID, ownerID uuid.UUID) ([]MemberProfile, error) {
	if _, err := s.AuthorizeManagement(ctx, clientPK, ownerID); err != nil {
		return nil, err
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
	return security.IsRestrictedIP(ip)
}

func validateAvatarURL(rawURI string) error {
	return validateRedirectURI(rawURI)
}

func validateRedirectURI(rawURI string) error {
	if len(rawURI) > maxClientURILen {
		return fmt.Errorf("URI exceeds maximum length of %d characters", maxClientURILen)
	}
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
		u, err := url.ParseRequestURI(rawURI)
		if err != nil {
			return err
		}
		host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
		if ip := net.ParseIP(host); ip != nil && isPrivateOrRestrictedIP(ip) {
			return errors.New("backchannel logout URI must not target private or loopback IPs")
		}
		if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
			return errors.New("backchannel logout URI must not target local/internal hostnames")
		}
	}
	return nil
}

func validateAllowedOrigin(rawOrigin string) error {
	if len(rawOrigin) > maxClientURILen {
		return fmt.Errorf("origin exceeds maximum length of %d characters", maxClientURILen)
	}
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

func validateAccessMode(mode string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		return AccessModeOpen, nil
	}
	if m != AccessModeOpen && m != AccessModeRestricted {
		return "", ErrInvalidAccessMode
	}
	return m, nil
}

func normalizeDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "@")
	if d == "" || len(d) > 253 || strings.ContainsAny(d, " /\\:@?#*") {
		return "", fmt.Errorf("%w: %q", ErrInvalidDomain, raw)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%w: %q", ErrInvalidDomain, raw)
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%w: %q", ErrInvalidDomain, raw)
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-') {
				return "", fmt.Errorf("%w: %q", ErrInvalidDomain, raw)
			}
		}
	}
	return d, nil
}

func normalizeDomains(raw []string) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		d, err := normalizeDomain(item)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[d]; !ok {
			seen[d] = struct{}{}
			out = append(out, d)
		}
	}
	return out, nil
}

func normalizeEmails(raw []string) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.ToLower(strings.TrimSpace(item))
		if trimmed == "" || len(trimmed) > 320 {
			return nil, fmt.Errorf("%w: %q", ErrInvalidEmail, item)
		}
		parsed, err := mail.ParseAddress(trimmed)
		if err != nil || parsed.Address != trimmed || !strings.Contains(trimmed, "@") {
			return nil, fmt.Errorf("%w: %q", ErrInvalidEmail, item)
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	return out, nil
}
