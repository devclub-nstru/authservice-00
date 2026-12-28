package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"kael/internal/config"
	"kael/internal/security"
	"kael/internal/users"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
	"golang.org/x/oauth2/google"
)

const (
	ModeLogin = "login"
	ModeLink  = "link"
)

var ErrOAuthStateInvalid = errors.New("oauth state invalid")

// ProviderUser captures normalized OAuth profile data.
type ProviderUser struct {
	Provider       string
	ProviderUserID string
	Email          string
	EmailVerified  bool
	Name           string
	AvatarURL      string
}

type UserCreatedHook interface {
	OnUserCreated(ctx context.Context, userID uuid.UUID, email string) error
}

type Service struct {
	cfg         *config.Config
	repo        *Repository
	usersRepo   *users.Repository
	userCreated UserCreatedHook
	redis       *redis.Client
	client      *http.Client
}

type CallbackResult struct {
	User          *users.User
	Mode          string
	DeviceID      string
	IPAddress     string
	UserAgent     string
	TransactionID string
	KeepActive    bool
}

func NewService(cfg *config.Config, repo *Repository, usersRepo *users.Repository, redisClient *redis.Client, userCreated UserCreatedHook) *Service {
	return &Service{
		cfg:         cfg,
		repo:        repo,
		usersRepo:   usersRepo,
		userCreated: userCreated,
		redis:       redisClient,
		client:      &http.Client{Timeout: 10 * time.Second},
	}
}

func (s *Service) StartAuth(ctx context.Context, provider string, mode string, userID *uuid.UUID, deviceID string, ipAddress string, userAgent string, txID string, keepActive bool) (string, string, error) {
	state, err := security.GenerateToken(16)
	if err != nil {
		return "", "", err
	}
	if s.redis == nil {
		return "", "", errors.New("redis not configured")
	}

	codeVerifier := oauth2.GenerateVerifier()
	payload := map[string]string{
		"provider":      provider,
		"mode":          mode,
		"ip_address":    ipAddress,
		"user_agent":    userAgent,
		"code_verifier": codeVerifier,
	}
	if deviceID != "" {
		payload["device_id"] = deviceID
	}
	if userID != nil {
		payload["user_id"] = userID.String()
	}
	if txID != "" {
		payload["tx"] = txID
	}
	if keepActive {
		payload["keep_active"] = "1"
	}

	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", "", err
	}

	key := s.stateKey(state)
	if err := s.redis.Set(ctx, key, encoded, s.cfg.OAuthStateTTL).Err(); err != nil {
		return "", "", err
	}

	config, err := s.oauthConfig(provider)
	if err != nil {
		return "", "", err
	}

	url := config.AuthCodeURL(state, oauth2.AccessTypeOnline, oauth2.S256ChallengeOption(codeVerifier))
	return url, state, nil
}

func (s *Service) HandleCallback(ctx context.Context, provider string, code string, state string, callbackUserID *uuid.UUID) (*CallbackResult, error) {
	statePayload, err := s.consumeState(ctx, state)
	if err != nil {
		return nil, err
	}

	if statePayload["provider"] != provider {
		return nil, ErrOAuthStateInvalid
	}

	mode := statePayload["mode"]
	if mode == ModeLink {
		userID, err := uuid.Parse(statePayload["user_id"])
		if err != nil {
			return nil, ErrOAuthStateInvalid
		}
		if callbackUserID == nil || *callbackUserID != userID {
			return nil, ErrOAuthStateInvalid
		}
	}

	config, err := s.oauthConfig(provider)
	if err != nil {
		return nil, err
	}

	var exchangeOpts []oauth2.AuthCodeOption
	if verifier := statePayload["code_verifier"]; verifier != "" {
		exchangeOpts = append(exchangeOpts, oauth2.VerifierOption(verifier))
	}
	token, err := config.Exchange(ctx, code, exchangeOpts...)
	if err != nil {
		return nil, err
	}

	userInfo, err := s.fetchUserInfo(ctx, provider, token)
	if err != nil {
		return nil, err
	}
	if userInfo.Email == "" {
		return nil, errors.New("oauth provider did not return email")
	}

	if mode == ModeLink {
		userID, err := uuid.Parse(statePayload["user_id"])
		if err != nil {
			return nil, err
		}
		user, _, err := s.linkAccount(ctx, userID, userInfo)
		if err != nil {
			return nil, err
		}
		return &CallbackResult{
			User:      user,
			Mode:      ModeLink,
			DeviceID:  statePayload["device_id"],
			IPAddress: statePayload["ip_address"],
			UserAgent: statePayload["user_agent"],
		}, nil
	}

	user, created, err := s.loginOrCreate(ctx, userInfo)
	if err != nil {
		return nil, err
	}
	_ = created
	return &CallbackResult{
		User:          user,
		Mode:          ModeLogin,
		DeviceID:      statePayload["device_id"],
		IPAddress:     statePayload["ip_address"],
		UserAgent:     statePayload["user_agent"],
		TransactionID: statePayload["tx"],
		KeepActive:    statePayload["keep_active"] == "1",
	}, nil
}

func (s *Service) ListProvidersByUser(ctx context.Context, userID uuid.UUID) ([]string, error) {
	accounts, err := s.repo.ListByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	providers := make([]string, 0, len(accounts))
	for _, a := range accounts {
		providers = append(providers, a.Provider)
	}
	return providers, nil
}

func (s *Service) loginOrCreate(ctx context.Context, userInfo *ProviderUser) (*users.User, bool, error) {
	account, err := s.repo.FindByProviderUserID(ctx, userInfo.Provider, userInfo.ProviderUserID)
	if err == nil {
		user, err := s.usersRepo.FindByID(ctx, account.UserID)
		if err != nil {
			return nil, false, err
		}
		if !user.EmailVerified && userInfo.EmailVerified {
			claimed, err := s.repo.ClaimUnverifiedUser(ctx, user.ID, account.ID)
			if err != nil {
				return nil, false, err
			}
			user.EmailVerified = true
			if claimed {
				user.PasswordHash = nil
				user.PasswordEnabled = false
				user.PendingEmail = nil
				if s.userCreated != nil {
					if err := s.userCreated.OnUserCreated(ctx, user.ID, user.Email); err != nil {
						log.Printf("oauth loginOrCreate: failed to bind pending user assignments for %s: %v", user.ID, err)
					}
				}
			}
		}
		return user, false, nil
	}

	if s.cfg.OAuthAutoLink && userInfo.EmailVerified {
		user, err := s.usersRepo.FindByEmail(ctx, userInfo.Email)
		if err == nil {
			_, claimed, err := s.repo.LinkAndClaimUnverified(ctx, Account{
				UserID:         user.ID,
				Provider:       userInfo.Provider,
				ProviderUserID: userInfo.ProviderUserID,
				Email:          &userInfo.Email,
				EmailVerified:  userInfo.EmailVerified,
			})
			if err != nil {
				return nil, false, err
			}
			if claimed {
				user.EmailVerified = true
				user.PasswordHash = nil
				user.PasswordEnabled = false
				user.PendingEmail = nil
				if s.userCreated != nil {
					if err := s.userCreated.OnUserCreated(ctx, user.ID, user.Email); err != nil {
						log.Printf("oauth loginOrCreate: failed to bind pending user assignments for %s: %v", user.ID, err)
					}
				}
			}
			return user, false, nil
		}
	}

	name := userInfo.Name
	avatar := userInfo.AvatarURL
	newUser, err := s.usersRepo.Create(ctx, users.CreateUserParams{
		Email:           userInfo.Email,
		EmailVerified:   userInfo.EmailVerified,
		PasswordEnabled: false,
		Name:            &name,
		AvatarURL:       &avatar,
	})
	if err != nil {
		return nil, false, err
	}

	_, err = s.repo.Create(ctx, Account{
		UserID:         newUser.ID,
		Provider:       userInfo.Provider,
		ProviderUserID: userInfo.ProviderUserID,
		Email:          &userInfo.Email,
		EmailVerified:  userInfo.EmailVerified,
	})
	if err != nil {
		return nil, false, err
	}

	if s.userCreated != nil && newUser.EmailVerified {
		if err := s.userCreated.OnUserCreated(ctx, newUser.ID, newUser.Email); err != nil {
			log.Printf("oauth loginOrCreate: failed to bind pending user assignments for %s: %v", newUser.ID, err)
		}
	}

	return newUser, true, nil
}

func (s *Service) linkAccount(ctx context.Context, userID uuid.UUID, userInfo *ProviderUser) (*users.User, bool, error) {
	if _, err := s.repo.FindByProviderUserID(ctx, userInfo.Provider, userInfo.ProviderUserID); err == nil {
		return nil, false, fmt.Errorf("oauth account already linked")
	}

	user, err := s.usersRepo.FindByID(ctx, userID)
	if err != nil {
		return nil, false, err
	}

	_, err = s.repo.Create(ctx, Account{
		UserID:         user.ID,
		Provider:       userInfo.Provider,
		ProviderUserID: userInfo.ProviderUserID,
		Email:          &userInfo.Email,
		EmailVerified:  userInfo.EmailVerified,
	})
	if err != nil {
		return nil, false, err
	}

	if userInfo.EmailVerified && !user.EmailVerified && strings.EqualFold(userInfo.Email, user.Email) {
		_ = s.usersRepo.VerifyEmail(ctx, user.ID)
	}

	return user, false, nil
}

func (s *Service) consumeState(ctx context.Context, state string) (map[string]string, error) {
	if s.redis == nil || state == "" {
		return nil, ErrOAuthStateInvalid
	}

	key := s.stateKey(state)
	data, err := s.redis.GetDel(ctx, key).Result()
	if err != nil {
		return nil, ErrOAuthStateInvalid
	}

	var payload map[string]string
	if err := json.Unmarshal([]byte(data), &payload); err != nil {
		return nil, ErrOAuthStateInvalid
	}
	return payload, nil
}

func (s *Service) stateKey(state string) string {
	return fmt.Sprintf("oauth:state:%s", state)
}

func (s *Service) oauthConfig(provider string) (*oauth2.Config, error) {
	switch provider {
	case "google":
		if s.cfg.GoogleClientID == "" || s.cfg.GoogleClientSecret == "" {
			return nil, errors.New("google oauth credentials missing")
		}
		return &oauth2.Config{
			ClientID:     s.cfg.GoogleClientID,
			ClientSecret: s.cfg.GoogleClientSecret,
			RedirectURL:  fmt.Sprintf("%s/oauth/google/callback", s.cfg.APIBaseURL),
			Scopes:       []string{"email", "profile"},
			Endpoint:     google.Endpoint,
		}, nil
	case "github":
		if s.cfg.GitHubClientID == "" || s.cfg.GitHubClientSecret == "" {
			return nil, errors.New("github oauth credentials missing")
		}
		return &oauth2.Config{
			ClientID:     s.cfg.GitHubClientID,
			ClientSecret: s.cfg.GitHubClientSecret,
			RedirectURL:  fmt.Sprintf("%s/oauth/github/callback", s.cfg.APIBaseURL),
			Scopes:       []string{"user:email"},
			Endpoint:     github.Endpoint,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported provider: %s", provider)
	}
}

func (s *Service) fetchUserInfo(ctx context.Context, provider string, token *oauth2.Token) (*ProviderUser, error) {
	switch provider {
	case "google":
		return s.fetchGoogleUser(ctx, token)
	case "github":
		return s.fetchGitHubUser(ctx, token)
	default:
		return nil, fmt.Errorf("unsupported provider: %s", provider)
	}
}

type googleUser struct {
	ID            string `json:"id"`
	Email         string `json:"email"`
	VerifiedEmail bool   `json:"verified_email"`
	Name          string `json:"name"`
	Picture       string `json:"picture"`
}

func (s *Service) fetchGoogleUser(ctx context.Context, token *oauth2.Token) (*ProviderUser, error) {
	ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, s.client)
	client := oauth2.NewClient(ctxWithClient, oauth2.StaticTokenSource(token))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.googleapis.com/oauth2/v2/userinfo?alt=json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("google userinfo returned status %d", resp.StatusCode)
	}

	var gu googleUser
	if err := json.NewDecoder(resp.Body).Decode(&gu); err != nil {
		return nil, err
	}

	return &ProviderUser{
		Provider:       "google",
		ProviderUserID: gu.ID,
		Email:          gu.Email,
		EmailVerified:  gu.VerifiedEmail,
		Name:           gu.Name,
		AvatarURL:      gu.Picture,
	}, nil
}

type githubUser struct {
	ID        int64  `json:"id"`
	Login     string `json:"login"`
	Name      string `json:"name"`
	AvatarURL string `json:"avatar_url"`
	Email     string `json:"email"`
}

type githubEmail struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

func (s *Service) fetchGitHubUser(ctx context.Context, token *oauth2.Token) (*ProviderUser, error) {
	ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, s.client)
	client := oauth2.NewClient(ctxWithClient, oauth2.StaticTokenSource(token))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github userinfo returned status %d", resp.StatusCode)
	}

	var gu githubUser
	if err := json.NewDecoder(resp.Body).Decode(&gu); err != nil {
		return nil, err
	}

	// Always fetch /user/emails instead of trusting gu.Email (the public profile email),
	// which GitHub does not guarantee is verified or primary.
	emailReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user/emails", nil)
	if err != nil {
		return nil, err
	}
	emailResp, err := client.Do(emailReq)
	if err != nil {
		return nil, err
	}
	defer emailResp.Body.Close()

	if emailResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github emails returned status %d", emailResp.StatusCode)
	}

	var emails []githubEmail
	if err := json.NewDecoder(emailResp.Body).Decode(&emails); err != nil {
		return nil, err
	}

	var email string
	var verified bool
	for _, e := range emails {
		if e.Primary {
			email = e.Email
			verified = e.Verified
			break
		}
	}
	if email == "" {
		for _, e := range emails {
			if e.Verified {
				email = e.Email
				verified = true
				break
			}
		}
	}

	return &ProviderUser{
		Provider:       "github",
		ProviderUserID: fmt.Sprintf("%d", gu.ID),
		Email:          email,
		EmailVerified:  verified,
		Name:           gu.Name,
		AvatarURL:      gu.AvatarURL,
	}, nil
}
