package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"kael/internal/clients"
	"kael/internal/config"
	"kael/internal/ques"
	"kael/internal/security"
	"kael/internal/users"

	"github.com/google/uuid"
	"github.com/hibiken/asynq"
)

var (
	ErrInvalidClient       = errors.New("invalid client_id")
	ErrInvalidRedirectURI  = errors.New("redirect_uri does not match")
	ErrInvalidResponseType = errors.New("unsupported response_type")
	ErrSessionRequired     = errors.New("active session required")
	ErrMFAPending          = errors.New("mfa verification required")
	ErrCodeExpired         = errors.New("authorization code expired or consumed")
	ErrCodeInvalid         = errors.New("invalid authorization code")
	ErrPKCEFailed          = errors.New("PKCE verification failed")
	ErrInvalidPKCEMethod   = errors.New("unsupported code_challenge_method; only S256 is supported")
	ErrClientSecretInvalid = errors.New("invalid client_secret")
	ErrTokenInvalid        = errors.New("invalid or expired token")
	ErrSessionInactive     = errors.New("linked platform session is no longer active")
	ErrUnsupportedGrant    = errors.New("unsupported grant_type")
	ErrSigningKey          = errors.New("OIDC signing key not configured")
	ErrTransactionExpired  = errors.New("authorization transaction expired")
	ErrTransactionConsumed = errors.New("authorization transaction already processed")
	ErrTransactionInvalid  = errors.New("invalid authorization transaction")
	ErrConsentDenied       = errors.New("user denied authorization request")
	ErrAccessDenied        = errors.New("user does not have access to this application")
	ErrInvalidScope        = errors.New("unsupported scope requested")
)

var allowedOIDCScopes = map[string]struct{}{
	"openid":  {},
	"profile": {},
	"email":   {},
}

func validateAndNormalizeScopes(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "openid profile email", nil
	}
	scopes := parseScopes(raw)
	if len(scopes) == 0 {
		return "openid profile email", nil
	}
	for _, sc := range scopes {
		if _, ok := allowedOIDCScopes[sc]; !ok {
			return "", fmt.Errorf("%w: %s", ErrInvalidScope, sc)
		}
	}
	return strings.Join(scopes, " "), nil
}

type Service struct {
	cfg        *config.Config
	repo       *Repository
	clientRepo *clients.Repository
	usersRepo  *users.Repository
	keySet     *KeySet
	asynq      *asynq.Client
}

func NewService(cfg *config.Config, repo *Repository, clientRepo *clients.Repository, usersRepo *users.Repository, asynqClient *asynq.Client) (*Service, error) {
	if cfg.OIDCPrivateKeyPath == "" {
		return nil, errors.New("OIDC_PRIVATE_KEY_PATH must be set")
	}

	primary, err := LoadRSAKeyPairFromPEM(cfg.OIDCPrivateKeyPath)
	if err != nil {
		return nil, fmt.Errorf("OIDC: %w", err)
	}

	prevKeys := make([]*RSAPublicKey, 0, len(cfg.OIDCPreviousKeyPaths))
	for _, p := range cfg.OIDCPreviousKeyPaths {
		pk, err := LoadRSAPublicKeyFromPEM(p)
		if err != nil {
			return nil, fmt.Errorf("OIDC previous key %q: %w", p, err)
		}
		prevKeys = append(prevKeys, pk)
	}

	keySet, err := NewKeySet(primary, prevKeys...)
	if err != nil {
		return nil, fmt.Errorf("OIDC: %w", err)
	}

	return &Service{
		cfg:        cfg,
		repo:       repo,
		clientRepo: clientRepo,
		usersRepo:  usersRepo,
		keySet:     keySet,
		asynq:      asynqClient,
	}, nil
}

type AuthorizeParams struct {
	TransactionID       string
	ClientID            string
	RedirectURI         string
	ResponseType        string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
}

type AuthorizeResult struct {
	ActionRequired   string // redirect_client, redirect_login, redirect_consent, redirect_error
	RedirectURI      string
	Code             string
	State            string
	TransactionID    string
	Error            string
	ErrorDescription string
}

func (s *Service) Authorize(ctx context.Context, params AuthorizeParams, userID uuid.UUID, sessionID uuid.UUID) (*AuthorizeResult, error) {
	var tx *OIDCAuthorizationTransaction
	var client *clients.Client
	var err error

	if params.TransactionID != "" {
		txUUID, err := uuid.Parse(params.TransactionID)
		if err != nil {
			return nil, ErrTransactionInvalid
		}
		tx, err = s.repo.FindTransactionByID(ctx, txUUID)
		if err != nil {
			return nil, ErrTransactionInvalid
		}

		if tx.Status != "pending" {
			return nil, ErrTransactionConsumed
		}
		if time.Now().After(tx.ExpiresAt) {
			_ = s.repo.UpdateTransactionStatus(ctx, tx.ID, "expired")
			return nil, ErrTransactionExpired
		}

		client, err = s.clientRepo.FindByID(ctx, tx.ClientPK)
		if err != nil {
			return nil, ErrInvalidClient
		}

		if userID != uuid.Nil {
			tx.UserID = &userID
			_ = s.repo.UpdateTransactionUserID(ctx, tx.ID, userID)
		}
	} else {
		if params.ResponseType != "code" {
			return nil, ErrInvalidResponseType
		}

		client, err = s.clientRepo.FindByClientID(ctx, params.ClientID)
		if err != nil {
			return nil, ErrInvalidClient
		}

		valid, err := s.clientRepo.HasRedirectURI(ctx, client.ID, params.RedirectURI)
		if err != nil || !valid {
			return nil, ErrInvalidRedirectURI
		}

		if params.CodeChallenge != "" {
			if params.CodeChallengeMethod != "S256" {
				return nil, ErrInvalidPKCEMethod
			}
		} else if params.CodeChallengeMethod != "" {
			return nil, ErrInvalidPKCEMethod
		}

		scope, err := validateAndNormalizeScopes(params.Scope)
		if err != nil {
			return nil, err
		}

		var userPtr *uuid.UUID
		if userID != uuid.Nil {
			userPtr = &userID
		}

		var state *string
		if params.State != "" {
			state = &params.State
		}
		var nonce *string
		if params.Nonce != "" {
			nonce = &params.Nonce
		}
		var challenge *string
		if params.CodeChallenge != "" {
			challenge = &params.CodeChallenge
		}
		var method *string
		if params.CodeChallengeMethod != "" {
			method = &params.CodeChallengeMethod
		}

		newTx := OIDCAuthorizationTransaction{
			ClientPK:            client.ID,
			UserID:              userPtr,
			RedirectURI:         params.RedirectURI,
			Scope:               scope,
			State:               state,
			Nonce:               nonce,
			CodeChallenge:       challenge,
			CodeChallengeMethod: method,
			ResponseType:        params.ResponseType,
			Status:              "pending",
			ExpiresAt:           time.Now().Add(15 * time.Minute),
		}

		tx, err = s.repo.CreateTransaction(ctx, newTx)
		if err != nil {
			return nil, err
		}
	}

	// 1. Unauthenticated -> Redirect to Login
	if userID == uuid.Nil {
		loginURL := fmt.Sprintf("%s/login?tx=%s", s.cfg.FrontendBaseURL, tx.ID.String())
		return &AuthorizeResult{
			ActionRequired: "redirect_login",
			RedirectURI:    loginURL,
			TransactionID:  tx.ID.String(),
		}, nil
	}

	// 1b. Enforce per-app access control for restricted clients
	allowed, err := s.checkUserAccess(ctx, client, userID, true)
	if err != nil {
		return nil, err
	}
	if !allowed {
		_, _ = s.repo.UpdateTransactionStatusIfPending(ctx, tx.ID, "denied")
		stateStr := ""
		if tx.State != nil {
			stateStr = *tx.State
		}
		return &AuthorizeResult{
			ActionRequired:   "redirect_error",
			RedirectURI:      tx.RedirectURI,
			State:            stateStr,
			Error:            "access_denied",
			ErrorDescription: ErrAccessDenied.Error(),
		}, nil
	}

	// 2. Authenticated -> Check consent
	hasConsent, _, _ := s.checkConsent(ctx, userID, client.ID, tx.Scope)

	// If user already approved all requested scopes -> immediate authorize
	if hasConsent {
		claimed, err := s.repo.UpdateTransactionStatusIfPending(ctx, tx.ID, "approved")
		if err != nil {
			return nil, err
		}
		if !claimed {
			return nil, ErrTransactionConsumed
		}

		rawCode, err := security.GenerateToken(32)
		if err != nil {
			return nil, err
		}
		codeHash := security.HashToken(rawCode)

		authCode := AuthorizationCode{
			CodeHash:            codeHash,
			ClientPK:            client.ID,
			UserID:              userID,
			SessionID:           sessionID,
			RedirectURI:         tx.RedirectURI,
			Scope:               tx.Scope,
			State:               tx.State,
			Nonce:               tx.Nonce,
			CodeChallenge:       tx.CodeChallenge,
			CodeChallengeMethod: tx.CodeChallengeMethod,
			ExpiresAt:           time.Now().Add(s.cfg.OIDCCodeTTL),
		}

		if _, err := s.repo.CreateAuthCode(ctx, authCode); err != nil {
			return nil, err
		}

		isMember, err := s.clientRepo.IsMember(ctx, client.ID, userID)
		if err == nil && !isMember {
			_, _ = s.clientRepo.AddMember(ctx, client.ID, userID, "member")
		}

		stateStr := ""
		if tx.State != nil {
			stateStr = *tx.State
		}

		return &AuthorizeResult{
			ActionRequired: "redirect_client",
			RedirectURI:    tx.RedirectURI,
			Code:           rawCode,
			State:          stateStr,
		}, nil
	}

	// 3. Authenticated but needs consent -> Redirect to Consent page
	consentURL := fmt.Sprintf("%s/oidc/consent?tx=%s", s.cfg.FrontendBaseURL, tx.ID.String())
	return &AuthorizeResult{
		ActionRequired: "redirect_consent",
		RedirectURI:    consentURL,
		TransactionID:  tx.ID.String(),
	}, nil
}

// StartChooserTransaction validates OIDC authorize params, creates a pending
// transaction without binding a user yet, and returns the redirect URL to the
// frontend account chooser page (/oidc/choose?tx=...).
func (s *Service) StartChooserTransaction(ctx context.Context, params AuthorizeParams) (*AuthorizeResult, error) {
	if params.ResponseType != "code" {
		return nil, ErrInvalidResponseType
	}

	client, err := s.clientRepo.FindByClientID(ctx, params.ClientID)
	if err != nil {
		return nil, ErrInvalidClient
	}

	valid, err := s.clientRepo.HasRedirectURI(ctx, client.ID, params.RedirectURI)
	if err != nil || !valid {
		return nil, ErrInvalidRedirectURI
	}

	if params.CodeChallenge != "" {
		if params.CodeChallengeMethod != "S256" {
			return nil, ErrInvalidPKCEMethod
		}
	} else if params.CodeChallengeMethod != "" {
		return nil, ErrInvalidPKCEMethod
	}

	scope := params.Scope
	if scope == "" {
		scope = "openid profile email"
	}

	var state *string
	if params.State != "" {
		state = &params.State
	}
	var nonce *string
	if params.Nonce != "" {
		nonce = &params.Nonce
	}
	var challenge *string
	if params.CodeChallenge != "" {
		challenge = &params.CodeChallenge
	}
	var method *string
	if params.CodeChallengeMethod != "" {
		method = &params.CodeChallengeMethod
	}

	tx, err := s.repo.CreateTransaction(ctx, OIDCAuthorizationTransaction{
		ClientPK:            client.ID,
		RedirectURI:         params.RedirectURI,
		Scope:               scope,
		State:               state,
		Nonce:               nonce,
		CodeChallenge:       challenge,
		CodeChallengeMethod: method,
		ResponseType:        params.ResponseType,
		Status:              "pending",
		ExpiresAt:           time.Now().Add(15 * time.Minute),
	})
	if err != nil {
		return nil, err
	}

	chooseURL := fmt.Sprintf("%s/oidc/choose?tx=%s", s.cfg.FrontendBaseURL, tx.ID.String())
	return &AuthorizeResult{
		ActionRequired: "redirect_choose",
		RedirectURI:    chooseURL,
		TransactionID:  tx.ID.String(),
	}, nil
}

// FindPendingTransaction returns a pending non-expired transaction by ID.
func (s *Service) FindPendingTransaction(ctx context.Context, txID string) (*OIDCAuthorizationTransaction, error) {
	txUUID, err := uuid.Parse(txID)
	if err != nil {
		return nil, ErrTransactionInvalid
	}
	tx, err := s.repo.FindTransactionByID(ctx, txUUID)
	if err != nil {
		return nil, ErrTransactionInvalid
	}
	if tx.Status != "pending" {
		return nil, ErrTransactionConsumed
	}
	if time.Now().After(tx.ExpiresAt) {
		_ = s.repo.UpdateTransactionStatus(ctx, tx.ID, "expired")
		return nil, ErrTransactionExpired
	}
	return tx, nil
}

// GetChooserDetails builds the OIDC account chooser payload for a pending transaction,
// evaluating client access rules for each remembered browser account without mutating invites.
func (s *Service) GetChooserDetails(ctx context.Context, txID string, accounts []ChooserAccountItem) (*ChooserDetailsResponse, error) {
	tx, err := s.FindPendingTransaction(ctx, txID)
	if err != nil {
		return nil, err
	}

	client, err := s.clientRepo.FindByID(ctx, tx.ClientPK)
	if err != nil {
		return nil, ErrInvalidClient
	}

	var domain *string
	if parsed, err := url.Parse(tx.RedirectURI); err == nil && parsed.Host != "" {
		d := parsed.Host
		domain = &d
	}

	evaluated := make([]ChooserAccountItem, 0, len(accounts))
	for _, acc := range accounts {
		item := acc
		if uid, err := uuid.Parse(acc.UserID); err == nil {
			if u, uErr := s.usersRepo.FindByID(ctx, uid); uErr == nil {
				item.Email = u.Email
				item.Name = u.Name
				item.AvatarURL = u.AvatarURL
			}
			allowed, aErr := s.checkUserAccess(ctx, client, uid, false)
			item.Allowed = (aErr == nil && allowed)
		}
		evaluated = append(evaluated, item)
	}

	return &ChooserDetailsResponse{
		TransactionID: tx.ID.String(),
		Client: ConsentClientInfo{
			ID:        client.ClientID,
			Name:      client.Name,
			AvatarURL: client.AvatarURL,
			Domain:    domain,
		},
		AccessMode: client.AccessMode,
		Accounts:   evaluated,
	}, nil
}

// SelectAccountForTransaction binds the chosen (userID, sessionID) to a pending
// OIDC transaction and either mints an authorization code immediately (if already
// consented) or returns the frontend consent URL.
func (s *Service) SelectAccountForTransaction(ctx context.Context, txID string, userID uuid.UUID, sessionID uuid.UUID) (*ChooserSelectResponse, error) {
	tx, err := s.FindPendingTransaction(ctx, txID)
	if err != nil {
		return nil, err
	}

	client, err := s.clientRepo.FindByID(ctx, tx.ClientPK)
	if err != nil {
		return nil, ErrInvalidClient
	}

	allowed, err := s.checkUserAccess(ctx, client, userID, true)
	if err != nil {
		return nil, err
	}
	if !allowed {
		// Do not mark transaction denied so the user can pick another account.
		return nil, ErrAccessDenied
	}

	if err := s.repo.UpdateTransactionSelection(ctx, tx.ID, userID, sessionID); err != nil {
		return nil, err
	}

	hasConsent, _, _ := s.checkConsent(ctx, userID, client.ID, tx.Scope)
	if hasConsent {
		claimed, err := s.repo.UpdateTransactionStatusIfPending(ctx, tx.ID, "approved")
		if err != nil {
			return nil, err
		}
		if !claimed {
			return nil, ErrTransactionConsumed
		}

		rawCode, err := security.GenerateToken(32)
		if err != nil {
			return nil, err
		}
		codeHash := security.HashToken(rawCode)

		authCode := AuthorizationCode{
			CodeHash:            codeHash,
			ClientPK:            client.ID,
			UserID:              userID,
			SessionID:           sessionID,
			RedirectURI:         tx.RedirectURI,
			Scope:               tx.Scope,
			State:               tx.State,
			Nonce:               tx.Nonce,
			CodeChallenge:       tx.CodeChallenge,
			CodeChallengeMethod: tx.CodeChallengeMethod,
			ExpiresAt:           time.Now().Add(s.cfg.OIDCCodeTTL),
		}
		if _, err := s.repo.CreateAuthCode(ctx, authCode); err != nil {
			return nil, err
		}

		isMember, err := s.clientRepo.IsMember(ctx, client.ID, userID)
		if err == nil && !isMember {
			_, _ = s.clientRepo.AddMember(ctx, client.ID, userID, "member")
		}

		redirectURL, err := url.Parse(tx.RedirectURI)
		if err != nil {
			return nil, err
		}
		q := redirectURL.Query()
		q.Set("code", rawCode)
		if tx.State != nil && *tx.State != "" {
			q.Set("state", *tx.State)
		}
		redirectURL.RawQuery = q.Encode()
		return &ChooserSelectResponse{RedirectURL: redirectURL.String()}, nil
	}

	consentURL := fmt.Sprintf("%s/oidc/consent?tx=%s", s.cfg.FrontendBaseURL, tx.ID.String())
	return &ChooserSelectResponse{RedirectURL: consentURL}, nil
}

func (s *Service) GetConsentDetails(ctx context.Context, txID string, userID uuid.UUID) (*ConsentDetailsResponse, error) {
	txUUID, err := uuid.Parse(txID)
	if err != nil {
		return nil, ErrTransactionInvalid
	}

	tx, err := s.repo.FindTransactionByID(ctx, txUUID)
	if err != nil {
		return nil, ErrTransactionInvalid
	}

	if tx.Status != "pending" {
		return nil, ErrTransactionConsumed
	}

	if time.Now().After(tx.ExpiresAt) {
		_ = s.repo.UpdateTransactionStatus(ctx, tx.ID, "expired")
		return nil, ErrTransactionExpired
	}

	if tx.UserID == nil {
		tx.UserID = &userID
		_ = s.repo.UpdateTransactionUserID(ctx, tx.ID, userID)
	} else if *tx.UserID != userID {
		return nil, ErrTransactionInvalid
	}

	client, err := s.clientRepo.FindByID(ctx, tx.ClientPK)
	if err != nil {
		return nil, ErrInvalidClient
	}

	allowed, err := s.checkUserAccess(ctx, client, userID, false)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, ErrAccessDenied
	}

	user, err := s.usersRepo.FindByID(ctx, userID)
	if err != nil {
		return nil, err
	}

	var domain *string
	if parsed, err := url.Parse(tx.RedirectURI); err == nil && parsed.Host != "" {
		d := parsed.Host
		domain = &d
	}

	clientInfo := ConsentClientInfo{
		ID:        client.ClientID,
		Name:      client.Name,
		AvatarURL: client.AvatarURL,
		Domain:    domain,
	}

	userInfo := ConsentUserInfo{
		ID:        user.ID.String(),
		Email:     user.Email,
		Name:      user.Name,
		AvatarURL: user.AvatarURL,
	}

	_, grantedSet, _ := s.checkConsent(ctx, userID, client.ID, tx.Scope)

	requestedList := parseScopes(tx.Scope)
	scopeItems := make([]ConsentScopeItem, 0, len(requestedList))

	for _, sc := range requestedList {
		item := translateScope(sc)
		if _, granted := grantedSet[sc]; !granted {
			item.IsNew = true
		} else {
			item.IsNew = false
		}
		scopeItems = append(scopeItems, item)
	}

	return &ConsentDetailsResponse{
		TransactionID: tx.ID.String(),
		Client:        clientInfo,
		User:          userInfo,
		Scopes:        scopeItems,
	}, nil
}

func (s *Service) SubmitConsent(ctx context.Context, req ConsentSubmitRequest, userID uuid.UUID, sessionID uuid.UUID) (*ConsentSubmitResponse, error) {
	txUUID, err := uuid.Parse(req.TransactionID)
	if err != nil {
		return nil, ErrTransactionInvalid
	}

	tx, err := s.repo.FindTransactionByID(ctx, txUUID)
	if err != nil {
		return nil, ErrTransactionInvalid
	}

	if tx.Status != "pending" {
		return nil, ErrTransactionConsumed
	}

	if time.Now().After(tx.ExpiresAt) {
		_ = s.repo.UpdateTransactionStatus(ctx, tx.ID, "expired")
		return nil, ErrTransactionExpired
	}

	if tx.UserID == nil || *tx.UserID != userID {
		return nil, ErrTransactionInvalid
	}

	client, err := s.clientRepo.FindByID(ctx, tx.ClientPK)
	if err != nil {
		return nil, ErrInvalidClient
	}

	if req.Decision == "deny" {
		claimed, err := s.repo.UpdateTransactionStatusIfPending(ctx, tx.ID, "denied")
		if err != nil {
			return nil, err
		}
		if !claimed {
			return nil, ErrTransactionConsumed
		}

		redirectURL, err := url.Parse(tx.RedirectURI)
		if err != nil {
			return nil, ErrInvalidRedirectURI
		}

		q := redirectURL.Query()
		q.Set("error", "access_denied")
		if tx.State != nil && *tx.State != "" {
			q.Set("state", *tx.State)
		}
		redirectURL.RawQuery = q.Encode()

		return &ConsentSubmitResponse{
			RedirectURL: redirectURL.String(),
		}, nil
	}

	if req.Decision != "allow" {
		return nil, errors.New("invalid decision value")
	}

	allowed, err := s.checkUserAccess(ctx, client, userID, true)
	if err != nil {
		return nil, err
	}
	if !allowed {
		_, _ = s.repo.UpdateTransactionStatusIfPending(ctx, tx.ID, "denied")
		stateStr := ""
		if tx.State != nil {
			stateStr = *tx.State
		}
		return &ConsentSubmitResponse{
			RedirectURL: buildErrorRedirectURL(tx.RedirectURI, "access_denied", ErrAccessDenied.Error(), stateStr),
		}, nil
	}

	claimed, err := s.repo.UpdateTransactionStatusIfPending(ctx, tx.ID, "approved")
	if err != nil {
		return nil, err
	}
	if !claimed {
		return nil, ErrTransactionConsumed
	}

	// 1. Merge existing scopes with new requested scopes
	existingConsent, err := s.repo.GetConsent(ctx, userID, client.ID)
	var mergedScopes string
	if err == nil && existingConsent != nil {
		mergedScopes = mergeScopes(existingConsent.Scopes, tx.Scope)
	} else {
		mergedScopes = tx.Scope
	}

	_, err = s.repo.UpsertConsent(ctx, userID, client.ID, mergedScopes)
	if err != nil {
		return nil, err
	}

	// 2. Add membership if not already a member
	isMember, err := s.clientRepo.IsMember(ctx, client.ID, userID)
	if err == nil && !isMember {
		_, _ = s.clientRepo.AddMember(ctx, client.ID, userID, "member")
	}

	// 3. Issue Authorization Code
	rawCode, err := security.GenerateToken(32)
	if err != nil {
		return nil, err
	}
	codeHash := security.HashToken(rawCode)

	authCode := AuthorizationCode{
		CodeHash:            codeHash,
		ClientPK:            client.ID,
		UserID:              userID,
		SessionID:           sessionID,
		RedirectURI:         tx.RedirectURI,
		Scope:               tx.Scope,
		State:               tx.State,
		Nonce:               tx.Nonce,
		CodeChallenge:       tx.CodeChallenge,
		CodeChallengeMethod: tx.CodeChallengeMethod,
		ExpiresAt:           time.Now().Add(s.cfg.OIDCCodeTTL),
	}

	if _, err := s.repo.CreateAuthCode(ctx, authCode); err != nil {
		return nil, err
	}

	redirectURL, err := url.Parse(tx.RedirectURI)
	if err != nil {
		return nil, ErrInvalidRedirectURI
	}

	q := redirectURL.Query()
	q.Set("code", rawCode)
	if tx.State != nil && *tx.State != "" {
		q.Set("state", *tx.State)
	}
	redirectURL.RawQuery = q.Encode()

	return &ConsentSubmitResponse{
		RedirectURL: redirectURL.String(),
	}, nil
}

func (s *Service) issuer() string {
	if s.cfg.OIDCIssuer != "" {
		return s.cfg.OIDCIssuer
	}
	return s.cfg.APIBaseURL
}

// AuthenticateClient verifies client_id and client_secret in constant time and returns the client.
func (s *Service) AuthenticateClient(ctx context.Context, clientID string, clientSecret string) (*clients.Client, error) {
	return s.authenticateClient(ctx, clientID, clientSecret)
}

func (s *Service) authenticateClient(ctx context.Context, clientID string, clientSecret string) (*clients.Client, error) {
	if clientID == "" {
		return nil, ErrInvalidClient
	}
	client, err := s.clientRepo.FindByClientID(ctx, clientID)
	if err != nil {
		return nil, ErrInvalidClient
	}
	if clientSecret == "" {
		return nil, ErrClientSecretInvalid
	}
	secretHash := security.HashToken(clientSecret)
	if subtle.ConstantTimeCompare([]byte(secretHash), []byte(client.ClientSecretHash)) != 1 {
		return nil, ErrClientSecretInvalid
	}
	return client, nil
}

func (s *Service) ExchangeCode(ctx context.Context, client *clients.Client, req TokenRequest) (*TokenResponse, error) {
	if client == nil {
		return nil, ErrInvalidClient
	}

	codeHash := security.HashToken(req.Code)
	authCode, err := s.repo.FindAuthCodeByHash(ctx, codeHash)
	if err != nil {
		return nil, ErrCodeInvalid
	}

	if authCode.ConsumedAt != nil {
		// RFC 6749 §4.1.2 / §10.5: authorization code replay detected — revoke issued tokens and notify RP.
		_ = s.repo.RevokeTokensByUserAndClient(ctx, authCode.UserID, authCode.ClientPK)
		s.NotifyBackChannelLogoutForUserClient(ctx, authCode.UserID, authCode.ClientPK)
		return nil, ErrCodeExpired
	}
	if time.Now().After(authCode.ExpiresAt) {
		return nil, ErrCodeExpired
	}

	if authCode.ClientPK != client.ID {
		return nil, ErrCodeInvalid
	}

	if authCode.RedirectURI != req.RedirectURI {
		return nil, ErrInvalidRedirectURI
	}

	if authCode.CodeChallenge != nil && *authCode.CodeChallenge != "" {
		if req.CodeVerifier == "" {
			return nil, ErrPKCEFailed
		}
		if !verifyPKCE(*authCode.CodeChallenge, req.CodeVerifier) {
			return nil, ErrPKCEFailed
		}
	}

	active, err := s.repo.IsSessionActive(ctx, authCode.SessionID)
	if err != nil || !active {
		return nil, ErrSessionInactive
	}

	allowed, err := s.checkUserAccess(ctx, client, authCode.UserID, false)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, ErrAccessDenied
	}

	consumed, err := s.repo.ConsumeAuthCode(ctx, authCode.ID)
	if err != nil {
		return nil, err
	}
	if !consumed {
		return nil, ErrCodeExpired
	}

	return s.issueTokens(ctx, client, authCode.UserID, authCode.SessionID, authCode.Scope, authCode.Nonce)
}

func (s *Service) RefreshTokens(ctx context.Context, client *clients.Client, req TokenRequest) (*TokenResponse, error) {
	if client == nil {
		return nil, ErrInvalidClient
	}

	refreshHash := security.HashToken(req.RefreshToken)
	token, err := s.repo.FindTokenByRefreshHash(ctx, refreshHash)
	if err != nil {
		return nil, ErrTokenInvalid
	}

	if token.RevokedAt != nil {
		// Refresh token reuse detected: revoke all tokens for this user and client.
		_ = s.repo.RevokeTokensByUserAndClient(ctx, token.UserID, token.ClientPK)
		return nil, ErrTokenInvalid
	}
	if token.RefreshExpiresAt != nil && time.Now().After(*token.RefreshExpiresAt) {
		return nil, ErrTokenInvalid
	}
	if token.ClientPK != client.ID {
		return nil, ErrTokenInvalid
	}

	active, err := s.repo.IsSessionNotRevoked(ctx, token.SessionID)
	if err != nil || !active {
		return nil, ErrSessionInactive
	}

	allowed, err := s.checkUserAccess(ctx, client, token.UserID, false)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, ErrAccessDenied
	}

	revoked, err := s.repo.RevokeToken(ctx, token.ID)
	if err != nil {
		return nil, err
	}
	if !revoked {
		return nil, ErrTokenInvalid
	}

	return s.issueTokens(ctx, client, token.UserID, token.SessionID, token.Scope, nil)
}

func (s *Service) UserInfo(ctx context.Context, accessToken string) (*UserInfoResponse, error) {
	tokenHash := security.HashToken(accessToken)
	token, err := s.repo.FindTokenByAccessHash(ctx, tokenHash)
	if err != nil {
		return nil, ErrTokenInvalid
	}

	if token.RevokedAt != nil || time.Now().After(token.AccessExpiresAt) {
		return nil, ErrTokenInvalid
	}

	active, err := s.repo.IsSessionNotRevoked(ctx, token.SessionID)
	if err != nil || !active {
		return nil, ErrSessionInactive
	}

	client, err := s.clientRepo.FindByID(ctx, token.ClientPK)
	if err != nil {
		return nil, ErrInvalidClient
	}
	allowed, err := s.checkUserAccess(ctx, client, token.UserID, false)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, ErrAccessDenied
	}

	user, err := s.usersRepo.FindByID(ctx, token.UserID)
	if err != nil {
		return nil, err
	}

	resp := &UserInfoResponse{
		Sub: user.ID.String(),
	}
	if hasScope(token.Scope, "email") {
		resp.Email = user.Email
		ev := user.EmailVerified
		resp.EmailVerified = &ev
	}
	if hasScope(token.Scope, "profile") {
		resp.Name = user.Name
		resp.Picture = user.AvatarURL
	}
	return resp, nil
}

func (s *Service) Logout(ctx context.Context, accessToken string) error {
	tokenHash := security.HashToken(accessToken)
	token, err := s.repo.FindTokenByAccessHash(ctx, tokenHash)
	if err != nil {
		return ErrTokenInvalid
	}
	if token.RevokedAt != nil || time.Now().After(token.AccessExpiresAt) {
		return ErrTokenInvalid
	}
	if token.SessionID != uuid.Nil {
		active, err := s.repo.IsSessionNotRevoked(ctx, token.SessionID)
		if err != nil || !active {
			return ErrTokenInvalid
		}
	}
	if err := s.repo.RevokeTokensByUserAndClient(ctx, token.UserID, token.ClientPK); err != nil {
		return err
	}
	s.NotifyBackChannelLogoutForUserClient(ctx, token.UserID, token.ClientPK)
	return nil
}

func (s *Service) LogoutClientForUser(ctx context.Context, userID uuid.UUID, clientID string) error {
	client, err := s.clientRepo.FindByClientID(ctx, clientID)
	if err != nil {
		return ErrInvalidClient
	}
	if err := s.repo.RevokeTokensByUserAndClient(ctx, userID, client.ID); err != nil {
		return err
	}
	s.NotifyBackChannelLogoutForUserClient(ctx, userID, client.ID)
	return nil
}

func (s *Service) JWKS() *JWKSDocument {
	return BuildJWKSFromKeySet(s.keySet)
}

func (s *Service) Introspect(ctx context.Context, client *clients.Client, rawToken string) (*IntrospectResponse, error) {
	if client == nil {
		return nil, ErrInvalidClient
	}

	inactive := &IntrospectResponse{Active: false}

	tokenHash := security.HashToken(rawToken)
	token, err := s.repo.FindTokenByAccessHash(ctx, tokenHash)
	if err != nil {
		return inactive, nil
	}

	if token.ClientPK != client.ID {
		return inactive, nil
	}

	if token.RevokedAt != nil || time.Now().After(token.AccessExpiresAt) {
		return inactive, nil
	}

	active, err := s.repo.IsSessionNotRevoked(ctx, token.SessionID)
	if err != nil || !active {
		return inactive, nil
	}

	allowed, err := s.checkUserAccess(ctx, client, token.UserID, false)
	if err != nil || !allowed {
		return inactive, nil
	}

	return &IntrospectResponse{
		Active:    true,
		Sub:       token.UserID.String(),
		ClientID:  client.ClientID,
		Scope:     token.Scope,
		Exp:       token.AccessExpiresAt.Unix(),
		Iat:       token.CreatedAt.Unix(),
		TokenType: "Bearer",
	}, nil
}

func (s *Service) Discovery() *DiscoveryDocument {
	issuer := s.issuer()

	return &DiscoveryDocument{
		Issuer:                             issuer,
		AuthorizationEndpoint:              issuer + "/oidc/authorize",
		TokenEndpoint:                      issuer + "/oidc/token",
		UserinfoEndpoint:                   issuer + "/oidc/userinfo",
		IntrospectionEndpoint:              issuer + "/oidc/introspect",
		EndSessionEndpoint:                 issuer + "/oidc/logout",
		JWKSUri:                            issuer + "/.well-known/jwks.json",
		ResponseTypesSupported:             []string{"code"},
		SubjectTypesSupported:              []string{"public"},
		IDTokenSigningAlgValuesSupported:   []string{"RS256"},
		ScopesSupported:                    []string{"openid", "profile", "email"},
		TokenEndpointAuthMethodsSupported:  []string{"client_secret_basic", "client_secret_post"},
		CodeChallengeMethodsSupported:      []string{"S256"},
		GrantTypesSupported:                []string{"authorization_code", "refresh_token"},
		FrontchannelLogoutSupported:        false,
		FrontchannelLogoutSessionSupported: false,
		BackchannelLogoutSupported:         true,
		BackchannelLogoutSessionSupported:  true,
	}
}

func (s *Service) issueTokens(ctx context.Context, client *clients.Client, userID uuid.UUID, sessionID uuid.UUID, scope string, nonce *string) (*TokenResponse, error) {
	rawRefresh, err := security.GenerateToken(48)
	if err != nil {
		return nil, err
	}

	refreshHash := security.HashToken(rawRefresh)
	accessExpiry := time.Now().Add(s.cfg.OIDCAccessTokenTTL)
	refreshExpiry := time.Now().Add(s.cfg.OIDCRefreshTokenTTL)

	issuer := s.issuer()

	// Generate signed JWT Access Token
	jti := uuid.New().String()
	accessTokenClaims := AccessTokenClaims{
		Iss:      issuer,
		Sub:      userID.String(),
		Aud:      client.ClientID,
		Exp:      accessExpiry.Unix(),
		Iat:      time.Now().Unix(),
		ClientID: client.ClientID,
		Scope:    scope,
		Jti:      jti,
	}

	rawAccess, err := SignAccessTokenRS256(s.keySet.Primary, accessTokenClaims)
	if err != nil {
		return nil, err
	}

	accessHash := security.HashToken(rawAccess)

	tokenRecord := OIDCToken{
		ClientPK:         client.ID,
		UserID:           userID,
		SessionID:        sessionID,
		AccessTokenHash:  accessHash,
		RefreshTokenHash: &refreshHash,
		Scope:            scope,
		AccessExpiresAt:  accessExpiry,
		RefreshExpiresAt: &refreshExpiry,
	}

	if _, err := s.repo.CreateToken(ctx, tokenRecord); err != nil {
		return nil, err
	}

	var idToken string
	if hasScope(scope, "openid") {
		user, err := s.usersRepo.FindByID(ctx, userID)
		if err != nil {
			return nil, err
		}

		claims := BuildIDTokenClaims(
			issuer, userID, client.ClientID, nonce, scope,
			user.Email, user.EmailVerified, user.Name, user.AvatarURL,
			sessionID.String(),
			s.cfg.OIDCAccessTokenTTL,
		)

		idToken, err = SignIDTokenRS256(s.keySet.Primary, claims)
		if err != nil {
			return nil, err
		}
	}

	return &TokenResponse{
		AccessToken:  rawAccess,
		TokenType:    "Bearer",
		ExpiresIn:    int(s.cfg.OIDCAccessTokenTTL.Seconds()),
		Scope:        scope,
		IDToken:      idToken,
		RefreshToken: rawRefresh,
	}, nil
}

func (s *Service) checkConsent(ctx context.Context, userID uuid.UUID, clientPK uuid.UUID, requestedScopes string) (bool, map[string]struct{}, []string) {
	grantedMap := make(map[string]struct{})
	consent, err := s.repo.GetConsent(ctx, userID, clientPK)
	if err == nil && consent != nil {
		for _, sc := range parseScopes(consent.Scopes) {
			grantedMap[sc] = struct{}{}
		}
	}

	reqList := parseScopes(requestedScopes)
	var newScopes []string
	allGranted := true

	for _, sc := range reqList {
		if _, granted := grantedMap[sc]; !granted {
			allGranted = false
			newScopes = append(newScopes, sc)
		}
	}

	return allGranted, grantedMap, newScopes
}

func parseScopes(scopeStr string) []string {
	parts := strings.Fields(scopeStr)
	result := make([]string, 0, len(parts))
	seen := make(map[string]bool)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			result = append(result, p)
		}
	}
	return result
}

func hasScope(scopeStr string, target string) bool {
	for _, sc := range strings.Fields(scopeStr) {
		if sc == target {
			return true
		}
	}
	return false
}

func mergeScopes(existing string, requested string) string {
	seen := make(map[string]bool)
	var result []string

	for _, sc := range parseScopes(existing) {
		if !seen[sc] {
			seen[sc] = true
			result = append(result, sc)
		}
	}
	for _, sc := range parseScopes(requested) {
		if !seen[sc] {
			seen[sc] = true
			result = append(result, sc)
		}
	}
	return strings.Join(result, " ")
}

func translateScope(scope string) ConsentScopeItem {
	switch scope {
	case "openid":
		return ConsentScopeItem{
			Key:         "openid",
			Title:       "View your account ID",
			Description: "Allows the application to recognize you using your unique account ID.",
		}
	case "profile":
		return ConsentScopeItem{
			Key:         "profile",
			Title:       "View your profile information",
			Description: "Allows the application to read your name and profile picture.",
		}
	case "email":
		return ConsentScopeItem{
			Key:         "email",
			Title:       "View your email address",
			Description: "Allows the application to see your primary email address.",
		}
	default:
		title := strings.Title(strings.ReplaceAll(scope, ":", " "))
		return ConsentScopeItem{
			Key:         scope,
			Title:       title,
			Description: fmt.Sprintf("Allows access to %s.", scope),
		}
	}
}

func verifyPKCE(challenge string, verifier string) bool {
	// RFC 7636 §4.1: code_verifier must be 43..128 chars from [A-Za-z0-9\-._~]
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for i := 0; i < len(verifier); i++ {
		ch := verifier[i]
		if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '.' || ch == '_' || ch == '~') {
			return false
		}
	}
	h := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(h[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

func (s *Service) PerformSingleLogout(ctx context.Context, userID uuid.UUID, sessionID uuid.UUID) error {
	clientIDs, err := s.repo.ListActiveClientIDsBySession(ctx, sessionID)
	if err != nil {
		return err
	}

	for _, clientID := range clientIDs {
		client, err := s.clientRepo.FindByID(ctx, clientID)
		if err != nil {
			log.Printf("oidc single logout: failed to load client %s: %v", clientID, err)
			continue
		}

		if client.BackChannelLogoutURI != nil && *client.BackChannelLogoutURI != "" {
			s.enqueueBackChannelLogout(ctx, client.ClientID, *client.BackChannelLogoutURI, userID, sessionID)
		}
	}

	return s.repo.RevokeTokensBySession(ctx, sessionID)
}

// NotifyBackChannelLogoutForUserClient enqueues a subject-level OIDC backchannel
// logout token (sub without sid) for a specific client when a user disconnects
// the app or is removed from the client by its owner.
func (s *Service) NotifyBackChannelLogoutForUserClient(ctx context.Context, userID uuid.UUID, clientPK uuid.UUID) {
	client, err := s.clientRepo.FindByID(ctx, clientPK)
	if err != nil {
		return
	}
	if client.BackChannelLogoutURI != nil && *client.BackChannelLogoutURI != "" {
		s.enqueueBackChannelLogout(ctx, client.ClientID, *client.BackChannelLogoutURI, userID, uuid.Nil)
	}
}

func (s *Service) enqueueBackChannelLogout(ctx context.Context, clientID string, backChannelURI string, userID uuid.UUID, sessionID uuid.UUID) {
	if s.asynq == nil {
		log.Printf("oidc backchannel logout skipped for client %s: asynq client not configured", clientID)
		return
	}

	issuer := s.cfg.OIDCIssuer
	if issuer == "" {
		issuer = s.cfg.APIBaseURL
	}

	sidStr := ""
	if sessionID != uuid.Nil {
		sidStr = sessionID.String()
	}

	claims := LogoutTokenClaims{
		Iss: issuer,
		Sub: userID.String(),
		Aud: clientID,
		Iat: time.Now().Unix(),
		Jti: uuid.New().String(),
		Sid: sidStr,
		Events: map[string]interface{}{
			"http://schemas.openid.net/event/backchannel-logout": map[string]interface{}{},
		},
	}

	logoutToken, err := SignLogoutTokenRS256(s.keySet.Primary, claims)
	if err != nil {
		log.Printf("oidc backchannel logout: failed to sign logout token for client %s: %v", clientID, err)
		return
	}

	data, err := json.Marshal(BackChannelLogoutPayload{
		ClientID:       clientID,
		BackChannelURI: backChannelURI,
		LogoutToken:    logoutToken,
	})
	if err != nil {
		log.Printf("oidc backchannel logout: failed to marshal payload for client %s: %v", clientID, err)
		return
	}

	if _, err := s.asynq.EnqueueContext(
		ctx,
		asynq.NewTask(ques.TaskOIDCBackChannelLogout, data),
		asynq.Queue(ques.QueueDefault),
		asynq.MaxRetry(5),
	); err != nil {
		log.Printf("oidc backchannel logout: failed to enqueue task for client %s: %v", clientID, err)
	}
}

func isRestrictedIP(ip net.IP) bool {
	return security.IsRestrictedIP(ip)
}

func newSSRFSafeHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("failed to resolve host: %w", err)
			}
			for _, ipAddr := range ips {
				if isRestrictedIP(ipAddr.IP) {
					return nil, fmt.Errorf("%w: refusing connection to %s", errRestrictedIP, ipAddr.IP.String())
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (s *Service) ValidatePostLogoutRedirectURI(ctx context.Context, clientID string, uri string) bool {
	if clientID == "" || uri == "" {
		return false
	}
	if _, err := url.ParseRequestURI(uri); err != nil {
		return false
	}

	exists, err := s.clientRepo.HasPostLogoutRedirectURI(ctx, clientID, uri)
	if err != nil {
		return false
	}
	return exists
}

func (s *Service) VerifyIDToken(tokenStr string) (*IDTokenClaims, error) {
	return VerifyIDTokenRS256WithKeySet(s.keySet, s.issuer(), tokenStr)
}

// checkUserAccess evaluates whether userID is permitted to access client.
// When autoEnroll is true and the user qualifies via a pre-authorized email or
// allowed domain, they are promoted into client_memberships.
func (s *Service) checkUserAccess(ctx context.Context, client *clients.Client, userID uuid.UUID, autoEnroll bool) (bool, error) {
	if client.AccessMode != clients.AccessModeRestricted {
		return true, nil
	}
	if client.OwnerID == userID {
		return true, nil
	}

	isMember, err := s.clientRepo.IsMember(ctx, client.ID, userID)
	if err != nil {
		return false, err
	}
	if isMember {
		return true, nil
	}

	user, err := s.usersRepo.FindByID(ctx, userID)
	if err != nil {
		return false, err
	}
	// Pre-authorized emails and domain allowlists require a verified email.
	if !user.EmailVerified {
		return false, nil
	}

	normalizedEmail := strings.ToLower(strings.TrimSpace(user.Email))
	if invite, err := s.clientRepo.FindAllowedEmail(ctx, client.ID, normalizedEmail); err == nil && invite != nil {
		if autoEnroll {
			_, _ = s.clientRepo.AddMember(ctx, client.ID, userID, invite.Role)
			_ = s.clientRepo.DeleteAllowedEmailByAddress(ctx, client.ID, normalizedEmail)
		}
		return true, nil
	}

	if domain := extractEmailDomain(normalizedEmail); domain != "" {
		hasDomain, err := s.clientRepo.HasAllowedDomain(ctx, client.ID, domain)
		if err == nil && hasDomain {
			if autoEnroll {
				_, _ = s.clientRepo.AddMember(ctx, client.ID, userID, "member")
			}
			return true, nil
		}
	}

	return false, nil
}

func extractEmailDomain(email string) string {
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(email[at+1:]))
}

func buildErrorRedirectURL(redirectURI string, errCode string, errDesc string, state string) string {
	parsed, err := url.Parse(redirectURI)
	if err != nil {
		return redirectURI
	}
	q := parsed.Query()
	q.Set("error", errCode)
	if errDesc != "" {
		q.Set("error_description", errDesc)
	}
	if state != "" {
		q.Set("state", state)
	}
	parsed.RawQuery = q.Encode()
	return parsed.String()
}
