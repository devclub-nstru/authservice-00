package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"kael/internal/config"
	"kael/internal/email"
	"kael/internal/mfa"
	"kael/internal/security"
	"kael/internal/sessions"
	"kael/internal/tokens"
	"kael/internal/users"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

// --- In-memory fakes for deterministic auth unit testing ---

type fakeUserStore struct {
	byID    map[uuid.UUID]*users.User
	byEmail map[string]*users.User
}

func newFakeUserStore() *fakeUserStore {
	return &fakeUserStore{
		byID:    make(map[uuid.UUID]*users.User),
		byEmail: make(map[string]*users.User),
	}
}

func (f *fakeUserStore) add(u *users.User) {
	f.byID[u.ID] = u
	f.byEmail[strings.ToLower(u.Email)] = u
}

func (f *fakeUserStore) FindByEmail(_ context.Context, addr string) (*users.User, error) {
	u, ok := f.byEmail[strings.ToLower(addr)]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return u, nil
}

func (f *fakeUserStore) FindByID(_ context.Context, id uuid.UUID) (*users.User, error) {
	u, ok := f.byID[id]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return u, nil
}

func (f *fakeUserStore) VerifyEmail(_ context.Context, userID uuid.UUID) error {
	if u, ok := f.byID[userID]; ok {
		u.EmailVerified = true
	}
	return nil
}

func (f *fakeUserStore) SetPendingEmail(_ context.Context, userID uuid.UUID, pendingEmail string) error {
	if u, ok := f.byID[userID]; ok {
		p := pendingEmail
		u.PendingEmail = &p
	}
	return nil
}

func (f *fakeUserStore) ConfirmPendingEmail(_ context.Context, userID uuid.UUID, newEmail string) error {
	u, ok := f.byID[userID]
	if !ok {
		return pgx.ErrNoRows
	}
	delete(f.byEmail, strings.ToLower(u.Email))
	u.Email = newEmail
	u.PendingEmail = nil
	u.EmailVerified = true
	f.byEmail[strings.ToLower(newEmail)] = u
	return nil
}

func (f *fakeUserStore) SetPassword(_ context.Context, userID uuid.UUID, hash string, enabled bool) error {
	if u, ok := f.byID[userID]; ok {
		h := hash
		u.PasswordHash = &h
		u.PasswordEnabled = enabled
	}
	return nil
}

func (f *fakeUserStore) UpdateLastLogin(_ context.Context, _ uuid.UUID) error { return nil }

type fakeAuthTxStore struct {
	users         *fakeUserStore
	tokens        *fakeTokenStore
	lastHash      string
	lastEmailSent email.TaskPayload
	sentEmails    []email.TaskPayload
	forceErr      error
}

func (f *fakeAuthTxStore) CreateUserWithVerification(_ context.Context, params users.CreateUserParams, verifyParams tokens.CreateEmailVerificationParams, emailPayload email.TaskPayload) (*users.User, error) {
	if f.forceErr != nil {
		return nil, f.forceErr
	}
	u := &users.User{
		ID:              uuid.New(),
		Email:           params.Email,
		EmailVerified:   params.EmailVerified,
		PasswordHash:    params.PasswordHash,
		PasswordEnabled: params.PasswordEnabled,
		Name:            params.Name,
	}
	f.users.add(u)
	verifyParams.UserID = u.ID
	_ = f.tokens.CreateEmailVerification(context.Background(), verifyParams)
	f.lastHash = verifyParams.TokenHash
	f.lastEmailSent = emailPayload
	f.sentEmails = append(f.sentEmails, emailPayload)
	return u, nil
}

func (f *fakeAuthTxStore) CreatePasswordResetWithEmail(_ context.Context, userID uuid.UUID, tokenHash string, _ time.Time, emailPayload email.TaskPayload) error {
	f.tokens.resetTokens[tokenHash] = userID
	f.sentEmails = append(f.sentEmails, emailPayload)
	return nil
}

func (f *fakeAuthTxStore) StageEmailChangeWithEmail(ctx context.Context, userID uuid.UUID, targetEmail string, tokenHash string, _ time.Time, emailPayload email.TaskPayload) error {
	_ = f.users.SetPendingEmail(ctx, userID, targetEmail)
	te := targetEmail
	f.tokens.emailTokens[tokenHash] = &fakeTokenEntry{userID: userID, targetEmail: &te, createdAt: time.Now()}
	f.sentEmails = append(f.sentEmails, emailPayload)
	return nil
}

func (f *fakeAuthTxStore) CreateEmailVerificationWithEmail(_ context.Context, verifyParams tokens.CreateEmailVerificationParams, emailPayload email.TaskPayload) error {
	_ = f.tokens.CreateEmailVerification(context.Background(), verifyParams)
	f.lastHash = verifyParams.TokenHash
	f.lastEmailSent = emailPayload
	f.sentEmails = append(f.sentEmails, emailPayload)
	return nil
}

type fakeSessionManager struct {
	createdCount       int
	revokedAllUserID   uuid.UUID
	revokedExceptUser  uuid.UUID
	revokedExceptKeep  uuid.UUID
	revokedSessionID   uuid.UUID
}

func (f *fakeSessionManager) Create(_ context.Context, userID uuid.UUID, deviceID, _, _ string) (*sessions.Session, *sessions.TokenPair, error) {
	f.createdCount++
	return &sessions.Session{ID: uuid.New(), UserID: userID, DeviceID: deviceID},
		&sessions.TokenPair{AccessToken: "at", RefreshToken: "rt"}, nil
}

func (f *fakeSessionManager) ValidateAndRotateRefresh(_ context.Context, _, _ string) (*sessions.Session, *sessions.TokenPair, error) {
	return nil, nil, sessions.ErrSessionInvalid
}

func (f *fakeSessionManager) Revoke(_ context.Context, _ uuid.UUID, sessionID uuid.UUID) error {
	f.revokedSessionID = sessionID
	return nil
}

func (f *fakeSessionManager) RevokeAll(_ context.Context, userID uuid.UUID) error {
	f.revokedAllUserID = userID
	return nil
}

func (f *fakeSessionManager) RevokeAllExcept(_ context.Context, userID uuid.UUID, keepSessionID uuid.UUID) error {
	f.revokedExceptUser = userID
	f.revokedExceptKeep = keepSessionID
	return nil
}

type fakeMFAService struct {
	startResult  *mfa.ChallengeStartResult
	verifyResult *mfa.ChallengeVerifyResult
	verifyErr    error
	triggerErr   error
}

func (f *fakeMFAService) ListEnabledMethods(_ context.Context, _ uuid.UUID) ([]string, error) {
	return nil, nil
}

func (f *fakeMFAService) StartChallenge(_ context.Context, _ uuid.UUID, _, _, _, _ string) (*mfa.ChallengeStartResult, error) {
	return f.startResult, nil
}

func (f *fakeMFAService) VerifyChallenge(_ context.Context, _, _, _, _ string) (*mfa.ChallengeVerifyResult, error) {
	return f.verifyResult, f.verifyErr
}

func (f *fakeMFAService) TriggerChallenge(_ context.Context, _, _, _ string) error {
	return f.triggerErr
}

type fakeTokenEntry struct {
	userID        uuid.UUID
	targetEmail   *string
	deviceID      *string
	txID          *string
	keepActive    bool
	pollTokenHash *string
	usedAt        *time.Time
	claimedAt     *time.Time
	createdAt     time.Time
}

type fakeTokenStore struct {
	emailTokens map[string]*fakeTokenEntry
	pollTokens  map[string]*fakeTokenEntry
	resetTokens map[string]uuid.UUID
}

func newFakeTokenStore() *fakeTokenStore {
	return &fakeTokenStore{
		emailTokens: make(map[string]*fakeTokenEntry),
		pollTokens:  make(map[string]*fakeTokenEntry),
		resetTokens: make(map[string]uuid.UUID),
	}
}

func (f *fakeTokenStore) CreateEmailVerification(_ context.Context, params tokens.CreateEmailVerificationParams) error {
	entry := &fakeTokenEntry{
		userID:        params.UserID,
		deviceID:      params.DeviceID,
		txID:          params.TxID,
		keepActive:    params.KeepActive,
		pollTokenHash: params.PollTokenHash,
		createdAt:     time.Now(),
	}
	f.emailTokens[params.TokenHash] = entry
	if params.PollTokenHash != nil && *params.PollTokenHash != "" {
		f.pollTokens[*params.PollTokenHash] = entry
	}
	return nil
}

func (f *fakeTokenStore) CreateEmailChangeVerification(_ context.Context, userID uuid.UUID, targetEmail string, tokenHash string, _ time.Time) error {
	te := targetEmail
	f.emailTokens[tokenHash] = &fakeTokenEntry{userID: userID, targetEmail: &te, createdAt: time.Now()}
	return nil
}

func (f *fakeTokenStore) ConsumeEmailVerification(_ context.Context, tokenHash string, cookieDeviceID string, idempotencyWindow time.Duration) (*tokens.EmailVerificationToken, error) {
	entry, ok := f.emailTokens[tokenHash]
	if !ok {
		return nil, tokens.ErrTokenInvalid
	}
	now := time.Now()
	if entry.usedAt != nil {
		if entry.targetEmail == nil && idempotencyWindow > 0 && now.Sub(*entry.usedAt) <= idempotencyWindow {
			return &tokens.EmailVerificationToken{
				UserID:          entry.userID,
				TargetEmail:     entry.targetEmail,
				DeviceID:        entry.deviceID,
				TxID:            entry.txID,
				KeepActive:      entry.keepActive,
				AlreadyVerified: true,
				ClaimedByCaller: false,
			}, nil
		}
		return nil, tokens.ErrTokenInvalid
	}
	entry.usedAt = &now
	sameDevice := entry.targetEmail == nil && entry.deviceID != nil && *entry.deviceID != "" && cookieDeviceID != "" && *entry.deviceID == cookieDeviceID
	claimedByCaller := sameDevice && entry.claimedAt == nil
	if claimedByCaller {
		entry.claimedAt = &now
	}
	return &tokens.EmailVerificationToken{
		UserID:          entry.userID,
		TargetEmail:     entry.targetEmail,
		DeviceID:        entry.deviceID,
		TxID:            entry.txID,
		KeepActive:      entry.keepActive,
		AlreadyVerified: false,
		ClaimedByCaller: claimedByCaller,
	}, nil
}

func (f *fakeTokenStore) PollAndClaimEmailVerification(_ context.Context, pollTokenHash string, cookieDeviceID string, claimWindow time.Duration) (*tokens.EmailVerificationPollResult, error) {
	entry, ok := f.pollTokens[pollTokenHash]
	if !ok {
		return nil, tokens.ErrTokenInvalid
	}
	if entry.deviceID == nil || *entry.deviceID == "" || cookieDeviceID == "" || *entry.deviceID != cookieDeviceID {
		return nil, tokens.ErrTokenInvalid
	}
	if entry.claimedAt != nil {
		return &tokens.EmailVerificationPollResult{Status: "already_claimed"}, nil
	}
	now := time.Now()
	if claimWindow > 0 && now.Sub(entry.createdAt) > claimWindow {
		return &tokens.EmailVerificationPollResult{Status: "expired"}, nil
	}
	if entry.usedAt == nil {
		return &tokens.EmailVerificationPollResult{Status: "pending"}, nil
	}
	entry.claimedAt = &now
	return &tokens.EmailVerificationPollResult{
		Status:     "verified",
		UserID:     entry.userID,
		TxID:       entry.txID,
		KeepActive: entry.keepActive,
	}, nil
}

func (f *fakeTokenStore) ValidatePollToken(_ context.Context, pollTokenHash string, userID uuid.UUID, cookieDeviceID string, claimWindow time.Duration) (bool, error) {
	entry, ok := f.pollTokens[pollTokenHash]
	if !ok {
		return false, nil
	}
	if entry.userID != userID || entry.claimedAt != nil || (claimWindow > 0 && time.Since(entry.createdAt) > claimWindow) {
		return false, nil
	}
	if entry.deviceID == nil || *entry.deviceID == "" || cookieDeviceID == "" || *entry.deviceID != cookieDeviceID {
		return false, nil
	}
	return true, nil
}

func (f *fakeTokenStore) CreatePasswordReset(_ context.Context, userID uuid.UUID, tokenHash string, _ time.Time) error {
	f.resetTokens[tokenHash] = userID
	return nil
}

func (f *fakeTokenStore) ConsumePasswordReset(_ context.Context, tokenHash string) (uuid.UUID, error) {
	uid, ok := f.resetTokens[tokenHash]
	if !ok {
		return uuid.Nil, tokens.ErrTokenInvalid
	}
	delete(f.resetTokens, tokenHash)
	return uid, nil
}

func (f *fakeTokenStore) RevokePendingPasswordResetTokens(_ context.Context, userID uuid.UUID) error {
	for h, uid := range f.resetTokens {
		if uid == userID {
			delete(f.resetTokens, h)
		}
	}
	return nil
}

type fakeUserSync struct {
	createdUserID      uuid.UUID
	createdEmail       string
	emailChangedUserID uuid.UUID
	emailChangedTo     string
}

func (f *fakeUserSync) OnUserCreated(_ context.Context, userID uuid.UUID, addr string) error {
	f.createdUserID = userID
	f.createdEmail = addr
	return nil
}

func (f *fakeUserSync) OnUserEmailChanged(_ context.Context, userID uuid.UUID, newEmail string) error {
	f.emailChangedUserID = userID
	f.emailChangedTo = newEmail
	return nil
}

type fakeTxChecker struct {
	active map[string]bool
}

func (f *fakeTxChecker) IsTransactionActive(_ context.Context, txID string) bool {
	if f.active == nil {
		return true
	}
	return f.active[txID]
}

type testHarness struct {
	svc       *Service
	users     *fakeUserStore
	txStore   *fakeAuthTxStore
	sessions  *fakeSessionManager
	mfa       *fakeMFAService
	tokens    *fakeTokenStore
	sync      *fakeUserSync
	txChecker *fakeTxChecker
}

func newTestHarness() *testHarness {
	u := newFakeUserStore()
	toks := newFakeTokenStore()
	h := &testHarness{
		users:     u,
		txStore:   &fakeAuthTxStore{users: u, tokens: toks},
		sessions:  &fakeSessionManager{},
		mfa:       &fakeMFAService{},
		tokens:    toks,
		sync:      &fakeUserSync{},
		txChecker: &fakeTxChecker{},
	}
	h.svc = NewService(Deps{
		Config: &config.Config{
			BcryptCost:      bcrypt.MinCost,
			FrontendBaseURL: "https://app.example.com",
		},
		Users:     h.users,
		TxStore:   h.txStore,
		Sessions:  h.sessions,
		MFA:       h.mfa,
		Tokens:    h.tokens,
		UserSync:  h.sync,
		TxChecker: h.txChecker,
	})
	return h
}

// --- Tests ---

func TestSignupSuccessDuplicateAndWeakPassword(t *testing.T) {
	h := newTestHarness()
	ctx := context.Background()

	// Weak password rejected before touching store
	if _, err := h.svc.Signup(ctx, SignupRequest{Email: "a@example.com", Password: "short"}, "dev-1"); err == nil {
		t.Fatal("expected error for weak password")
	}

	// Valid signup commits atomically, stores device_id/tx/poll_token, and fires OnUserCreated sync
	signupRes, err := h.svc.Signup(ctx, SignupRequest{Email: "alice@example.com", Password: "StrongPassword123!", Tx: "tx-123"}, "dev-1")
	if err != nil {
		t.Fatalf("Signup failed: %v", err)
	}
	user := signupRes.User
	deviceID := signupRes.DeviceID
	if deviceID != "dev-1" {
		t.Fatalf("expected deviceID dev-1, got %q", deviceID)
	}
	if signupRes.PollToken == "" {
		t.Fatal("expected non-empty poll_token on signup")
	}
	if !strings.Contains(h.txStore.lastEmailSent.Text, "tx=tx-123") {
		t.Fatalf("expected tx query param in verification email, got %q", h.txStore.lastEmailSent.Text)
	}
	if h.txStore.lastHash == "" || h.txStore.lastEmailSent.To != "alice@example.com" {
		t.Fatalf("expected verification token and email payload to be passed to AuthTxStore")
	}
	// Unverified signup must NOT prematurely bind pre-registration RBAC assignments.
	if h.sync.createdUserID != uuid.Nil {
		t.Fatalf("expected OnUserCreated NOT to be called before email verification, got %s", h.sync.createdUserID)
	}

	// Duplicate email returns ErrUserExists
	if _, err := h.svc.Signup(ctx, SignupRequest{Email: "alice@example.com", Password: "StrongPassword123!"}, "dev-1"); !errors.Is(err, ErrUserExists) {
		t.Fatalf("expected ErrUserExists, got %v", err)
	}
	_ = user
}

func TestLoginAndCompleteLoginStates(t *testing.T) {
	h := newTestHarness()
	ctx := context.Background()

	pwHash, _ := security.HashPassword("StrongPassword123!", bcrypt.MinCost)
	u := &users.User{
		ID:              uuid.New(),
		Email:           "bob@example.com",
		EmailVerified:   false,
		PasswordHash:    &pwHash,
		PasswordEnabled: true,
	}
	h.users.add(u)

	// Wrong password
	if _, err := h.svc.Login(ctx, LoginRequest{Email: "bob@example.com", Password: "WrongPassword123!"}, "dev1", "1.2.3.4", "ua"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}

	// Unverified email blocked
	if _, err := h.svc.Login(ctx, LoginRequest{Email: "bob@example.com", Password: "StrongPassword123!"}, "dev1", "1.2.3.4", "ua"); !errors.Is(err, ErrEmailNotVerified) {
		t.Fatalf("expected ErrEmailNotVerified, got %v", err)
	}

	// Verified user without MFA gets a session immediately
	u.EmailVerified = true
	res, err := h.svc.Login(ctx, LoginRequest{Email: "bob@example.com", Password: "StrongPassword123!"}, "dev1", "1.2.3.4", "ua")
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if res.MFARequired || res.Tokens == nil || h.sessions.createdCount != 1 {
		t.Fatalf("expected direct session mint without MFA, got %+v", res)
	}

	// Verified user WITH MFA gets challenge and no session minted
	h.mfa.startResult = &mfa.ChallengeStartResult{Token: "mfa-tok", Methods: []string{"totp"}}
	res, err = h.svc.Login(ctx, LoginRequest{Email: "bob@example.com", Password: "StrongPassword123!"}, "dev1", "1.2.3.4", "ua")
	if err != nil {
		t.Fatalf("Login with MFA failed: %v", err)
	}
	if !res.MFARequired || res.MFAToken != "mfa-tok" || res.Tokens != nil || h.sessions.createdCount != 1 {
		t.Fatalf("expected MFA challenge with no session minted, got %+v", res)
	}

	// Password-disabled OAuth user cannot login with password
	u.PasswordEnabled = false
	if _, err := h.svc.Login(ctx, LoginRequest{Email: "bob@example.com", Password: "StrongPassword123!"}, "dev1", "1.2.3.4", "ua"); !errors.Is(err, ErrPasswordDisabled) {
		t.Fatalf("expected ErrPasswordDisabled, got %v", err)
	}
}

func TestVerifyAndTriggerMFAErrorMapping(t *testing.T) {
	h := newTestHarness()
	ctx := context.Background()

	u := &users.User{ID: uuid.New(), Email: "carol@example.com", EmailVerified: true}
	h.users.add(u)

	// Device mismatch maps to sessions.ErrDeviceMismatch
	h.mfa.verifyErr = mfa.ErrDeviceMismatch
	if _, err := h.svc.VerifyMFA(ctx, "tok", "totp", "123456", "wrong-dev"); !errors.Is(err, sessions.ErrDeviceMismatch) {
		t.Fatalf("expected sessions.ErrDeviceMismatch, got %v", err)
	}

	// Trigger cooldown maps to ErrMFATriggerCooldown
	h.mfa.triggerErr = mfa.ErrTriggerCooldown
	if err := h.svc.TriggerMFA(ctx, "tok", "email", "dev1"); !errors.Is(err, ErrMFATriggerCooldown) {
		t.Fatalf("expected ErrMFATriggerCooldown, got %v", err)
	}

	// Successful MFA verification mints session
	h.mfa.verifyErr = nil
	h.mfa.verifyResult = &mfa.ChallengeVerifyResult{
		UserID:   u.ID,
		DeviceID: "dev1",
		Consumed: true,
	}
	res, err := h.svc.VerifyMFA(ctx, "tok", "totp", "123456", "dev1")
	if err != nil {
		t.Fatalf("VerifyMFA failed: %v", err)
	}
	if res.Tokens == nil || h.sessions.createdCount != 1 {
		t.Fatalf("expected session minted after MFA verify")
	}
}

func TestPasswordResetAndChangeRevokeSessions(t *testing.T) {
	h := newTestHarness()
	ctx := context.Background()

	pwHash, _ := security.HashPassword("OldPassword123!", bcrypt.MinCost)
	u := &users.User{
		ID:              uuid.New(),
		Email:           "dave@example.com",
		EmailVerified:   true,
		PasswordHash:    &pwHash,
		PasswordEnabled: true,
	}
	h.users.add(u)

	// ChangePassword revokes all OTHER sessions
	currentSID := uuid.New()
	if err := h.svc.ChangePassword(ctx, u.ID, currentSID, "OldPassword123!", "NewPassword456!"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	if h.sessions.revokedExceptUser != u.ID || h.sessions.revokedExceptKeep != currentSID {
		t.Fatalf("expected RevokeAllExcept(%s, %s), got (%s, %s)", u.ID, currentSID, h.sessions.revokedExceptUser, h.sessions.revokedExceptKeep)
	}

	// ResetPassword revokes ALL sessions
	rawReset := "raw-reset-token"
	_ = h.tokens.CreatePasswordReset(ctx, u.ID, security.HashToken(rawReset), time.Now().Add(10*time.Minute))
	if err := h.svc.ResetPassword(ctx, rawReset, "ResetPassword789!"); err != nil {
		t.Fatalf("ResetPassword failed: %v", err)
	}
	if h.sessions.revokedAllUserID != u.ID {
		t.Fatalf("expected RevokeAll(%s), got %s", u.ID, h.sessions.revokedAllUserID)
	}
}

func TestUpdateEmailStagesPendingAndVerifyConfirmsWithSync(t *testing.T) {
	h := newTestHarness()
	ctx := context.Background()

	u := &users.User{
		ID:            uuid.New(),
		Email:         "old@example.com",
		EmailVerified: true,
	}
	h.users.add(u)

	if err := h.svc.UpdateEmail(ctx, u.ID, "new@example.com"); err != nil {
		t.Fatalf("UpdateEmail failed: %v", err)
	}
	// Primary email and verified flag must remain untouched until verified
	if u.Email != "old@example.com" || !u.EmailVerified {
		t.Fatalf("UpdateEmail mutated active email prematurely: email=%q verified=%v", u.Email, u.EmailVerified)
	}
	if u.PendingEmail == nil || *u.PendingEmail != "new@example.com" {
		t.Fatalf("expected pending_email=new@example.com, got %v", u.PendingEmail)
	}
	if len(h.txStore.sentEmails) != 1 || h.txStore.sentEmails[0].To != "new@example.com" {
		t.Fatalf("expected confirmation email sent to new@example.com, got %+v", h.txStore.sentEmails)
	}

	// Extract token from the confirmation email URL and verify it
	idx := strings.Index(h.txStore.sentEmails[0].Text, "token=")
	if idx == -1 {
		t.Fatalf("verification email missing token: %s", h.txStore.sentEmails[0].Text)
	}
	rawToken := strings.TrimSpace(h.txStore.sentEmails[0].Text[idx+len("token="):])

	if _, err := h.svc.VerifyEmail(ctx, rawToken, "", "1.2.3.4", "ua"); err != nil {
		t.Fatalf("VerifyEmail failed: %v", err)
	}
	if u.Email != "new@example.com" || u.PendingEmail != nil || !u.EmailVerified {
		t.Fatalf("expected email committed and pending cleared, got email=%q pending=%v verified=%v", u.Email, u.PendingEmail, u.EmailVerified)
	}
	if h.sync.emailChangedUserID != u.ID || h.sync.emailChangedTo != "new@example.com" {
		t.Fatalf("expected OnUserEmailChanged(%s, new@example.com), got (%s, %q)", u.ID, h.sync.emailChangedUserID, h.sync.emailChangedTo)
	}
}

func TestVerifyEmailAutoLoginAndTxPreservation(t *testing.T) {
	extractToken := func(t *testing.T, text string) string {
		t.Helper()
		idx := strings.Index(text, "token=")
		if idx == -1 {
			t.Fatalf("missing token= in %q", text)
		}
		rest := text[idx+len("token="):]
		if amp := strings.Index(rest, "&"); amp != -1 {
			rest = rest[:amp]
		}
		return strings.TrimSpace(rest)
	}

	t.Run("matching device auto-signs in, preserves keep_active and tx, and marks poll already_claimed", func(t *testing.T) {
		h := newTestHarness()
		ctx := context.Background()

		signupRes, err := h.svc.Signup(ctx, SignupRequest{
			Email:      "same-dev@example.com",
			Password:   "StrongPassword123!",
			Tx:         "oidc-tx-1",
			KeepActive: true,
		}, "browser-dev-1")
		if err != nil {
			t.Fatalf("Signup failed: %v", err)
		}

		rawToken := extractToken(t, h.txStore.lastEmailSent.Text)
		res, err := h.svc.VerifyEmail(ctx, rawToken, signupRes.DeviceID, "1.2.3.4", "ua")
		if err != nil {
			t.Fatalf("VerifyEmail failed: %v", err)
		}
		if !res.Verified || res.EmailChange || res.Tx != "oidc-tx-1" || !res.KeepActive {
			t.Fatalf("unexpected verify result: %+v", res)
		}
		if res.Login == nil || res.Login.Tokens == nil || res.Login.User.ID != signupRes.User.ID {
			t.Fatalf("expected auto-login session tokens on matching device, got %+v", res.Login)
		}
		if h.sessions.createdCount != 1 {
			t.Fatalf("expected 1 session created, got %d", h.sessions.createdCount)
		}

		// Second verify within idempotency window succeeds gracefully without creating another session
		res2, err := h.svc.VerifyEmail(ctx, rawToken, signupRes.DeviceID, "1.2.3.4", "ua")
		if err != nil || !res2.Verified || !res2.AlreadyVerified || res2.Login != nil {
			t.Fatalf("expected graceful already_verified on repeat verify, got res=%+v err=%v", res2, err)
		}

		// Original tab poll sees already_claimed and does not create a second session
		pollRes, err := h.svc.CheckAndClaimEmailVerification(ctx, signupRes.PollToken, signupRes.DeviceID, "1.2.3.4", "ua")
		if err != nil || pollRes.Status != "already_claimed" || pollRes.Login != nil {
			t.Fatalf("expected already_claimed, got res=%+v err=%v", pollRes, err)
		}
		if h.sessions.createdCount != 1 {
			t.Fatalf("expected still 1 session created, got %d", h.sessions.createdCount)
		}
	})

	t.Run("cross-device verify lets original tab poll and claim session once", func(t *testing.T) {
		h := newTestHarness()
		ctx := context.Background()

		signupRes, err := h.svc.Signup(ctx, SignupRequest{
			Email:      "other-dev@example.com",
			Password:   "StrongPassword123!",
			Tx:         "oidc-tx-2",
			KeepActive: true,
		}, "laptop-dev")
		if err != nil {
			t.Fatalf("Signup failed: %v", err)
		}

		// Before verification, original tab poll returns pending
		pending, err := h.svc.CheckAndClaimEmailVerification(ctx, signupRes.PollToken, "laptop-dev", "1.2.3.4", "desktop")
		if err != nil || pending.Status != "pending" || pending.Login != nil {
			t.Fatalf("expected pending before verify, got res=%+v err=%v", pending, err)
		}

		// Wrong device cannot poll
		if _, err := h.svc.CheckAndClaimEmailVerification(ctx, signupRes.PollToken, "attacker-dev", "9.9.9.9", "evil"); !errors.Is(err, tokens.ErrTokenInvalid) {
			t.Fatalf("expected ErrTokenInvalid for wrong device poll, got %v", err)
		}

		// Phone verifies without auto-login
		rawToken := extractToken(t, h.txStore.lastEmailSent.Text)
		res, err := h.svc.VerifyEmail(ctx, rawToken, "phone-dev", "5.6.7.8", "mobile")
		if err != nil {
			t.Fatalf("VerifyEmail failed: %v", err)
		}
		if !res.Verified || res.EmailChange || res.Tx != "oidc-tx-2" || !res.KeepActive {
			t.Fatalf("unexpected verify result: %+v", res)
		}
		if res.Login != nil || h.sessions.createdCount != 0 {
			t.Fatalf("expected no auto-login on different device, got login=%+v sessions=%d", res.Login, h.sessions.createdCount)
		}

		// Original laptop tab polls and claims the session
		claimed, err := h.svc.CheckAndClaimEmailVerification(ctx, signupRes.PollToken, "laptop-dev", "1.2.3.4", "desktop")
		if err != nil {
			t.Fatalf("CheckAndClaimEmailVerification failed: %v", err)
		}
		if claimed.Status != "verified" || claimed.Tx != "oidc-tx-2" || !claimed.KeepActive {
			t.Fatalf("unexpected claim result: %+v", claimed)
		}
		if claimed.Login == nil || claimed.Login.Tokens == nil || claimed.Login.User.ID != signupRes.User.ID {
			t.Fatalf("expected session tokens on original tab claim, got %+v", claimed.Login)
		}
		if h.sessions.createdCount != 1 {
			t.Fatalf("expected 1 session created, got %d", h.sessions.createdCount)
		}

		// Second poll cannot claim again
		again, err := h.svc.CheckAndClaimEmailVerification(ctx, signupRes.PollToken, "laptop-dev", "1.2.3.4", "desktop")
		if err != nil || again.Status != "already_claimed" || again.Login != nil {
			t.Fatalf("expected already_claimed on second poll, got res=%+v err=%v", again, err)
		}
	})

	t.Run("expired OIDC tx is cleared and flagged instead of redirecting to error", func(t *testing.T) {
		h := newTestHarness()
		h.txChecker.active = map[string]bool{"expired-tx": false}
		ctx := context.Background()

		signupRes, err := h.svc.Signup(ctx, SignupRequest{
			Email:    "expired-tx@example.com",
			Password: "StrongPassword123!",
			Tx:       "expired-tx",
		}, "dev-1")
		if err != nil {
			t.Fatalf("Signup failed: %v", err)
		}

		rawToken := extractToken(t, h.txStore.lastEmailSent.Text)
		res, err := h.svc.VerifyEmail(ctx, rawToken, signupRes.DeviceID, "1.2.3.4", "ua")
		if err != nil {
			t.Fatalf("VerifyEmail failed: %v", err)
		}
		if res.Tx != "" || !res.TxExpired {
			t.Fatalf("expected Tx cleared and TxExpired=true, got tx=%q txExpired=%v", res.Tx, res.TxExpired)
		}
	})

	t.Run("public resend without poll_token does not bind device_id or issue poll_token", func(t *testing.T) {
		h := newTestHarness()
		ctx := context.Background()

		signupRes, err := h.svc.Signup(ctx, SignupRequest{
			Email:      "resend@example.com",
			Password:   "StrongPassword123!",
			Tx:         "oidc-tx-3",
			KeepActive: true,
		}, "victim-dev")
		if err != nil {
			t.Fatalf("Signup failed: %v", err)
		}

		// Unauthenticated resend from attacker device: no poll_token returned, no auto-login
		attackerPoll, err := h.svc.ResendVerification(ctx, "resend@example.com", "attacker-dev", "oidc-tx-3", true, "")
		if err != nil {
			t.Fatalf("ResendVerification failed: %v", err)
		}
		if attackerPoll != "" {
			t.Fatalf("expected empty poll_token on unauthenticated resend, got %q", attackerPoll)
		}

		// Resend with valid poll_token from originating device rotates poll_token
		newPoll, err := h.svc.ResendVerification(ctx, "resend@example.com", "victim-dev", "oidc-tx-3", true, signupRes.PollToken)
		if err != nil {
			t.Fatalf("ResendVerification with valid poll_token failed: %v", err)
		}
		if newPoll == "" || newPoll == signupRes.PollToken {
			t.Fatalf("expected fresh poll_token on authenticated resend, got %q", newPoll)
		}
	})
}
