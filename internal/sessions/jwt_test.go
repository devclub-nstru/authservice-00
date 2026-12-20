package sessions

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func testSecret() []byte {
	return []byte("0123456789abcdef0123456789abcdef")
}

func TestSignAndVerifyToken(t *testing.T) {
	now := time.Now()
	claims := TokenClaims{
		Sub:      "user-123",
		Sid:      "session-456",
		DeviceID: "device-789",
		Jti:      "jti-abc",
		Typ:      TokenTypeAccess,
		Iat:      now.Unix(),
		Exp:      now.Add(15 * time.Minute).Unix(),
	}

	token, err := SignToken(testSecret(), claims)
	if err != nil {
		t.Fatalf("SignToken failed: %v", err)
	}

	got, err := VerifyToken(testSecret(), token, TokenTypeAccess)
	if err != nil {
		t.Fatalf("VerifyToken failed: %v", err)
	}
	if got.Sub != claims.Sub || got.Sid != claims.Sid || got.DeviceID != claims.DeviceID || got.Jti != claims.Jti {
		t.Fatalf("claims mismatch: got %+v, want %+v", got, claims)
	}
}

func TestVerifyTokenRejectsTamperedDeviceID(t *testing.T) {
	now := time.Now()
	claims := TokenClaims{
		Sub:      "user-123",
		Sid:      "session-456",
		DeviceID: "device-original",
		Jti:      "jti-abc",
		Typ:      TokenTypeAccess,
		Iat:      now.Unix(),
		Exp:      now.Add(15 * time.Minute).Unix(),
	}

	token, err := SignToken(testSecret(), claims)
	if err != nil {
		t.Fatalf("SignToken failed: %v", err)
	}

	parts := strings.Split(token, ".")
	tampered := claims
	tampered.DeviceID = "device-attacker"
	tamperedJSON, _ := json.Marshal(tampered)
	parts[1] = base64.RawURLEncoding.EncodeToString(tamperedJSON)
	tamperedToken := strings.Join(parts, ".")

	if _, err := VerifyToken(testSecret(), tamperedToken, TokenTypeAccess); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid for tampered device ID, got %v", err)
	}
}

func TestVerifyTokenRejectsWrongType(t *testing.T) {
	now := time.Now()
	refreshClaims := TokenClaims{
		Sub:      "user-123",
		Sid:      "session-456",
		DeviceID: "device-789",
		Jti:      "jti-abc",
		Typ:      TokenTypeRefresh,
		Iat:      now.Unix(),
		Exp:      now.Add(24 * time.Hour).Unix(),
	}

	token, err := SignToken(testSecret(), refreshClaims)
	if err != nil {
		t.Fatalf("SignToken failed: %v", err)
	}

	if _, err := VerifyToken(testSecret(), token, TokenTypeAccess); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid when using refresh token as access token, got %v", err)
	}
}

func TestVerifyTokenExpired(t *testing.T) {
	now := time.Now()
	expiredClaims := TokenClaims{
		Sub:      "user-123",
		Sid:      "session-456",
		DeviceID: "device-789",
		Jti:      "jti-abc",
		Typ:      TokenTypeAccess,
		Iat:      now.Add(-20 * time.Minute).Unix(),
		Exp:      now.Add(-5 * time.Minute).Unix(),
	}

	token, err := SignToken(testSecret(), expiredClaims)
	if err != nil {
		t.Fatalf("SignToken failed: %v", err)
	}

	if _, err := VerifyToken(testSecret(), token, TokenTypeAccess); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
}

func TestSignTokenRejectsShortSecret(t *testing.T) {
	_, err := SignToken([]byte("too-short"), TokenClaims{
		Sub:      "u",
		Sid:      "s",
		DeviceID: "d",
		Jti:      "j",
		Typ:      TokenTypeAccess,
		Iat:      time.Now().Unix(),
		Exp:      time.Now().Add(time.Minute).Unix(),
	})
	if err == nil {
		t.Fatal("expected error for short secret")
	}
}

func TestKeyRingRotation(t *testing.T) {
	oldSecret := "old-secret-0123456789abcdef0123456789"
	newSecret := "new-secret-fedcba9876543210fedcba9876"
	unknownSecret := "unk-secret-aaaaaaaaaaaaaaaaaaaaaaaaaa"

	now := time.Now()
	claims := TokenClaims{
		Sub:      "user-123",
		Sid:      "session-456",
		DeviceID: "device-789",
		Jti:      "jti-abc",
		Typ:      TokenTypeAccess,
		Iat:      now.Unix(),
		Exp:      now.Add(15 * time.Minute).Unix(),
	}

	oldKR, err := NewKeyRing(oldSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing(old): %v", err)
	}
	oldToken, err := SignTokenWithKeyRing(oldKR, claims)
	if err != nil {
		t.Fatalf("SignTokenWithKeyRing(old): %v", err)
	}

	// Rotate: newSecret is primary, oldSecret is previous
	rotatedKR, err := NewKeyRing(newSecret, []string{oldSecret})
	if err != nil {
		t.Fatalf("NewKeyRing(rotated): %v", err)
	}

	if _, err := VerifyTokenWithKeyRing(rotatedKR, oldToken, TokenTypeAccess); err != nil {
		t.Fatalf("expected token signed with previous secret to verify during rotation: %v", err)
	}

	newToken, err := SignTokenWithKeyRing(rotatedKR, claims)
	if err != nil {
		t.Fatalf("SignTokenWithKeyRing(new): %v", err)
	}
	if _, err := VerifyTokenWithKeyRing(rotatedKR, newToken, TokenTypeAccess); err != nil {
		t.Fatalf("expected token signed with new primary secret to verify: %v", err)
	}

	// Unknown secret token must be rejected
	unknownToken, err := SignToken([]byte(unknownSecret), claims)
	if err != nil {
		t.Fatalf("SignToken(unknown): %v", err)
	}
	if _, err := VerifyTokenWithKeyRing(rotatedKR, unknownToken, TokenTypeAccess); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid for unknown secret, got %v", err)
	}

	// Once oldSecret is retired, oldToken must fail
	retiredKR, err := NewKeyRing(newSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing(retired): %v", err)
	}
	if _, err := VerifyTokenWithKeyRing(retiredKR, oldToken, TokenTypeAccess); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid after retiring old secret, got %v", err)
	}
}
