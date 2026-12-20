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
