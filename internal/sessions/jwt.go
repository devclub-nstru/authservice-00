package sessions

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	TokenTypeAccess  = "access"
	TokenTypeRefresh = "refresh"
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

// SigningKey pairs a secret with its non-secret key ID.
type SigningKey struct {
	KID    string
	Secret []byte
}

// KeyRing holds the active HS256 signing secret and optional previous secrets for zero-downtime rotation.
type KeyRing struct {
	Primary SigningKey
	Keys    []SigningKey
	byKID   map[string][]byte
}

// NewKeyRing validates and constructs an HS256 KeyRing from a primary secret and optional previous secrets.
func NewKeyRing(primary string, previous []string) (*KeyRing, error) {
	if len(primary) < 32 {
		return nil, errors.New("auth token secret must be at least 32 bytes")
	}

	kr := &KeyRing{
		byKID: make(map[string][]byte, 1+len(previous)),
	}

	add := func(secret string) SigningKey {
		b := []byte(secret)
		kid := deriveHS256KID(b)
		sk := SigningKey{KID: kid, Secret: b}
		if _, exists := kr.byKID[kid]; !exists {
			kr.byKID[kid] = b
			kr.Keys = append(kr.Keys, sk)
		}
		return sk
	}

	kr.Primary = add(primary)
	for i, prev := range previous {
		if len(prev) < 32 {
			return nil, fmt.Errorf("previous auth token secret[%d] must be at least 32 bytes", i)
		}
		add(prev)
	}

	return kr, nil
}

func deriveHS256KID(secret []byte) string {
	h := sha256.New()
	h.Write([]byte("kael-hs256-kid:"))
	h.Write(secret)
	return hex.EncodeToString(h.Sum(nil)[:4])
}

// TokenClaims represents the signed claims embedded in first-party access and refresh tokens.
type TokenClaims struct {
	Sub      string `json:"sub"`
	Sid      string `json:"sid"`
	DeviceID string `json:"did"`
	Jti      string `json:"jti"`
	Typ      string `json:"typ"`
	Iat      int64  `json:"iat"`
	Exp      int64  `json:"exp"`
}

// SignToken signs claims with HS256 using the provided secret (>= 32 bytes).
func SignToken(secret []byte, claims TokenClaims) (string, error) {
	kr, err := NewKeyRing(string(secret), nil)
	if err != nil {
		return "", err
	}
	return SignTokenWithKeyRing(kr, claims)
}

// SignTokenWithKeyRing signs claims with HS256 using the KeyRing's primary secret and embeds its kid.
func SignTokenWithKeyRing(kr *KeyRing, claims TokenClaims) (string, error) {
	if kr == nil || len(kr.Primary.Secret) < 32 {
		return "", errors.New("auth token secret must be at least 32 bytes")
	}

	headerJSON, err := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT", Kid: kr.Primary.KID})
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	headerEncoded := base64.RawURLEncoding.EncodeToString(headerJSON)
	claimsEncoded := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := headerEncoded + "." + claimsEncoded

	mac := hmac.New(sha256.New, kr.Primary.Secret)
	mac.Write([]byte(signingInput))
	sigEncoded := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return signingInput + "." + sigEncoded, nil
}

// VerifyToken verifies an HS256 JWT against a single secret.
func VerifyToken(secret []byte, tokenStr string, expectedTyp string) (*TokenClaims, error) {
	kr, err := NewKeyRing(string(secret), nil)
	if err != nil {
		return nil, ErrSessionInvalid
	}
	return VerifyTokenWithKeyRing(kr, tokenStr, expectedTyp)
}

// VerifyTokenWithKeyRing verifies an HS256 JWT against any key in the KeyRing
// (selecting by kid when present, with fallback to all keys for legacy tokens).
func VerifyTokenWithKeyRing(kr *KeyRing, tokenStr string, expectedTyp string) (*TokenClaims, error) {
	if kr == nil || len(kr.Keys) == 0 {
		return nil, ErrSessionInvalid
	}

	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return nil, ErrSessionInvalid
	}

	headerEncoded, claimsEncoded, sigEncoded := parts[0], parts[1], parts[2]

	headerJSON, err := base64.RawURLEncoding.DecodeString(headerEncoded)
	if err != nil {
		return nil, ErrSessionInvalid
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerJSON, &hdr); err != nil {
		return nil, ErrSessionInvalid
	}
	if hdr.Alg != "HS256" || hdr.Typ != "JWT" {
		return nil, ErrSessionInvalid
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(sigEncoded)
	if err != nil {
		return nil, ErrSessionInvalid
	}

	signingInput := headerEncoded + "." + claimsEncoded
	verified := false
	if hdr.Kid != "" {
		if secret, ok := kr.byKID[hdr.Kid]; ok {
			verified = verifyHS256(secret, signingInput, sigBytes)
		}
	}
	if !verified {
		for _, k := range kr.Keys {
			if verifyHS256(k.Secret, signingInput, sigBytes) {
				verified = true
				break
			}
		}
	}
	if !verified {
		return nil, ErrSessionInvalid
	}

	claimsJSON, err := base64.RawURLEncoding.DecodeString(claimsEncoded)
	if err != nil {
		return nil, ErrSessionInvalid
	}
	var claims TokenClaims
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		return nil, ErrSessionInvalid
	}

	if claims.Typ != expectedTyp {
		return nil, ErrSessionInvalid
	}
	if claims.Sub == "" || claims.Sid == "" || claims.DeviceID == "" || claims.Jti == "" {
		return nil, ErrSessionInvalid
	}
	if time.Now().Unix() > claims.Exp {
		return nil, ErrTokenExpired
	}

	return &claims, nil
}

func verifyHS256(secret []byte, signingInput string, sigBytes []byte) bool {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	return hmac.Equal(sigBytes, mac.Sum(nil))
}
