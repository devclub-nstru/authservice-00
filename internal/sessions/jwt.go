package sessions

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	if len(secret) < 32 {
		return "", errors.New("auth token secret must be at least 32 bytes")
	}

	headerJSON, err := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT"})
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

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	sigEncoded := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return signingInput + "." + sigEncoded, nil
}

// VerifyToken verifies an HS256 JWT's header, signature, type, required claims, and expiration.
func VerifyToken(secret []byte, tokenStr string, expectedTyp string) (*TokenClaims, error) {
	if len(secret) < 32 {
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
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	expectedSig := mac.Sum(nil)
	if !hmac.Equal(sigBytes, expectedSig) {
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
