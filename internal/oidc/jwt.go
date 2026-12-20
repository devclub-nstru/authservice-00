package oidc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/google/uuid"
)

// IDTokenClaims represents the claims embedded in a signed ID token.
type IDTokenClaims struct {
	Iss           string  `json:"iss"`
	Sub           string  `json:"sub"`
	Aud           string  `json:"aud"`
	Exp           int64   `json:"exp"`
	Iat           int64   `json:"iat"`
	Nonce         string  `json:"nonce,omitempty"`
	Email         string  `json:"email,omitempty"`
	EmailVerified *bool   `json:"email_verified,omitempty"`
	Name          *string `json:"name,omitempty"`
	Picture       *string `json:"picture,omitempty"`
	Sid           string  `json:"sid,omitempty"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

// RSAKeyPair holds a private key alongside a stable key ID used in JWKS.
type RSAKeyPair struct {
	PrivateKey *rsa.PrivateKey
	KeyID      string
}

// RSAPublicKey holds a verification-only RSA public key alongside its key ID.
type RSAPublicKey struct {
	PublicKey *rsa.PublicKey
	KeyID     string
}

// KeySet holds the active signing key and all public keys accepted for verification/JWKS.
type KeySet struct {
	Primary    *RSAKeyPair
	VerifyKeys []*RSAPublicKey
	byKID      map[string]*rsa.PublicKey
}

// NewKeySet constructs a KeySet with a required primary signing key and optional previous verification keys.
func NewKeySet(primary *RSAKeyPair, previous ...*RSAPublicKey) (*KeySet, error) {
	if primary == nil || primary.PrivateKey == nil {
		return nil, fmt.Errorf("primary RSA key pair is required")
	}

	ks := &KeySet{
		Primary: primary,
		byKID:   make(map[string]*rsa.PublicKey, 1+len(previous)),
	}

	add := func(pub *rsa.PublicKey, kid string) {
		if pub == nil || kid == "" {
			return
		}
		if _, exists := ks.byKID[kid]; exists {
			return
		}
		ks.byKID[kid] = pub
		ks.VerifyKeys = append(ks.VerifyKeys, &RSAPublicKey{
			PublicKey: pub,
			KeyID:     kid,
		})
	}

	add(&primary.PrivateKey.PublicKey, primary.KeyID)
	for _, prev := range previous {
		if prev != nil {
			add(prev.PublicKey, prev.KeyID)
		}
	}

	return ks, nil
}

// GenerateRSAKeyPair creates a new 2048-bit RSA key pair with a random KID.
func GenerateRSAKeyPair() (*RSAKeyPair, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("failed to generate RSA key: %w", err)
	}
	kid, err := randomKID()
	if err != nil {
		return nil, err
	}
	return &RSAKeyPair{PrivateKey: priv, KeyID: kid}, nil
}

// SignIDTokenRS256 signs an ID token with RS256 using the provided key pair.
func SignIDTokenRS256(kp *RSAKeyPair, claims IDTokenClaims) (string, error) {
	header := jwtHeader{Alg: "RS256", Typ: "JWT", Kid: kp.KeyID}

	headerJSON, err := json.Marshal(header)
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

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, kp.PrivateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("failed to sign token: %w", err)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// JWK represents a single JSON Web Key.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// JWKSDocument is the JSON Web Key Set served at /jwks.json.
type JWKSDocument struct {
	Keys []JWK `json:"keys"`
}

// BuildJWKS converts a single RSA key pair into a JWKS document.
func BuildJWKS(kp *RSAKeyPair) *JWKSDocument {
	return &JWKSDocument{
		Keys: []JWK{publicKeyToJWK(&kp.PrivateKey.PublicKey, kp.KeyID)},
	}
}

// BuildJWKSFromKeySet converts all active and retiring public keys in a KeySet into a JWKS document.
func BuildJWKSFromKeySet(ks *KeySet) *JWKSDocument {
	keys := make([]JWK, 0, len(ks.VerifyKeys))
	for _, k := range ks.VerifyKeys {
		keys = append(keys, publicKeyToJWK(k.PublicKey, k.KeyID))
	}
	return &JWKSDocument{Keys: keys}
}

func publicKeyToJWK(pub *rsa.PublicKey, kid string) JWK {
	// Encode modulus and exponent in base64url (big-endian, no padding)
	nBytes := pub.N.Bytes()
	eBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(eBytes, uint32(pub.E))
	// Trim leading zero bytes from exponent
	eBytes = eBytes[countLeadingZeros(eBytes):]

	return JWK{
		Kty: "RSA",
		Use: "sig",
		Alg: "RS256",
		Kid: kid,
		N:   base64.RawURLEncoding.EncodeToString(nBytes),
		E:   base64.RawURLEncoding.EncodeToString(eBytes),
	}
}

// BuildIDTokenClaims constructs the standard claim set for an ID token,
// including only profile/email claims permitted by the granted scopes.
func BuildIDTokenClaims(issuer string, userID uuid.UUID, clientID string, nonce *string, scope string, email string, emailVerified bool, name *string, avatarURL *string, sid string, ttl time.Duration) IDTokenClaims {
	now := time.Now()
	claims := IDTokenClaims{
		Iss: issuer,
		Sub: userID.String(),
		Aud: clientID,
		Exp: now.Add(ttl).Unix(),
		Iat: now.Unix(),
		Sid: sid,
	}
	if hasScope(scope, "email") {
		claims.Email = email
		ev := emailVerified
		claims.EmailVerified = &ev
	}
	if hasScope(scope, "profile") {
		claims.Name = name
		claims.Picture = avatarURL
	}
	if nonce != nil {
		claims.Nonce = *nonce
	}
	return claims
}

// VerifyIDTokenRS256 verifies an RS256 ID token against a single key pair.
func VerifyIDTokenRS256(kp *RSAKeyPair, expectedIssuer string, tokenStr string) (*IDTokenClaims, error) {
	ks, err := NewKeySet(kp)
	if err != nil {
		return nil, err
	}
	return VerifyIDTokenRS256WithKeySet(ks, expectedIssuer, tokenStr)
}

// VerifyIDTokenRS256WithKeySet verifies an RS256 ID token's header, signature, and issuer
// against any key in the KeySet (selecting by kid when present).
// Expiration is intentionally not rejected here because OIDC RP-Initiated Logout
// permits expired id_token_hint values.
func VerifyIDTokenRS256WithKeySet(ks *KeySet, expectedIssuer string, tokenStr string) (*IDTokenClaims, error) {
	if ks == nil || len(ks.VerifyKeys) == 0 {
		return nil, ErrSigningKey
	}

	parts, headerEncoded, claimsEncoded, sigEncoded, err := splitJWT(tokenStr)
	_ = parts
	if err != nil {
		return nil, err
	}

	// Verify header alg and typ to prevent token confusion (at+jwt / logout+jwt)
	headerJSON, err := base64.RawURLEncoding.DecodeString(headerEncoded)
	if err != nil {
		return nil, fmt.Errorf("invalid header encoding")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerJSON, &hdr); err != nil {
		return nil, fmt.Errorf("invalid header JSON")
	}
	if hdr.Alg != "RS256" {
		return nil, fmt.Errorf("unexpected alg %q", hdr.Alg)
	}
	if hdr.Typ != "JWT" {
		return nil, fmt.Errorf("unexpected token typ %q", hdr.Typ)
	}

	// Verify signature against matching kid (or any key in the set if kid is absent)
	signingInput := headerEncoded + "." + claimsEncoded
	digest := sha256.Sum256([]byte(signingInput))
	sigBytes, err := base64.RawURLEncoding.DecodeString(sigEncoded)
	if err != nil {
		return nil, fmt.Errorf("invalid signature encoding")
	}

	verified := false
	if hdr.Kid != "" {
		if pub, ok := ks.byKID[hdr.Kid]; ok {
			if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes); err == nil {
				verified = true
			}
		}
	} else {
		for _, k := range ks.VerifyKeys {
			if err := rsa.VerifyPKCS1v15(k.PublicKey, crypto.SHA256, digest[:], sigBytes); err == nil {
				verified = true
				break
			}
		}
	}
	if !verified {
		return nil, fmt.Errorf("signature verification failed")
	}

	// Decode claims
	claimsJSON, err := base64.RawURLEncoding.DecodeString(claimsEncoded)
	if err != nil {
		return nil, fmt.Errorf("invalid claims encoding")
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(claimsJSON, &rawMap); err != nil {
		return nil, fmt.Errorf("invalid claims JSON")
	}
	if _, hasEvents := rawMap["events"]; hasEvents {
		return nil, fmt.Errorf("logout token cannot be used as id token")
	}

	var claims IDTokenClaims
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		return nil, fmt.Errorf("invalid claims JSON")
	}
	if expectedIssuer != "" && claims.Iss != expectedIssuer {
		return nil, fmt.Errorf("invalid issuer")
	}
	return &claims, nil
}

// --- helpers ---

func randomKID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", b), nil
}

func countLeadingZeros(b []byte) int {
	for i, v := range b {
		if v != 0 {
			return i
		}
	}
	return len(b)
}

// LoadRSAKeyPairFromPEM reads an RSA PKCS#1 or PKCS#8 private key from a PEM
// file and derives a stable KID from the public key's modulus so that the same
// kid is advertised in JWKS on every restart.
func LoadRSAKeyPairFromPEM(path string) (*RSAKeyPair, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read OIDC private key at %q: %w", path, err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %q", path)
	}

	var priv *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		priv, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid PKCS#1 key: %w", err)
		}
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid PKCS#8 key: %w", err)
		}
		var ok bool
		priv, ok = key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PKCS#8 key is not RSA")
		}
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
	}

	return &RSAKeyPair{PrivateKey: priv, KeyID: deriveRSAKID(&priv.PublicKey)}, nil
}

// LoadRSAPublicKeyFromPEM reads an RSA public key (or extracts the public key
// from an RSA private key) from a PEM file and derives its stable KID.
func LoadRSAPublicKeyFromPEM(path string) (*RSAPublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read OIDC verification key at %q: %w", path, err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %q", path)
	}

	var pub *rsa.PublicKey
	switch block.Type {
	case "PUBLIC KEY":
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid PKIX public key: %w", err)
		}
		var ok bool
		pub, ok = key.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("PKIX public key is not RSA")
		}
	case "RSA PUBLIC KEY":
		var err error
		pub, err = x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid PKCS#1 public key: %w", err)
		}
	case "RSA PRIVATE KEY":
		priv, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid PKCS#1 key: %w", err)
		}
		pub = &priv.PublicKey
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid PKCS#8 key: %w", err)
		}
		priv, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PKCS#8 key is not RSA")
		}
		pub = &priv.PublicKey
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
	}

	return &RSAPublicKey{PublicKey: pub, KeyID: deriveRSAKID(pub)}, nil
}

func deriveRSAKID(pub *rsa.PublicKey) string {
	h := sha256.Sum256(pub.N.Bytes())
	return base64.RawURLEncoding.EncodeToString(h[:8])
}

func splitJWT(token string) (parts []string, header, claims, sig string, err error) {
	// manual split to avoid importing strings at this layer
	start, dot1, dot2 := 0, -1, -1
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			if dot1 == -1 {
				dot1 = i
			} else if dot2 == -1 {
				dot2 = i
				break
			}
		}
	}
	if dot1 == -1 || dot2 == -1 {
		return nil, "", "", "", fmt.Errorf("malformed JWT")
	}
	_ = start
	_ = big.NewInt // keep math/big import satisfied (used only via pub.N.Bytes())
	header = token[:dot1]
	claims = token[dot1+1 : dot2]
	sig = token[dot2+1:]
	return []string{header, claims, sig}, header, claims, sig, nil
}

type AccessTokenClaims struct {
	Iss      string `json:"iss"`
	Sub      string `json:"sub"`
	Aud      string `json:"aud"`
	Exp      int64  `json:"exp"`
	Iat      int64  `json:"iat"`
	ClientID string `json:"client_id"`
	Scope    string `json:"scope,omitempty"`
	Jti      string `json:"jti"`
}

func SignAccessTokenRS256(kp *RSAKeyPair, claims AccessTokenClaims) (string, error) {
	header := jwtHeader{Alg: "RS256", Typ: "at+jwt", Kid: kp.KeyID}

	headerJSON, err := json.Marshal(header)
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

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, kp.PrivateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("failed to sign access token: %w", err)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

type LogoutTokenClaims struct {
	Iss    string                 `json:"iss"`
	Sub    string                 `json:"sub,omitempty"`
	Aud    string                 `json:"aud"`
	Iat    int64                  `json:"iat"`
	Jti    string                 `json:"jti"`
	Sid    string                 `json:"sid,omitempty"`
	Events map[string]interface{} `json:"events"`
}

func SignLogoutTokenRS256(kp *RSAKeyPair, claims LogoutTokenClaims) (string, error) {
	header := jwtHeader{Alg: "RS256", Typ: "logout+jwt", Kid: kp.KeyID}

	headerJSON, err := json.Marshal(header)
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

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, kp.PrivateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("failed to sign logout token: %w", err)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
