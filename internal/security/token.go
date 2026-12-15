package security

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/0xksadev/go-secure-api/internal/domain"
)

const (
	tokenIssuer   = "go-secure-api"
	tokenAudience = "go-secure-api"
	clockLeeway   = 30 * time.Second
	refreshBytes  = 32
)

// Claims is the access-token payload. Role is informational only; authorization
// decisions always use the current user record loaded from the repository.
type Claims struct {
	Role      string `json:"role"`
	SessionID string `json:"sid"`
	jwt.RegisteredClaims
}

// TokenManager issues and validates short-lived HS256 access tokens.
type TokenManager struct {
	secret    []byte
	accessTTL time.Duration
	now       func() time.Time
}

// NewTokenManager creates a TokenManager with a fixed issuer/audience and HS256 signing.
func NewTokenManager(secret []byte, accessTTL time.Duration) *TokenManager {
	secretCopy := make([]byte, len(secret))
	copy(secretCopy, secret)
	return &TokenManager{
		secret:    secretCopy,
		accessTTL: accessTTL,
		now:       time.Now,
	}
}

// IssueAccessToken signs a new access token bound to the user and refresh session family.
func (m *TokenManager) IssueAccessToken(user domain.User, sessionID string) (string, time.Time, error) {
	now := m.now().UTC()
	expires := now.Add(m.accessTTL)
	jti, err := NewID()
	if err != nil {
		return "", time.Time{}, err
	}
	claims := Claims{
		Role:      string(user.Role),
		SessionID: sessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   user.ID,
			Issuer:    tokenIssuer,
			Audience:  jwt.ClaimStrings{tokenAudience},
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expires),
			ID:        jti,
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(m.secret)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("sign access token: %w", err)
	}
	return signed, expires, nil
}

// ParseAccessToken validates signature, algorithm, issuer, audience and expiry.
// Any failure returns domain.ErrUnauthorized without detail.
func (m *TokenManager) ParseAccessToken(raw string) (*Claims, error) {
	claims := &Claims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(tokenIssuer),
		jwt.WithAudience(tokenAudience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(clockLeeway),
		jwt.WithTimeFunc(m.now),
	)
	token, err := parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			return nil, fmt.Errorf("unexpected signing method %q", t.Method.Alg())
		}
		return m.secret, nil
	})
	if err != nil || !token.Valid {
		return nil, domain.ErrUnauthorized
	}
	if claims.Subject == "" || claims.SessionID == "" || claims.ID == "" {
		return nil, domain.ErrUnauthorized
	}
	return claims, nil
}

// RandomToken returns n bytes of cryptographically secure randomness, base64url encoded.
func RandomToken(nBytes int) (string, error) {
	if nBytes <= 0 {
		return "", fmt.Errorf("invalid token size %d", nBytes)
	}
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// NewRefreshToken returns a new opaque refresh token (256 bits of entropy).
func NewRefreshToken() (string, error) {
	return RandomToken(refreshBytes)
}

// HashRefreshToken returns the SHA-256 digest used to store refresh tokens at rest.
func HashRefreshToken(raw string) [32]byte {
	return sha256.Sum256([]byte(raw))
}

// NewID returns a random RFC-4122-style identifier.
func NewID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	buf[6] = (buf[6] & 0x0f) | 0x40 // version 4
	buf[8] = (buf[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf(
		"%s-%s-%s-%s-%s",
		hex.EncodeToString(buf[0:4]),
		hex.EncodeToString(buf[4:6]),
		hex.EncodeToString(buf[6:8]),
		hex.EncodeToString(buf[8:10]),
		hex.EncodeToString(buf[10:16]),
	), nil
}
