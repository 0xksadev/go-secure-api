package security

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/0xksadev/go-secure-api/internal/domain"
)

func testTokenManager(t *testing.T) (*TokenManager, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	manager := NewTokenManager([]byte(strings.Repeat("s", 32)), 15*time.Minute)
	manager.now = func() time.Time { return now }
	return manager, &now
}

func TestIssueAndParseAccessToken(t *testing.T) {
	manager, _ := testTokenManager(t)
	user := domain.User{ID: "user-1", Role: domain.RoleAdmin}
	token, expires, err := manager.IssueAccessToken(user, "session-1")
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}
	if !expires.Equal(time.Date(2026, 12, 15, 10, 15, 0, 0, time.UTC)) {
		t.Fatalf("unexpected expiry %v", expires)
	}
	claims, err := manager.ParseAccessToken(token)
	if err != nil {
		t.Fatalf("ParseAccessToken: %v", err)
	}
	if claims.Subject != "user-1" || claims.Role != "admin" || claims.SessionID != "session-1" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if claims.Issuer != tokenIssuer || len(claims.Audience) != 1 || claims.Audience[0] != tokenAudience {
		t.Fatalf("unexpected issuer/audience: %+v", claims.RegisteredClaims)
	}
	if claims.ID == "" || claims.ExpiresAt == nil || claims.IssuedAt == nil {
		t.Fatalf("missing registered claims: %+v", claims.RegisteredClaims)
	}
}

func TestParseAccessTokenRejectsExpiredToken(t *testing.T) {
	manager, now := testTokenManager(t)
	token, _, err := manager.IssueAccessToken(domain.User{ID: "user-1", Role: domain.RoleUser}, "session-1")
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}
	*now = now.Add(16 * time.Minute)
	if _, err := manager.ParseAccessToken(token); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for expired token, got %v", err)
	}
}

func TestParseAccessTokenRejectsTamperingAndWrongKey(t *testing.T) {
	manager, _ := testTokenManager(t)
	user := domain.User{ID: "user-1", Role: domain.RoleUser}
	token, _, err := manager.IssueAccessToken(user, "session-1")
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("unexpected token structure")
	}
	// Tamper with one character of the payload while keeping valid base64 length.
	payload := []byte(parts[1])
	if payload[0] == 'A' {
		payload[0] = 'B'
	} else {
		payload[0] = 'A'
	}
	tampered := parts[0] + "." + string(payload) + "." + parts[2]
	if _, err := manager.ParseAccessToken(tampered); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected tampered token to fail, got %v", err)
	}

	otherManager := NewTokenManager([]byte(strings.Repeat("x", 32)), 15*time.Minute)
	if _, err := otherManager.ParseAccessToken(token); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected token signed with another key to fail, got %v", err)
	}
}

func TestParseAccessTokenRejectsAlgNoneAndMissingClaims(t *testing.T) {
	manager, now := testTokenManager(t)
	base := jwt.MapClaims{
		"sub": "user-1",
		"sid": "session-1",
		"jti": "jti-1",
		"iss": tokenIssuer,
		"aud": tokenAudience,
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"exp": now.Add(10 * time.Minute).Unix(),
	}
	noneToken := jwt.NewWithClaims(jwt.SigningMethodNone, base)
	signedNone, err := noneToken.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("sign none token: %v", err)
	}
	if _, err := manager.ParseAccessToken(signedNone); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected alg=none token to be rejected, got %v", err)
	}

	// Valid signature but missing expiry must be rejected (WithExpirationRequired).
	noExp := jwt.MapClaims{
		"sub": "user-1", "sid": "session-1", "jti": "jti-1",
		"iss": tokenIssuer, "aud": tokenAudience, "iat": now.Unix(),
	}
	missingExp, err := jwt.NewWithClaims(jwt.SigningMethodHS256, noExp).SignedString(manager.secret)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	if _, err := manager.ParseAccessToken(missingExp); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected token without exp to be rejected, got %v", err)
	}

	wrongIssuer := jwt.MapClaims{}
	for key, value := range base {
		wrongIssuer[key] = value
	}
	wrongIssuer["iss"] = "someone-else"
	wrongIssuerToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, wrongIssuer).SignedString(manager.secret)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	if _, err := manager.ParseAccessToken(wrongIssuerToken); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected token with wrong issuer to be rejected, got %v", err)
	}
}

func TestRefreshTokensAndIDs(t *testing.T) {
	first, err := NewRefreshToken()
	if err != nil {
		t.Fatalf("NewRefreshToken: %v", err)
	}
	second, err := NewRefreshToken()
	if err != nil {
		t.Fatalf("NewRefreshToken: %v", err)
	}
	if first == second || len(first) < 40 {
		t.Fatalf("refresh tokens must be unique and high-entropy: %q %q", first, second)
	}
	firstHash := HashRefreshToken(first)
	repeatHash := HashRefreshToken(first)
	secondHash := HashRefreshToken(second)
	if firstHash != repeatHash {
		t.Fatal("refresh token hash must be deterministic")
	}
	if firstHash == secondHash {
		t.Fatal("different tokens must produce different hashes")
	}
	id, err := NewID()
	if err != nil {
		t.Fatalf("NewID: %v", err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(id) {
		t.Fatalf("unexpected ID format: %q", id)
	}
}
