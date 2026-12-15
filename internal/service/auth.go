// Package service contains application use cases and authorization rules.
package service

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/0xksadev/go-secure-api/internal/domain"
	"github.com/0xksadev/go-secure-api/internal/repository"
	"github.com/0xksadev/go-secure-api/internal/security"
)

// AuthDeps bundles dependencies for AuthService.
type AuthDeps struct {
	Users         repository.UserRepository
	RefreshTokens repository.RefreshTokenRepository
	Audits        repository.AuditRepository
	Tokens        *security.TokenManager
	RefreshTTL    time.Duration
}

// TokenPair is returned after login/refresh. The refresh token is opaque.
type TokenPair struct {
	AccessToken      string
	AccessExpiresAt  time.Time
	RefreshToken     string
	RefreshExpiresAt time.Time
}

// AuthService implements registration, login, rotating refresh tokens and logout.
type AuthService struct {
	users         repository.UserRepository
	refreshTokens repository.RefreshTokenRepository
	audits        repository.AuditRepository
	tokens        *security.TokenManager
	refreshTTL    time.Duration

	// refreshMu serialises refresh/logout operations so a refresh token cannot
	// be redeemed twice concurrently in this process. A database-backed
	// implementation must use a transaction / row lock instead.
	refreshMu sync.Mutex

	dummyHash       string
	now             func() time.Time
	newID           func() (string, error)
	newRefreshToken func() (string, error)
}

// NewAuthService constructs an AuthService and prepares a dummy hash used to
// equalise timing when a login email is unknown.
func NewAuthService(deps AuthDeps) (*AuthService, error) {
	if deps.Users == nil || deps.RefreshTokens == nil || deps.Audits == nil || deps.Tokens == nil {
		return nil, errors.New("auth service: missing dependency")
	}
	if deps.RefreshTTL <= 0 {
		return nil, errors.New("auth service: refresh TTL must be positive")
	}
	dummy, err := security.HashPassword("timing-equalization-dummy-password")
	if err != nil {
		return nil, err
	}
	return &AuthService{
		users:           deps.Users,
		refreshTokens:   deps.RefreshTokens,
		audits:          deps.Audits,
		tokens:          deps.Tokens,
		refreshTTL:      deps.RefreshTTL,
		dummyHash:       dummy,
		now:             time.Now,
		newID:           security.NewID,
		newRefreshToken: security.NewRefreshToken,
	}, nil
}

// Register validates input and creates a normal user account.
// A duplicate email is treated as success (no audit event, no overwrite) so the
// HTTP layer can respond uniformly and avoid account enumeration.
func (s *AuthService) Register(ctx context.Context, email, password, ip, userAgent string) error {
	normalized := security.NormalizeEmail(email)
	if err := security.ValidateEmail(normalized); err != nil {
		return err
	}
	if err := security.ValidatePassword(password, normalized); err != nil {
		return err
	}
	hash, err := security.HashPassword(password)
	if err != nil {
		return err
	}
	id, err := s.newID()
	if err != nil {
		return err
	}
	user := domain.User{
		ID:           id,
		Email:        normalized,
		PasswordHash: hash,
		Role:         domain.RoleUser,
		CreatedAt:    s.now().UTC(),
	}
	if err := s.users.Create(ctx, user); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			_, _ = security.VerifyPassword(password, s.dummyHash)
			return nil
		}
		return err
	}
	s.recordAudit(ctx, domain.AuditEvent{
		ActorID:   user.ID,
		Action:    "auth.register",
		TargetID:  user.ID,
		IP:        ip,
		UserAgent: truncate(userAgent, 256),
		Metadata:  map[string]string{"role": string(user.Role)},
	})
	return nil
}

// Login verifies credentials and starts a new refresh-token session family.
func (s *AuthService) Login(ctx context.Context, email, password, ip, userAgent string) (TokenPair, error) {
	normalized := security.NormalizeEmail(email)
	user, err := s.users.GetByEmail(ctx, normalized)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			// Equalise hashing work so response timing does not reveal account existence.
			_, _ = security.VerifyPassword(password, s.dummyHash)
			return TokenPair{}, domain.ErrInvalidCredentials
		}
		return TokenPair{}, err
	}
	ok, err := security.VerifyPassword(password, user.PasswordHash)
	if err != nil {
		return TokenPair{}, domain.ErrInvalidCredentials
	}
	if !ok || user.Disabled {
		s.recordAudit(ctx, domain.AuditEvent{
			ActorID:   user.ID,
			Action:    "auth.login.failed",
			TargetID:  user.ID,
			IP:        ip,
			UserAgent: truncate(userAgent, 256),
		})
		return TokenPair{}, domain.ErrInvalidCredentials
	}
	pair, err := s.issueSession(ctx, user, ip, userAgent, "")
	if err != nil {
		return TokenPair{}, err
	}
	s.recordAudit(ctx, domain.AuditEvent{
		ActorID:   user.ID,
		Action:    "auth.login.success",
		TargetID:  user.ID,
		IP:        ip,
		UserAgent: truncate(userAgent, 256),
	})
	return pair, nil
}

// Refresh rotates a refresh token. Reuse of an already-revoked token revokes
// the entire session family and returns domain.ErrTokenReuse.
func (s *AuthService) Refresh(ctx context.Context, rawRefresh, ip, userAgent string) (TokenPair, error) {
	if rawRefresh == "" {
		return TokenPair{}, domain.ErrUnauthorized
	}
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	record, err := s.refreshTokens.GetByHash(ctx, security.HashRefreshToken(rawRefresh))
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return TokenPair{}, domain.ErrUnauthorized
		}
		return TokenPair{}, err
	}
	now := s.now().UTC()
	if record.RevokedAt != nil {
		if err := s.refreshTokens.RevokeFamily(ctx, record.FamilyID, now); err != nil {
			return TokenPair{}, err
		}
		s.recordAudit(ctx, domain.AuditEvent{
			ActorID:   record.UserID,
			Action:    "auth.refresh.reuse_detected",
			TargetID:  record.FamilyID,
			IP:        ip,
			UserAgent: truncate(userAgent, 256),
		})
		return TokenPair{}, domain.ErrTokenReuse
	}
	if !now.Before(record.ExpiresAt) {
		_ = s.refreshTokens.Revoke(ctx, record.ID, now)
		return TokenPair{}, domain.ErrUnauthorized
	}
	user, err := s.users.GetByID(ctx, record.UserID)
	if err != nil || user.Disabled {
		_ = s.refreshTokens.RevokeFamily(ctx, record.FamilyID, now)
		return TokenPair{}, domain.ErrUnauthorized
	}
	if err := s.refreshTokens.Revoke(ctx, record.ID, now); err != nil {
		return TokenPair{}, err
	}
	pair, err := s.issueSession(ctx, user, ip, userAgent, record.FamilyID)
	if err != nil {
		return TokenPair{}, err
	}
	s.recordAudit(ctx, domain.AuditEvent{
		ActorID:   user.ID,
		Action:    "auth.refresh",
		TargetID:  record.FamilyID,
		IP:        ip,
		UserAgent: truncate(userAgent, 256),
	})
	return pair, nil
}

// Logout revokes every refresh token in the token's session family.
func (s *AuthService) Logout(ctx context.Context, rawRefresh, actorID, ip, userAgent string) error {
	if rawRefresh == "" {
		return &domain.ValidationError{Field: "refresh_token", Message: "refresh_token is required"}
	}
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	record, err := s.refreshTokens.GetByHash(ctx, security.HashRefreshToken(rawRefresh))
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil // idempotent; do not reveal token validity
		}
		return err
	}
	if record.UserID != actorID {
		return domain.ErrForbidden
	}
	now := s.now().UTC()
	if err := s.refreshTokens.RevokeFamily(ctx, record.FamilyID, now); err != nil {
		return err
	}
	s.recordAudit(ctx, domain.AuditEvent{
		ActorID:   actorID,
		Action:    "auth.logout",
		TargetID:  record.FamilyID,
		IP:        ip,
		UserAgent: truncate(userAgent, 256),
	})
	return nil
}

// Authenticate validates an access token and loads the current user record.
func (s *AuthService) Authenticate(ctx context.Context, rawAccess string) (domain.User, *security.Claims, error) {
	claims, err := s.tokens.ParseAccessToken(rawAccess)
	if err != nil {
		return domain.User{}, nil, err
	}
	user, err := s.users.GetByID(ctx, claims.Subject)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domain.User{}, nil, domain.ErrUnauthorized
		}
		return domain.User{}, nil, err
	}
	if user.Disabled {
		return domain.User{}, nil, domain.ErrUnauthorized
	}
	return user, claims, nil
}

func (s *AuthService) issueSession(
	ctx context.Context,
	user domain.User,
	ip, userAgent, familyID string,
) (TokenPair, error) {
	if familyID == "" {
		id, err := s.newID()
		if err != nil {
			return TokenPair{}, err
		}
		familyID = id
	}
	rawRefresh, err := s.newRefreshToken()
	if err != nil {
		return TokenPair{}, err
	}
	recordID, err := s.newID()
	if err != nil {
		return TokenPair{}, err
	}
	now := s.now().UTC()
	record := domain.RefreshToken{
		ID:        recordID,
		UserID:    user.ID,
		FamilyID:  familyID,
		TokenHash: security.HashRefreshToken(rawRefresh),
		ExpiresAt: now.Add(s.refreshTTL),
		CreatedAt: now,
	}
	if err := s.refreshTokens.Create(ctx, record); err != nil {
		return TokenPair{}, err
	}
	access, accessExp, err := s.tokens.IssueAccessToken(user, familyID)
	if err != nil {
		return TokenPair{}, err
	}
	return TokenPair{
		AccessToken:      access,
		AccessExpiresAt:  accessExp,
		RefreshToken:     rawRefresh,
		RefreshExpiresAt: record.ExpiresAt,
	}, nil
}

func (s *AuthService) recordAudit(ctx context.Context, event domain.AuditEvent) {
	id, err := s.newID()
	if err != nil {
		return
	}
	event.ID = id
	event.CreatedAt = s.now().UTC()
	// Audit failures must not change the outcome of authentication operations.
	_ = s.audits.Append(ctx, event)
}

func truncate(value string, maxRunes int) string {
	runes := []rune(value)
	if len(runes) <= maxRunes {
		return value
	}
	return string(runes[:maxRunes])
}
