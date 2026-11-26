// Package app implements OpsHub's identity application service: multi-user
// management with QuotaGuard seat enforcement, CE RBAC authorization, RFC 6238
// TOTP 2FA with recovery codes, panel security settings (IP allowlist + custom
// entry path), and online session management.
package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	auditdomain "opshub/internal/modules/audit/domain"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	"opshub/internal/modules/identity/domain"
	platformsecret "opshub/internal/platform/secret"
)

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,31}$`)

// ApprovalRequiredError wraps a ChangeGate GateRequireApproval decision.
type ApprovalRequiredError struct {
	Decision auditdomain.GateDecision
}

func (e *ApprovalRequiredError) Error() string {
	if e.Decision.Reason != "" {
		return e.Decision.Reason
	}
	return "approval required"
}

// Config configures the identity application Service.
type Config struct {
	Issuer     string
	Authorizer domain.Authorizer
	QuotaGuard entitlementdomain.QuotaGuard
	ChangeGate auditdomain.ChangeGate
	SecretBox  *platformsecret.Box
	Now        func() time.Time
}

// Service implements all identity bounded-context use cases.
type Service struct {
	cfg      Config
	users    domain.UserRepository
	mfa      domain.MFARepository
	sessions domain.SessionRepository
	security domain.SecuritySettingsRepository
}

// NewService creates an identity Service.
func NewService(
	cfg Config,
	users domain.UserRepository,
	mfa domain.MFARepository,
	sessions domain.SessionRepository,
	security domain.SecuritySettingsRepository,
) *Service {
	if cfg.Issuer == "" {
		cfg.Issuer = "OpsHub"
	}
	if cfg.Authorizer == nil {
		cfg.Authorizer = domain.NewCEAuthorizer()
	}
	if cfg.ChangeGate == nil {
		cfg.ChangeGate = auditdomain.NoopChangeGate{}
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		cfg:      cfg,
		users:    users,
		mfa:      mfa,
		sessions: sessions,
		security: security,
	}
}

// Authorizer exposes the configured RBAC Authorizer port.
func (s *Service) Authorizer() domain.Authorizer {
	return s.cfg.Authorizer
}

// ActorForUser constructs a domain.Actor with real role and permissions.
func (s *Service) ActorForUser(u *domain.User) domain.Actor {
	if u == nil {
		return domain.Actor{}
	}
	orgID := u.OrgID
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	role := u.Role
	if role == "" {
		role = domain.RoleOwner
	}
	return domain.Actor{
		UserID:      u.ID,
		OrgID:       orgID,
		Username:    u.Username,
		Role:        role,
		Permissions: s.cfg.Authorizer.PermissionsForRole(role),
	}
}

func (s *Service) authorize(ctx context.Context, actor domain.Actor, resource, action string) error {
	return s.cfg.Authorizer.Authorize(ctx, actor, domain.Permission{
		OrgID:    actor.OrgID,
		Resource: resource,
		Action:   action,
	})
}

func (s *Service) evaluateChangeGate(ctx context.Context, actor domain.Actor, action, resourceType, resourceID, summary string, payload any) error {
	if s.cfg.ChangeGate == nil {
		return nil
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	var meta map[string]any
	if ticket := auditdomain.ApprovalTicketFromContext(ctx); ticket != "" {
		meta = map[string]any{"approval_ticket": ticket}
	}
	dec, err := s.cfg.ChangeGate.Evaluate(ctx, auditdomain.ChangeProposal{
		OrgID:         actor.OrgID,
		ActorID:       strconv.FormatInt(actor.UserID, 10),
		ActorName:     actor.Username,
		Action:        action,
		ResourceType:  resourceType,
		ResourceID:    resourceID,
		Summary:       summary,
		Payload:       raw,
		PayloadSHA256: hex.EncodeToString(sum[:]),
		Metadata:      meta,
	})
	if err != nil {
		return err
	}
	switch dec.Action {
	case auditdomain.GateRequireApproval:
		return &ApprovalRequiredError{Decision: dec}
	case auditdomain.GateDeny:
		return domain.ErrForbidden
	default:
		return nil
	}
}

// ---- Multi-User Management ----

func (s *Service) ListUsers(ctx context.Context, actor domain.Actor) ([]domain.User, error) {
	if err := s.authorize(ctx, actor, "users", "read"); err != nil {
		return nil, err
	}
	orgID := actor.OrgID
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	return s.users.ListUsers(ctx, orgID)
}

func (s *Service) CreateUser(ctx context.Context, actor domain.Actor, in domain.CreateUserInput) (*domain.User, error) {
	if err := s.authorize(ctx, actor, "users", "write"); err != nil {
		return nil, err
	}
	username := strings.TrimSpace(in.Username)
	if !usernameRe.MatchString(username) {
		return nil, domain.NewValidationError("username must be 2-32 characters matching ^[a-zA-Z0-9][a-zA-Z0-9._-]{1,31}$", map[string]any{"field": "username"})
	}
	if len(in.Password) < 8 || len(in.Password) > 72 {
		return nil, domain.NewValidationError("password must be 8-72 characters", map[string]any{"field": "password"})
	}
	role := strings.TrimSpace(in.Role)
	if role == "" {
		role = domain.RoleOperator
	}
	if !domain.IsValidRole(role) {
		return nil, domain.NewValidationError("role must be one of owner, admin, operator, viewer", map[string]any{"field": "role"})
	}
	if role == domain.RoleOwner && actor.Role != domain.RoleOwner {
		return nil, domain.ErrForbidden
	}
	status := strings.TrimSpace(in.Status)
	if status == "" {
		status = domain.StatusActive
	}
	if !domain.IsValidStatus(status) {
		return nil, domain.NewValidationError("status must be one of active, disabled, locked", map[string]any{"field": "status"})
	}

	isAdminSeat := domain.IsAdminSeatRole(role)
	var checkQuota func(used int) error
	if status == domain.StatusActive && isAdminSeat && s.cfg.QuotaGuard != nil {
		var err error
		checkQuota, err = s.cfg.QuotaGuard.PrepareAdmission(ctx, entitlementdomain.ResourceAdminSeats, 1)
		if err != nil {
			return nil, err
		}
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	orgID := in.OrgID
	if orgID == "" {
		orgID = actor.OrgID
	}
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	now := s.cfg.Now().Unix()
	u := &domain.User{
		OrgID:        orgID,
		Username:     username,
		DisplayName:  strings.TrimSpace(in.DisplayName),
		Email:        strings.TrimSpace(in.Email),
		PasswordHash: string(hash),
		Role:         role,
		Status:       status,
		IsAdminSeat:  isAdminSeat,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	return s.users.CreateUserWithQuota(ctx, u, checkQuota)
}

func (s *Service) UpdateUser(ctx context.Context, actor domain.Actor, targetID int64, in domain.UpdateUserInput) (*domain.User, error) {
	if err := s.authorize(ctx, actor, "users", "write"); err != nil {
		return nil, err
	}
	if targetID <= 0 {
		return nil, domain.ErrNotFound
	}
	if actor.OrgID == "" {
		return nil, domain.ErrForbidden
	}
	existing, err := s.users.GetUserByID(ctx, targetID)
	if err != nil {
		return nil, err
	}
	if existing.OrgID != "" && actor.OrgID != existing.OrgID {
		return nil, domain.ErrForbidden
	}

	patch := domain.UserPatch{
		UpdatedAt: s.cfg.Now().Unix(),
	}
	if in.DisplayName != nil {
		v := strings.TrimSpace(*in.DisplayName)
		patch.DisplayName = &v
	}
	if in.Email != nil {
		v := strings.TrimSpace(*in.Email)
		patch.Email = &v
	}

	nextRole := existing.Role
	if in.Role != nil {
		r := strings.TrimSpace(*in.Role)
		if !domain.IsValidRole(r) {
			return nil, domain.NewValidationError("role must be one of owner, admin, operator, viewer", map[string]any{"field": "role"})
		}
		if (r == domain.RoleOwner || existing.Role == domain.RoleOwner) && actor.Role != domain.RoleOwner {
			return nil, domain.ErrForbidden
		}
		patch.Role = &r
		isSeat := domain.IsAdminSeatRole(r)
		patch.IsAdminSeat = &isSeat
		nextRole = r
	}

	nextStatus := existing.Status
	if in.Status != nil {
		st := strings.TrimSpace(*in.Status)
		if !domain.IsValidStatus(st) {
			return nil, domain.NewValidationError("status must be one of active, disabled, locked", map[string]any{"field": "status"})
		}
		if targetID == actor.UserID && st != domain.StatusActive {
			return nil, domain.ErrSelfAction
		}
		patch.Status = &st
		nextStatus = st
	}

	if in.Password != nil {
		pw := *in.Password
		if len(pw) < 8 || len(pw) > 72 {
			return nil, domain.NewValidationError("password must be 8-72 characters", map[string]any{"field": "password"})
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if err != nil {
			return nil, err
		}
		h := string(hash)
		patch.PasswordHash = &h
		patch.RevokeSessions = true
	}

	// Only check QuotaGuard when transitioning into an active admin seat.
	// Disabling, demoting, or modifying an existing admin seat is NEVER blocked.
	wasSeat := existing.Status == domain.StatusActive && existing.IsAdminSeat
	willBeSeat := nextStatus == domain.StatusActive && domain.IsAdminSeatRole(nextRole)
	var checkQuota func(used int) error
	if !wasSeat && willBeSeat && s.cfg.QuotaGuard != nil {
		checkQuota, err = s.cfg.QuotaGuard.PrepareAdmission(ctx, entitlementdomain.ResourceAdminSeats, 1)
		if err != nil {
			return nil, err
		}
	}

	return s.users.UpdateUserWithQuota(ctx, targetID, patch, checkQuota)
}

func (s *Service) DeleteUser(ctx context.Context, actor domain.Actor, targetID int64) error {
	if err := s.authorize(ctx, actor, "users", "write"); err != nil {
		return err
	}
	if targetID <= 0 {
		return domain.ErrNotFound
	}
	if targetID == actor.UserID {
		return domain.ErrSelfAction
	}
	if actor.OrgID == "" {
		return domain.ErrForbidden
	}
	existing, err := s.users.GetUserByID(ctx, targetID)
	if err != nil {
		return err
	}
	if existing.OrgID != "" && existing.OrgID != actor.OrgID {
		return domain.ErrForbidden
	}
	if existing.Role == domain.RoleOwner && actor.Role != domain.RoleOwner {
		return domain.ErrForbidden
	}
	if err := s.evaluateChangeGate(ctx, actor, "identity.user.delete", "user", strconv.FormatInt(targetID, 10), "Delete user "+existing.Username, map[string]any{"user_id": targetID, "username": existing.Username}); err != nil {
		return err
	}
	return s.users.DeleteUser(ctx, targetID)
}

// ---- TOTP 2FA ----

func mfaSecretAAD(userID, revision int64) (string, error) {
	return platformsecret.FormatAAD("user_mfa_secrets", strconv.FormatInt(userID, 10), "secret_enc", revision)
}

func (s *Service) BeginMFASetup(ctx context.Context, userID int64) (*domain.MFASetup, error) {
	if s.cfg.SecretBox == nil {
		return nil, fmt.Errorf("identity: secret box unavailable")
	}
	u, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if u.MFAEnabled {
		return nil, domain.ErrConflict
	}

	secretStr, err := domain.GenerateTOTPSecret()
	if err != nil {
		return nil, err
	}

	var nextRev int64 = 1
	if existing, err := s.mfa.GetMFASecret(ctx, userID); err == nil && existing != nil {
		nextRev = existing.Revision + 1
	} else if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, err
	}

	aad, err := mfaSecretAAD(userID, nextRev)
	if err != nil {
		return nil, err
	}
	keyVer := s.cfg.SecretBox.CurrentKeyVersion()
	enc, err := s.cfg.SecretBox.EncryptBound(keyVer, aad, []byte(secretStr))
	if err != nil {
		return nil, err
	}

	now := s.cfg.Now().Unix()
	orgID := u.OrgID
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	if err := s.mfa.UpsertMFASecret(ctx, &domain.MFASecretRecord{
		UserID:       userID,
		OrgID:        orgID,
		Method:       "totp",
		SecretEnc:    enc,
		Revision:     nextRev,
		KeyVersion:   keyVer,
		LastUsedStep: -1,
		VerifiedAt:   0,
		CreatedAt:    now,
		UpdatedAt:    now,
	}); err != nil {
		return nil, err
	}

	return &domain.MFASetup{
		Secret:     secretStr,
		OTPAuthURI: domain.BuildOTPAuthURI(s.cfg.Issuer, u.Username, secretStr),
		Issuer:     s.cfg.Issuer,
		Account:    u.Username,
	}, nil
}

func (s *Service) VerifyMFASetup(ctx context.Context, userID int64, code string) (*domain.MFAVerifyResult, error) {
	if s.cfg.SecretBox == nil {
		return nil, fmt.Errorf("identity: secret box unavailable")
	}
	rec, err := s.mfa.GetMFASecret(ctx, userID)
	if err != nil {
		return nil, err
	}
	aad, err := mfaSecretAAD(userID, rec.Revision)
	if err != nil {
		return nil, err
	}
	secretBytes, err := s.cfg.SecretBox.DecryptBound(aad, rec.SecretEnc)
	if err != nil {
		return nil, err
	}

	now := s.cfg.Now()
	step, ok := domain.VerifyTOTPCode(string(secretBytes), code, now, rec.LastUsedStep)
	if !ok {
		return nil, domain.ErrInvalidMFACode
	}

	plainCodes, hashes, err := domain.GenerateRecoveryCodes(domain.RecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	if err := s.mfa.ActivateMFA(ctx, userID, now.Unix(), step, hashes); err != nil {
		return nil, err
	}
	return &domain.MFAVerifyResult{
		Enabled:       true,
		RecoveryCodes: plainCodes,
	}, nil
}

// VerifyLoginMFA validates either a live TOTP code (with replay protection) or
// a single-use recovery code for an MFA-enabled user.
func (s *Service) VerifyLoginMFA(ctx context.Context, userID int64, code string) error {
	clean := strings.TrimSpace(code)
	if clean == "" {
		return domain.ErrMFARequired
	}
	if s.cfg.SecretBox == nil {
		return fmt.Errorf("identity: secret box unavailable")
	}
	rec, err := s.mfa.GetMFASecret(ctx, userID)
	if err != nil {
		return err
	}
	aad, err := mfaSecretAAD(userID, rec.Revision)
	if err != nil {
		return err
	}
	secretBytes, err := s.cfg.SecretBox.DecryptBound(aad, rec.SecretEnc)
	if err != nil {
		return err
	}

	now := s.cfg.Now()
	if step, ok := domain.VerifyTOTPCode(string(secretBytes), clean, now, rec.LastUsedStep); ok {
		updated, err := s.mfa.UpdateMFALastUsedStep(ctx, userID, rec.LastUsedStep, step)
		if err != nil {
			return err
		}
		if updated {
			return nil
		}
		return domain.ErrInvalidMFACode
	}

	// Fall back to one-time recovery code.
	consumed, err := s.mfa.ConsumeRecoveryCode(ctx, userID, domain.HashRecoveryCode(clean), now.Unix())
	if err != nil {
		return err
	}
	if consumed {
		return nil
	}
	return domain.ErrInvalidMFACode
}

// DisableMFA disables 2FA after confirming the user's password and a valid
// TOTP or one-time recovery code.
func (s *Service) DisableMFA(ctx context.Context, userID int64, password, code string) error {
	u, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if !u.MFAEnabled {
		return domain.NewValidationError("two-factor authentication is not enabled", map[string]any{"field": "mfa"})
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
		return domain.ErrUnauthorized
	}
	if err := s.VerifyLoginMFA(ctx, userID, code); err != nil {
		if errors.Is(err, domain.ErrMFARequired) {
			return domain.ErrInvalidMFACode
		}
		return err
	}
	return s.mfa.DisableMFA(ctx, userID)
}

// ---- Panel Security Settings ----

func (s *Service) GetSecuritySettings(ctx context.Context, actor domain.Actor) (*domain.SecuritySettings, error) {
	if err := s.authorize(ctx, actor, "security", "read"); err != nil {
		return nil, err
	}
	orgID := actor.OrgID
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	return s.security.LoadSecuritySettings(ctx, orgID)
}

// CurrentSecuritySettings loads panel security settings for middleware enforcement.
func (s *Service) CurrentSecuritySettings(ctx context.Context) (*domain.SecuritySettings, error) {
	return s.security.LoadSecuritySettings(ctx, domain.DefaultOrgID)
}

func (s *Service) UpdateSecuritySettings(ctx context.Context, actor domain.Actor, callerIP string, in domain.UpdateSecurityInput) (*domain.SecuritySettings, error) {
	if err := s.authorize(ctx, actor, "security", "write"); err != nil {
		return nil, err
	}
	orgID := actor.OrgID
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	cur, err := s.security.LoadSecuritySettings(ctx, orgID)
	if err != nil {
		return nil, err
	}
	next := *cur

	if in.IPAllowlist != nil {
		normalized, prefixes, err := domain.NormalizeIPAllowlist(*in.IPAllowlist)
		if err != nil {
			return nil, err
		}
		if len(prefixes) > 0 {
			addr, parseErr := domain.ParseIP(callerIP)
			if parseErr != nil {
				return nil, domain.NewValidationError("cannot verify caller IP against non-empty ip_allowlist", map[string]any{
					"field":     "ip_allowlist",
					"caller_ip": callerIP,
				})
			}
			matched := false
			for _, p := range prefixes {
				if p.Contains(addr) {
					matched = true
					break
				}
			}
			if !matched {
				return nil, domain.NewValidationError(
					fmt.Sprintf("current client IP %s is not matched by ip_allowlist (anti-self-lockout guard)", addr.String()),
					map[string]any{
						"field":     "ip_allowlist",
						"caller_ip": addr.String(),
					},
				)
			}
		}
		next.IPAllowlist = normalized
	}

	if in.EntryPath != nil {
		ep, err := domain.ValidateEntryPath(*in.EntryPath)
		if err != nil {
			return nil, err
		}
		next.EntryPath = ep
	}

	if in.RequireMFA != nil {
		next.RequireMFA = *in.RequireMFA
	}

	if in.SessionTTLSeconds != nil {
		ttl := *in.SessionTTLSeconds
		if ttl < 300 || ttl > 30*86400 {
			return nil, domain.NewValidationError("session_ttl_seconds must be between 300 and 2592000", map[string]any{"field": "session_ttl_seconds"})
		}
		next.SessionTTLSeconds = ttl
	}

	if err := s.evaluateChangeGate(ctx, actor, "identity.security.update", "security_policy", orgID, "Update panel security settings", next); err != nil {
		return nil, err
	}

	return s.security.SaveSecuritySettings(ctx, orgID, &next)
}

// ---- Online Sessions Management ----

func (s *Service) CreateSession(ctx context.Context, userID int64, orgID, clientIP, userAgent string, mfaVerified bool, ttl time.Duration) (string, error) {
	token, err := s.sessions.CreateSessionWithMeta(ctx, userID, orgID, clientIP, userAgent, mfaVerified, ttl)
	if err != nil {
		return "", err
	}
	_ = s.users.RecordLogin(ctx, userID, clientIP, s.cfg.Now())
	return token, nil
}

func (s *Service) ListSessions(ctx context.Context, userID int64, currentTokenHash string) ([]domain.Session, error) {
	return s.sessions.ListUserSessions(ctx, userID, currentTokenHash)
}

func (s *Service) RevokeSession(ctx context.Context, userID int64, sessionID string) error {
	if strings.TrimSpace(sessionID) == "" {
		return domain.ErrNotFound
	}
	return s.sessions.RevokeSession(ctx, userID, sessionID)
}

func (s *Service) TouchSession(ctx context.Context, tokenHash string) {
	if tokenHash == "" {
		return
	}
	_ = s.sessions.TouchSession(ctx, tokenHash, s.cfg.Now())
}
