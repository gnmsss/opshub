// Package domain defines the core entities, value objects, errors, RBAC
// authorizer, TOTP 2FA logic, and panel security rules for OpsHub's identity
// bounded context.
package domain

import "errors"

const (
	DefaultOrgID = "default"

	RoleOwner    = "owner"
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleViewer   = "viewer"

	StatusActive   = "active"
	StatusDisabled = "disabled"
	StatusLocked   = "locked"
)

var (
	ErrNotFound       = errors.New("identity: not found")
	ErrConflict       = errors.New("identity: conflict")
	ErrForbidden      = errors.New("identity: forbidden")
	ErrUnauthorized   = errors.New("identity: unauthorized")
	ErrMFARequired    = errors.New("identity: MFA verification required")
	ErrInvalidMFACode = errors.New("identity: invalid MFA code")
	ErrValidation     = errors.New("identity: validation error")
	ErrSelfAction     = errors.New("identity: cannot disable or delete your own account")
	ErrLastOwner      = errors.New("identity: cannot remove or demote the last active owner")
)

// ValidationError carries a user-facing message and optional structured details.
type ValidationError struct {
	Message string
	Details map[string]any
}

func (e *ValidationError) Error() string { return e.Message }
func (e *ValidationError) Unwrap() error { return ErrValidation }

// NewValidationError creates a structured ValidationError.
func NewValidationError(msg string, details map[string]any) error {
	return &ValidationError{Message: msg, Details: details}
}

// IsValidRole reports whether role is one of the built-in OpsHub roles.
func IsValidRole(role string) bool {
	switch role {
	case RoleOwner, RoleAdmin, RoleOperator, RoleViewer:
		return true
	default:
		return false
	}
}

// IsAdminSeatRole reports whether a role consumes an admin seat quota slot.
// owner, admin, and operator consume admin seats; viewer does not.
func IsAdminSeatRole(role string) bool {
	switch role {
	case RoleOwner, RoleAdmin, RoleOperator:
		return true
	default:
		return false
	}
}

// RoleIDForRole returns the seeded system role ID for a built-in role name.
func RoleIDForRole(role string) string {
	switch role {
	case RoleOwner:
		return "role_owner"
	case RoleAdmin:
		return "role_admin"
	case RoleOperator:
		return "role_operator"
	case RoleViewer:
		return "role_viewer"
	default:
		return ""
	}
}

// IsValidStatus reports whether status is a valid user lifecycle state.
func IsValidStatus(status string) bool {
	switch status {
	case StatusActive, StatusDisabled, StatusLocked:
		return true
	default:
		return false
	}
}

// User represents a panel user account.
type User struct {
	ID           int64  `json:"id"`
	OrgID        string `json:"org_id"`
	Username     string `json:"username"`
	DisplayName  string `json:"display_name"`
	Email        string `json:"email"`
	PasswordHash string `json:"-"`
	Role         string `json:"role"`
	Status       string `json:"status"`
	IsAdminSeat  bool   `json:"is_admin_seat"`
	MFAEnabled   bool   `json:"mfa_enabled"`
	LastLoginAt  int64  `json:"last_login_at"`
	LastLoginIP  string `json:"last_login_ip"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

// ConsumesAdminSeat reports whether this user currently occupies an admin seat.
func (u *User) ConsumesAdminSeat() bool {
	if u == nil {
		return false
	}
	return u.Status == StatusActive && (u.IsAdminSeat || IsAdminSeatRole(u.Role))
}

// Actor identifies an authenticated caller for RBAC and audit decisions.
type Actor struct {
	UserID      int64
	OrgID       string
	Username    string
	Role        string
	Permissions []string
}

// Permission describes an authorization check target.
type Permission struct {
	OrgID    string
	GroupID  string
	HostID   string
	Resource string
	Action   string
}

// Session represents an active user login session (never exposing token_hash).
type Session struct {
	ID           string `json:"id"`
	OrgID        string `json:"org_id"`
	UserID       int64  `json:"user_id"`
	ClientIP     string `json:"client_ip"`
	UserAgent    string `json:"user_agent"`
	MFAVerified  bool   `json:"mfa_verified"`
	CreatedAt    int64  `json:"created_at"`
	LastActiveAt int64  `json:"last_active_at"`
	ExpiresAt    int64  `json:"expires_at"`
	IsCurrent    bool   `json:"is_current"`
}

// MFASecretRecord stores an encrypted TOTP secret and replay-protection state.
type MFASecretRecord struct {
	UserID       int64
	OrgID        string
	Method       string
	SecretEnc    string
	Revision     int64
	KeyVersion   int
	LastUsedStep int64
	VerifiedAt   int64
	CreatedAt    int64
	UpdatedAt    int64
}

// MFASetup is returned by POST /api/auth/mfa/setup.
type MFASetup struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
	Issuer     string `json:"issuer"`
	Account    string `json:"account"`
}

// MFAVerifyResult is returned once by POST /api/auth/mfa/verify.
type MFAVerifyResult struct {
	Enabled       bool     `json:"enabled"`
	RecoveryCodes []string `json:"recovery_codes"`
}

// SecuritySettings holds panel-wide access hardening controls.
type SecuritySettings struct {
	IPAllowlist       []string `json:"ip_allowlist"`
	EntryPath         string   `json:"entry_path"`
	RequireMFA        bool     `json:"require_mfa"`
	SessionTTLSeconds int      `json:"session_ttl_seconds"`
	Revision          int64    `json:"revision"`
	UpdatedAt         int64    `json:"updated_at"`
}

// CreateUserInput carries validated fields for creating a new user.
type CreateUserInput struct {
	OrgID       string
	Username    string
	DisplayName string
	Email       string
	Password    string
	Role        string
	Status      string
}

// UpdateUserInput carries optional patch fields for updating an existing user.
type UpdateUserInput struct {
	DisplayName *string
	Email       *string
	Role        *string
	Status      *string
	Password    *string
}

// UpdateSecurityInput carries optional updates to panel security settings.
type UpdateSecurityInput struct {
	IPAllowlist       *[]string `json:"ip_allowlist"`
	EntryPath         *string   `json:"entry_path"`
	RequireMFA        *bool     `json:"require_mfa"`
	SessionTTLSeconds *int      `json:"session_ttl_seconds"`
}
