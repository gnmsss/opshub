package domain

import (
	"context"
	"time"
)

// Authorizer is the frozen RBAC authorization port for OpsHub 1.0.
type Authorizer interface {
	Authorize(ctx context.Context, actor Actor, perm Permission) error
	PermissionsForRole(role string) []string
}

// UserRepository persists users and their role bindings.
type UserRepository interface {
	ListUsers(ctx context.Context, orgID string) ([]User, error)
	GetUserByID(ctx context.Context, id int64) (*User, error)
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	CountActiveAdminSeats(ctx context.Context, orgID string) (int, error)
	CountActiveOwners(ctx context.Context, orgID string) (int, error)
	CreateUserWithQuota(ctx context.Context, u *User, checkQuota func(used int) error) (*User, error)
	UpdateUserWithQuota(ctx context.Context, id int64, patch UserPatch, checkQuota func(used int) error) (*User, error)
	DeleteUser(ctx context.Context, id int64) error
	RecordLogin(ctx context.Context, userID int64, ip string, at time.Time) error
}

// UserPatch represents concrete persistence changes applied inside a transaction.
type UserPatch struct {
	DisplayName     *string
	Email           *string
	Role            *string
	Status          *string
	IsAdminSeat     *bool
	PasswordHash    *string
	RevokeSessions  bool
	NeedsSeatQuota  bool
	UpdatedAt       int64
}

// MFARepository persists TOTP secrets and hashed one-time recovery codes.
type MFARepository interface {
	GetMFASecret(ctx context.Context, userID int64) (*MFASecretRecord, error)
	UpsertMFASecret(ctx context.Context, rec *MFASecretRecord) error
	ActivateMFA(ctx context.Context, userID int64, verifiedAt int64, lastUsedStep int64, recoveryCodeHashes []string) error
	UpdateMFALastUsedStep(ctx context.Context, userID int64, prevStep, newStep int64) (bool, error)
	ConsumeRecoveryCode(ctx context.Context, userID int64, codeHash string, usedAt int64) (bool, error)
	DisableMFA(ctx context.Context, userID int64) error
}

// SessionRepository manages user login sessions.
type SessionRepository interface {
	CreateSessionWithMeta(ctx context.Context, userID int64, orgID, clientIP, userAgent string, mfaVerified bool, ttl time.Duration) (string, error)
	ListUserSessions(ctx context.Context, userID int64, currentTokenHash string) ([]Session, error)
	RevokeSession(ctx context.Context, userID int64, sessionID string) error
	TouchSession(ctx context.Context, tokenHash string, at time.Time) error
}

// SecuritySettingsRepository persists panel security policy settings in system_settings.
type SecuritySettingsRepository interface {
	LoadSecuritySettings(ctx context.Context, orgID string) (*SecuritySettings, error)
	SaveSecuritySettings(ctx context.Context, orgID string, settings *SecuritySettings) (*SecuritySettings, error)
}
