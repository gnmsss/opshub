package domain

import (
	"context"
	"time"
)

// EntitlementChecker exposes capability snapshots and feature flag evaluation.
type EntitlementChecker interface {
	Bootstrap(ctx context.Context) (*PublicBootstrap, error)
	Capabilities(ctx context.Context, actor ActorSnapshot) (*CapabilitiesSnapshot, error)
	HasFeature(ctx context.Context, feature string) (bool, error)
}

// QuotaGuard enforces incremental-only quota checks on host and admin-seat expansion.
// Existing operational reads/mutations/deletes must NEVER call QuotaGuard.
type QuotaGuard interface {
	CheckCanAdd(ctx context.Context, resource QuotaResource) error
	CheckCanAddN(ctx context.Context, resource QuotaResource, delta int) error
	// PrepareAdmission resolves the active edition and limit before a write
	// transaction opens and returns a pure DB-free predicate evaluated against
	// the in-transaction usage count to prevent cross-entry TOCTOU races.
	PrepareAdmission(ctx context.Context, resource QuotaResource, delta int) (func(used int) error, error)
}

// LicenseVerifier validates cryptographic signatures and lifecycle status of license tokens.
type LicenseVerifier interface {
	Verify(token string, now time.Time) (*VerifiedLicense, error)
}

// UsageCounter queries live active host and admin seat counts from persistent storage.
type UsageCounter interface {
	CountManagedHosts(ctx context.Context) (int, error)
	CountAdminSeats(ctx context.Context) (int, error)
}

// LicenseRepository persists the active signed license token.
type LicenseRepository interface {
	LoadLicenseToken(ctx context.Context) (string, error)
	SaveLicenseToken(ctx context.Context, token string) error
	DeleteLicenseToken(ctx context.Context) error
}

// UISettingsProvider optionally supplies dynamic UI branding settings
// (panel_name and default_theme) persisted via /api/system/settings.
type UISettingsProvider interface {
	LoadUISettings(ctx context.Context) (panelName, defaultTheme string, err error)
}
