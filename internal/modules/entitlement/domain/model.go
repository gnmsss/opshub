// Package domain defines the core domain model, value objects, Ed25519 license
// verification, and port interfaces for OpsHub's entitlement bounded context.
package domain

import (
	"errors"
	"fmt"

	"opshub/internal/platform/extension"
)

// Edition identifies the active product edition.
type Edition string

const (
	EditionCE Edition = "ce"
	EditionEE Edition = "ee"
)

// QuotaResource identifies a quota-tracked resource.
type QuotaResource string

const (
	ResourceManagedHosts QuotaResource = "managed_hosts"
	ResourceAdminSeats   QuotaResource = "admin_seats"
)

// LicenseStatus identifies the evaluated state of an installed license.
type LicenseStatus string

const (
	LicenseCommunity LicenseStatus = "community"
	LicenseActive    LicenseStatus = "active"
	LicenseGrace     LicenseStatus = "grace"
	LicenseExpired   LicenseStatus = "expired"
	LicenseInvalid   LicenseStatus = "invalid"
)

const (
	DefaultCEHostLimit = 3
	DefaultCESeatLimit = 1
	DefaultGraceDays   = 14
	Unlimited          = -1
)

var (
	ErrQuotaExceeded  = errors.New("entitlement: quota exceeded")
	ErrInvalidLicense = errors.New("entitlement: invalid license")
	ErrLicenseExpired = errors.New("entitlement: license expired")
)

// QuotaExceededError is returned by QuotaGuard when an incremental action would
// exceed the active edition's resource limit.
type QuotaExceededError struct {
	Resource QuotaResource
	Used     int
	Limit    int
	Edition  Edition
	Message  string
}

func (e *QuotaExceededError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("quota exceeded for %s (%d/%d in %s)", e.Resource, e.Used, e.Limit, e.Edition)
}

func (e *QuotaExceededError) Is(target error) bool {
	return target == ErrQuotaExceeded
}

// QuotaMetric is the frozen API representation of a single resource quota.
type QuotaMetric struct {
	Used        int  `json:"used"`
	Limit       int  `json:"limit"`
	SoftLimited bool `json:"soft_limited"`
	Exceeded    bool `json:"exceeded"`
	CanAdd      bool `json:"can_add"`
}

// NewQuotaMetric computes exceeded and can_add according to frozen CE/EE rules:
// limit < 0 means unlimited; exceeded = limit >= 0 && used > limit;
// can_add = limit < 0 || used < limit.
func NewQuotaMetric(used, limit int, softLimited bool) QuotaMetric {
	if used < 0 {
		used = 0
	}
	return QuotaMetric{
		Used:        used,
		Limit:       limit,
		SoftLimited: softLimited,
		Exceeded:    limit >= 0 && used > limit,
		CanAdd:      limit < 0 || used < limit,
	}
}

// QuotasSnapshot holds all tracked quota metrics.
type QuotasSnapshot struct {
	ManagedHosts QuotaMetric `json:"managed_hosts"`
	AdminSeats   QuotaMetric `json:"admin_seats"`
}

// FeaturesSnapshot exposes all 16 EE feature gates driven by GET /api/system/capabilities.
type FeaturesSnapshot struct {
	RBACAdvanced       bool `json:"rbac_advanced"`
	OrgIsolation       bool `json:"org_isolation"`
	ApprovalGate       bool `json:"approval_gate"`
	TerminalRecord     bool `json:"terminal_record"`
	WAFTamper          bool `json:"waf_tamper"`
	SSO                bool `json:"sso"`
	SIEM               bool `json:"siem"`
	HACluster          bool `json:"ha_cluster"`
	WhiteLabel         bool `json:"white_label"`
	BatchOrchestration bool `json:"batch_orchestration"`
	SecurityBaseline   bool `json:"security_baseline"`
	CertFleetSync      bool `json:"cert_fleet_sync"`
	OncallSLA          bool `json:"oncall_sla"`
	PrivateAppStore    bool `json:"private_app_store"`
	ObservabilityPro   bool `json:"observability_pro"`
	BackupDR           bool `json:"backup_dr"`
}

// Has reports whether the named feature flag is enabled.
func (f FeaturesSnapshot) Has(name string) bool {
	switch name {
	case "rbac_advanced":
		return f.RBACAdvanced
	case "org_isolation":
		return f.OrgIsolation
	case "approval_gate":
		return f.ApprovalGate
	case "terminal_record":
		return f.TerminalRecord
	case "waf_tamper":
		return f.WAFTamper
	case "sso":
		return f.SSO
	case "siem":
		return f.SIEM
	case "ha_cluster":
		return f.HACluster
	case "white_label":
		return f.WhiteLabel
	case "batch_orchestration":
		return f.BatchOrchestration
	case "security_baseline":
		return f.SecurityBaseline
	case "cert_fleet_sync":
		return f.CertFleetSync
	case "oncall_sla":
		return f.OncallSLA
	case "private_app_store":
		return f.PrivateAppStore
	case "observability_pro":
		return f.ObservabilityPro
	case "backup_dr":
		return f.BackupDR
	default:
		return false
	}
}

// FeaturesFromNames converts a list of feature identifiers (or "*" wildcard) into FeaturesSnapshot.
func FeaturesFromNames(names []string) FeaturesSnapshot {
	var f FeaturesSnapshot
	for _, name := range names {
		switch name {
		case "*":
			return FeaturesSnapshot{
				RBACAdvanced:       true,
				OrgIsolation:       true,
				ApprovalGate:       true,
				TerminalRecord:     true,
				WAFTamper:          true,
				SSO:                true,
				SIEM:               true,
				HACluster:          true,
				WhiteLabel:         true,
				BatchOrchestration: true,
				SecurityBaseline:   true,
				CertFleetSync:      true,
				OncallSLA:          true,
				PrivateAppStore:    true,
				ObservabilityPro:   true,
				BackupDR:           true,
			}
		case "rbac_advanced":
			f.RBACAdvanced = true
		case "org_isolation":
			f.OrgIsolation = true
		case "approval_gate":
			f.ApprovalGate = true
		case "terminal_record":
			f.TerminalRecord = true
		case "waf_tamper":
			f.WAFTamper = true
		case "sso":
			f.SSO = true
		case "siem":
			f.SIEM = true
		case "ha_cluster":
			f.HACluster = true
		case "white_label":
			f.WhiteLabel = true
		case "batch_orchestration":
			f.BatchOrchestration = true
		case "security_baseline":
			f.SecurityBaseline = true
		case "cert_fleet_sync":
			f.CertFleetSync = true
		case "oncall_sla":
			f.OncallSLA = true
		case "private_app_store":
			f.PrivateAppStore = true
		case "observability_pro":
			f.ObservabilityPro = true
		case "backup_dr":
			f.BackupDR = true
		}
	}
	return f
}

// LicenseInfo summarizes license metadata in CapabilitiesSnapshot.
type LicenseInfo struct {
	Status        LicenseStatus `json:"status"`
	LicensedTo    *string       `json:"licensed_to"`
	IssuedAt      *string       `json:"issued_at"`
	ExpiresAt     *string       `json:"expires_at"`
	GraceUntil    *string       `json:"grace_until"`
	DaysRemaining *int          `json:"days_remaining"`
	MaxOrgs       *int          `json:"max_orgs,omitempty"`
	ClusterNodes  *int          `json:"cluster_nodes,omitempty"`
}

// ActorSnapshot summarizes the authenticated caller's org, role, and permissions.
type ActorSnapshot struct {
	OrgID       string   `json:"org_id,omitempty"`
	Role        string   `json:"role"`
	Permissions []string `json:"permissions"`
}

// UISnapshot provides capability-driven UI defaults, optional EE white-label branding,
// and license-filtered extension nav items.
type UISnapshot struct {
	DefaultTheme  string              `json:"default_theme"`
	BrandName     string              `json:"brand_name"`
	LogoSVG       string              `json:"logo_svg,omitempty"`
	LoginTitle    string              `json:"login_title,omitempty"`
	LoginFooter   string              `json:"login_footer,omitempty"`
	FaviconURL    string              `json:"favicon_url,omitempty"`
	CustomCSS     string              `json:"custom_css,omitempty"`
	HideBadge     bool                `json:"hide_badge,omitempty"`
	ExtraNavItems []extension.NavItem `json:"extra_nav_items"`
}

// CapabilitiesSnapshot is the frozen contract for GET /api/system/capabilities.
type CapabilitiesSnapshot struct {
	BuildEdition Edition          `json:"build_edition"`
	Edition      Edition          `json:"edition"`
	Version      string           `json:"version"`
	OrgID        string           `json:"org_id"`
	Quotas       QuotasSnapshot   `json:"quotas"`
	Features     FeaturesSnapshot `json:"features"`
	License      LicenseInfo      `json:"license"`
	Actor        ActorSnapshot    `json:"actor"`
	UI           UISnapshot       `json:"ui"`
}

// PublicBootstrap is the frozen contract for unauthenticated GET /api/public/bootstrap.
// It intentionally excludes host counts, seat counts, and license metadata.
type PublicBootstrap struct {
	BuildEdition          Edition                      `json:"build_edition"`
	BrandName             string                       `json:"brand_name"`
	Edition               Edition                      `json:"edition"`
	DefaultTheme          string                       `json:"default_theme"`
	AuthProviders         []string                     `json:"auth_providers"`
	ExternalAuthProviders []extension.AuthProviderInfo `json:"external_auth_providers,omitempty"`
	SetupRequired         bool                         `json:"setup_required"`
	SupportedDBDrivers    []string                     `json:"supported_db_drivers"`
	LogoSVG               string                       `json:"logo_svg,omitempty"`
	LoginTitle            string                       `json:"login_title,omitempty"`
	LoginFooter           string                       `json:"login_footer,omitempty"`
	FaviconURL            string                       `json:"favicon_url,omitempty"`
	CustomCSS             string                       `json:"custom_css,omitempty"`
	HideBadge             bool                         `json:"hide_badge,omitempty"`
}
