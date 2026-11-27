// Package app implements the entitlement application service: capability
// snapshots, public bootstrap metadata, license installation/removal, and
// incremental-only QuotaGuard checks.
package app

import (
	"context"
	"fmt"
	"time"

	"opshub/internal/common/version"
	"opshub/internal/modules/entitlement/domain"
	"opshub/internal/platform/extension"
)

// Config configures the entitlement application service.
type Config struct {
	// BuildEdition is injected by the composition root; it never grants features.
	BuildEdition string
	Version      string
	OrgID        string
	BrandName    string
	DefaultTheme string
	Now          func() time.Time
	Extensions   *extension.Registry
	UISettings   domain.UISettingsProvider
}

// Service implements domain.EntitlementChecker and domain.QuotaGuard.
type Service struct {
	cfg      Config
	verifier domain.LicenseVerifier
	usage    domain.UsageCounter
	repo     domain.LicenseRepository
}

// NewService creates an entitlement Service with safe CE defaults.
func NewService(cfg Config, verifier domain.LicenseVerifier, usage domain.UsageCounter, repo domain.LicenseRepository) *Service {
	if cfg.BuildEdition != "ee" {
		cfg.BuildEdition = "ce"
	}
	if cfg.Version == "" {
		cfg.Version = version.Version
	}
	if cfg.OrgID == "" {
		cfg.OrgID = "default"
	}
	if cfg.BrandName == "" {
		cfg.BrandName = "OpsHub"
	}
	if cfg.DefaultTheme == "" {
		cfg.DefaultTheme = "dark"
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if verifier == nil {
		verifier = domain.NewEd25519LicenseVerifier(nil)
	}
	if cfg.UISettings == nil && repo != nil {
		if provider, ok := repo.(domain.UISettingsProvider); ok {
			cfg.UISettings = provider
		}
	}
	return &Service{
		cfg:      cfg,
		verifier: verifier,
		usage:    usage,
		repo:     repo,
	}
}

func (s *Service) resolveUISettings(ctx context.Context) (string, string) {
	brand := s.cfg.BrandName
	theme := s.cfg.DefaultTheme
	if s.cfg.UISettings != nil {
		if p, t, err := s.cfg.UISettings.LoadUISettings(ctx); err == nil {
			if p != "" {
				brand = p
			}
			if t != "" {
				theme = t
			}
		}
	}
	return brand, theme
}

type evaluatedEntitlement struct {
	edition     domain.Edition
	hostLimit   int
	seatLimit   int
	hostSoftLim bool
	seatSoftLim bool
	features    domain.FeaturesSnapshot
	license     domain.LicenseInfo
}

func (s *Service) evaluateLicense(ctx context.Context) (evaluatedEntitlement, error) {
	ev := evaluatedEntitlement{
		edition:     domain.EditionCE,
		hostLimit:   domain.DefaultCEHostLimit,
		seatLimit:   domain.DefaultCESeatLimit,
		hostSoftLim: true,
		seatSoftLim: true,
		license: domain.LicenseInfo{
			Status: domain.LicenseCommunity,
		},
	}
	if s.repo == nil {
		return ev, nil
	}
	token, err := s.repo.LoadLicenseToken(ctx)
	if err != nil {
		return ev, err
	}
	if token == "" {
		return ev, nil
	}
	verified, err := s.verifier.Verify(token, s.cfg.Now())
	if err != nil {
		ev.license.Status = domain.LicenseInvalid
		return ev, nil
	}

	licensedTo := verified.Payload.LicensedTo
	issuedAt := verified.IssuedAt.Format(time.RFC3339)
	expiresAt := verified.ExpiresAt.Format(time.RFC3339)
	graceUntil := verified.GraceUntil.Format(time.RFC3339)
	days := verified.DaysRemaining

	ev.license = domain.LicenseInfo{
		Status:        verified.Status,
		LicensedTo:    &licensedTo,
		IssuedAt:      &issuedAt,
		ExpiresAt:     &expiresAt,
		GraceUntil:    &graceUntil,
		DaysRemaining: &days,
		MaxOrgs:       verified.Payload.MaxOrgs,
		ClusterNodes:  verified.Payload.ClusterNodes,
	}

	// Expired licenses gracefully fall back to CE soft limits without locking
	// any existing hosts, seats, or operations.
	if (verified.Status == domain.LicenseActive || verified.Status == domain.LicenseGrace) &&
		verified.Payload.Edition == domain.EditionEE {
		ev.edition = domain.EditionEE
		ev.hostLimit = verified.Payload.MaxHosts
		ev.seatLimit = verified.Payload.MaxSeats
		ev.hostSoftLim = ev.hostLimit >= 0
		ev.seatSoftLim = ev.seatLimit >= 0
		ev.features = domain.FeaturesFromNames(verified.Payload.Features)
	}

	return ev, nil
}

// SetExtensions attaches or updates the extension.Registry used for
// feature-filtered UI navigation items and EE white-label branding.
func (s *Service) SetExtensions(reg *extension.Registry) {
	if s == nil {
		return
	}
	s.cfg.Extensions = reg
}

func (s *Service) resolveWhiteLabel(ctx context.Context, features domain.FeaturesSnapshot) *extension.WhiteLabelConfig {
	if !features.WhiteLabel || s.cfg.Extensions == nil {
		return nil
	}
	p := s.cfg.Extensions.WhiteLabelProvider()
	if p == nil {
		return nil
	}
	wl, err := p.GetWhiteLabel(ctx)
	if err != nil {
		return nil
	}
	return wl
}

// Bootstrap returns unauthenticated public startup info with NO host counts or license metadata.
func (s *Service) Bootstrap(ctx context.Context) (*domain.PublicBootstrap, error) {
	ev, err := s.evaluateLicense(ctx)
	if err != nil {
		return nil, err
	}
	providers := []string{"local"}
	var extProviders []extension.AuthProviderInfo
	if ev.features.SSO {
		providers = append(providers, "sso")
		if s.cfg.Extensions != nil {
			for _, ap := range s.cfg.Extensions.AuthProviders() {
				if list, perr := ap.ListPublicProviders(ctx, s.cfg.OrgID); perr == nil && len(list) > 0 {
					extProviders = append(extProviders, list...)
				}
			}
		}
	}
	brandName, defaultTheme := s.resolveUISettings(ctx)
	out := &domain.PublicBootstrap{
		BuildEdition:          domain.Edition(s.cfg.BuildEdition),
		BrandName:             brandName,
		Edition:               ev.edition,
		DefaultTheme:          defaultTheme,
		AuthProviders:         providers,
		ExternalAuthProviders: extProviders,
		SetupRequired:         false,
		SupportedDBDrivers:    []string{"sqlite", "postgres"},
	}
	if wl := s.resolveWhiteLabel(ctx, ev.features); wl != nil {
		if wl.BrandName != "" {
			out.BrandName = wl.BrandName
		}
		out.LogoSVG = wl.LogoSVG
		out.LoginTitle = wl.LoginTitle
		out.LoginFooter = wl.LoginFooter
		out.FaviconURL = wl.FaviconURL
		out.CustomCSS = wl.CustomCSS
		out.HideBadge = wl.HideBadge
	}
	return out, nil
}

// Capabilities builds the live CapabilitiesSnapshot for GET /api/system/capabilities.
func (s *Service) Capabilities(ctx context.Context, actor domain.ActorSnapshot) (*domain.CapabilitiesSnapshot, error) {
	ev, err := s.evaluateLicense(ctx)
	if err != nil {
		return nil, err
	}

	var hostsUsed, seatsUsed int
	if s.usage != nil {
		hostsUsed, err = s.usage.CountManagedHosts(ctx)
		if err != nil {
			return nil, err
		}
		seatsUsed, err = s.usage.CountAdminSeats(ctx)
		if err != nil {
			return nil, err
		}
	}

	// Never fail-open: preserve empty permissions as [] rather than escalating to owner/["*"].
	if actor.Permissions == nil {
		actor.Permissions = []string{}
	}

	extraNav := []extension.NavItem{}
	if s.cfg.Extensions != nil {
		extraNav = s.cfg.Extensions.NavItems(ev.features.Has)
	}

	brandName, defaultTheme := s.resolveUISettings(ctx)
	uiSnap := domain.UISnapshot{
		DefaultTheme:  defaultTheme,
		BrandName:     brandName,
		ExtraNavItems: extraNav,
	}
	if wl := s.resolveWhiteLabel(ctx, ev.features); wl != nil {
		if wl.BrandName != "" {
			uiSnap.BrandName = wl.BrandName
		}
		uiSnap.LogoSVG = wl.LogoSVG
		uiSnap.LoginTitle = wl.LoginTitle
		uiSnap.LoginFooter = wl.LoginFooter
		uiSnap.FaviconURL = wl.FaviconURL
		uiSnap.CustomCSS = wl.CustomCSS
		uiSnap.HideBadge = wl.HideBadge
	}

	orgID := actor.OrgID
	if orgID == "" {
		orgID = s.cfg.OrgID
	}

	return &domain.CapabilitiesSnapshot{
		BuildEdition: domain.Edition(s.cfg.BuildEdition),
		Edition:      ev.edition,
		Version:      s.cfg.Version,
		OrgID:        orgID,
		Quotas: domain.QuotasSnapshot{
			ManagedHosts: domain.NewQuotaMetric(hostsUsed, ev.hostLimit, ev.hostSoftLim),
			AdminSeats:   domain.NewQuotaMetric(seatsUsed, ev.seatLimit, ev.seatSoftLim),
		},
		Features: ev.features,
		License:  ev.license,
		Actor:    actor,
		UI:       uiSnap,
	}, nil
}

// HasFeature reports whether the named EE feature is currently active.
func (s *Service) HasFeature(ctx context.Context, feature string) (bool, error) {
	ev, err := s.evaluateLicense(ctx)
	if err != nil {
		return false, err
	}
	return ev.features.Has(feature), nil
}

// PrepareAdmission resolves the active edition and quota limit before a write
// transaction opens and returns a pure DB-free predicate checking used+delta.
func (s *Service) PrepareAdmission(ctx context.Context, resource domain.QuotaResource, delta int) (func(used int) error, error) {
	if delta <= 0 {
		return func(int) error { return nil }, nil
	}
	ev, err := s.evaluateLicense(ctx)
	if err != nil {
		return nil, err
	}
	var limit int
	switch resource {
	case domain.ResourceManagedHosts:
		limit = ev.hostLimit
	case domain.ResourceAdminSeats:
		limit = ev.seatLimit
	default:
		return func(int) error { return nil }, nil
	}
	edition := ev.edition
	return func(used int) error {
		if limit >= 0 && used+delta > limit {
			return &domain.QuotaExceededError{
				Resource: resource,
				Used:     used,
				Limit:    limit,
				Edition:  edition,
				Message:  quotaExceededMessage(resource, used, limit, edition),
			}
		}
		return nil
	}, nil
}

// CheckCanAdd enforces incremental-only quota checks for adding 1 unit of resource.
func (s *Service) CheckCanAdd(ctx context.Context, resource domain.QuotaResource) error {
	return s.CheckCanAddN(ctx, resource, 1)
}

// CheckCanAddN enforces incremental-only quota checks for adding delta units of resource.
func (s *Service) CheckCanAddN(ctx context.Context, resource domain.QuotaResource, delta int) error {
	if delta <= 0 {
		return nil
	}
	check, err := s.PrepareAdmission(ctx, resource, delta)
	if err != nil {
		return err
	}
	var used int
	if s.usage != nil {
		switch resource {
		case domain.ResourceManagedHosts:
			used, err = s.usage.CountManagedHosts(ctx)
		case domain.ResourceAdminSeats:
			used, err = s.usage.CountAdminSeats(ctx)
		}
		if err != nil {
			return err
		}
	}
	return check(used)
}

// InstallLicense verifies a signed Ed25519 license token, rejects invalid or
// already-expired licenses (protecting any currently installed valid EE license),
// persists it, and returns the updated CapabilitiesSnapshot.
func (s *Service) InstallLicense(ctx context.Context, token string, actor domain.ActorSnapshot) (*domain.CapabilitiesSnapshot, error) {
	verified, err := s.verifier.Verify(token, s.cfg.Now())
	if err != nil {
		return nil, domain.ErrInvalidLicense
	}
	if verified.Status == domain.LicenseExpired {
		return nil, domain.ErrLicenseExpired
	}
	if s.repo == nil {
		return nil, fmt.Errorf("entitlement: license repository unavailable")
	}
	if err := s.repo.SaveLicenseToken(ctx, token); err != nil {
		return nil, err
	}
	return s.Capabilities(ctx, actor)
}

// RemoveLicense clears any installed license token, reverting cleanly to CE community
// mode without locking out existing hosts or operations.
func (s *Service) RemoveLicense(ctx context.Context, actor domain.ActorSnapshot) (*domain.CapabilitiesSnapshot, error) {
	if s.repo == nil {
		return nil, fmt.Errorf("entitlement: license repository unavailable")
	}
	if err := s.repo.DeleteLicenseToken(ctx); err != nil {
		return nil, err
	}
	return s.Capabilities(ctx, actor)
}

func quotaExceededMessage(resource domain.QuotaResource, used, limit int, edition domain.Edition) string {
	switch resource {
	case domain.ResourceManagedHosts:
		if edition == domain.EditionCE {
			return fmt.Sprintf("OpsHub 社区版最多免费管理 %d 台主机（当前已用 %d/%d），请导入企业版 License 或移除多余主机后再接入新节点", limit, used, limit)
		}
		return fmt.Sprintf("当前授权最多管理 %d 台主机（当前已用 %d/%d），请升级 License 后再接入新节点", limit, used, limit)
	case domain.ResourceAdminSeats:
		if edition == domain.EditionCE {
			return fmt.Sprintf("OpsHub 社区版为单人版，仅包含 %d 个管理席位（当前已用 %d/%d），请导入企业版 License 解锁多人协作", limit, used, limit)
		}
		return fmt.Sprintf("当前授权最多包含 %d 个管理席位（当前已用 %d/%d），请升级 License 后再新增管理员", limit, used, limit)
	default:
		return fmt.Sprintf("quota exceeded for %s (%d/%d)", resource, used, limit)
	}
}
