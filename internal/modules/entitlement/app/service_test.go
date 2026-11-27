package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"opshub/internal/modules/entitlement/domain"
	"opshub/internal/platform/extension"
)

type memRepo struct {
	token string
}

func TestInjectedBuildEditionNeverGrantsEntitlement(t *testing.T) {
	for _, build := range []string{"", "ce", "ee", "unknown"} {
		svc := NewService(Config{BuildEdition: build}, nil, &memUsage{}, &memRepo{})
		snap, err := svc.Capabilities(t.Context(), domain.ActorSnapshot{})
		want := "ce"
		if build == "ee" {
			want = "ee"
		}
		if err != nil || string(snap.BuildEdition) != want || snap.Edition != domain.EditionCE || snap.Features.SSO || snap.License.Status != domain.LicenseCommunity || snap.Quotas.ManagedHosts.Limit != 3 {
			t.Fatal(build, snap, err)
		}
		boot, err := svc.Bootstrap(t.Context())
		if err != nil || string(boot.BuildEdition) != want || boot.Edition != domain.EditionCE {
			t.Fatal(boot, err)
		}
	}
}

func (m *memRepo) LoadLicenseToken(context.Context) (string, error)   { return m.token, nil }
func (m *memRepo) SaveLicenseToken(_ context.Context, t string) error { m.token = t; return nil }
func (m *memRepo) DeleteLicenseToken(context.Context) error           { m.token = ""; return nil }

type memUsage struct {
	hosts int
	seats int
}

func (m *memUsage) CountManagedHosts(context.Context) (int, error) { return m.hosts, nil }
func (m *memUsage) CountAdminSeats(context.Context) (int, error)   { return m.seats, nil }

func TestServiceCommunityActiveGraceExpiredAndInvalid(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(5 * 24 * time.Hour)

	repo := &memRepo{}
	usage := &memUsage{hosts: 2, seats: 1}
	reg := extension.NewRegistry()
	svc := NewService(
		Config{Version: "1.0.0-test", Now: func() time.Time { return now }, Extensions: reg},
		domain.NewEd25519LicenseVerifier(pub),
		usage,
		repo,
	)

	// 0. Capabilities must NEVER fail-open when actor permissions are empty
	emptySnap, err := svc.Capabilities(context.Background(), domain.ActorSnapshot{})
	if err != nil {
		t.Fatalf("Capabilities empty actor: %v", err)
	}
	if emptySnap.Actor.Role != "" || emptySnap.Actor.Permissions == nil || len(emptySnap.Actor.Permissions) != 0 {
		t.Fatalf("expected fail-closed empty actor, got %+v", emptySnap.Actor)
	}

	// 1. Community defaults
	snap, err := svc.Capabilities(context.Background(), domain.ActorSnapshot{Role: "owner", Permissions: []string{"*"}})
	if err != nil {
		t.Fatalf("Capabilities community: %v", err)
	}
	if string(snap.BuildEdition) != "ce" || snap.Edition != domain.EditionCE || snap.License.Status != domain.LicenseCommunity {
		t.Fatalf("expected CE community, got %+v", snap)
	}
	if snap.Quotas.ManagedHosts.Used != 2 || snap.Quotas.ManagedHosts.Limit != 3 || !snap.Quotas.ManagedHosts.CanAdd || snap.Quotas.ManagedHosts.Exceeded {
		t.Fatalf("unexpected host quota: %+v", snap.Quotas.ManagedHosts)
	}
	if snap.Quotas.AdminSeats.Used != 1 || snap.Quotas.AdminSeats.Limit != 1 || snap.Quotas.AdminSeats.CanAdd || snap.Quotas.AdminSeats.Exceeded {
		t.Fatalf("unexpected seat quota: %+v", snap.Quotas.AdminSeats)
	}
	if err := svc.CheckCanAdd(context.Background(), domain.ResourceAdminSeats); !errors.Is(err, domain.ErrQuotaExceeded) {
		t.Fatalf("expected admin seat quota exceeded, got %v", err)
	}

	// 2. Active EE license
	communityBoot, err := svc.Bootstrap(context.Background())
	if err != nil || communityBoot.Edition != domain.EditionCE || string(communityBoot.BuildEdition) != "ce" {
		t.Fatalf("community bootstrap: %+v %v", communityBoot, err)
	}
	eeToken, err := domain.SignLicense(domain.LicensePayload{
		Version:    1,
		LicensedTo: "OpsHub Enterprise",
		Edition:    domain.EditionEE,
		MaxHosts:   domain.Unlimited,
		MaxSeats:   domain.Unlimited,
		Features:   []string{"rbac_advanced", "approval_gate", "sso"},
		IssuedAt:   base.Format(time.RFC3339),
		ExpiresAt:  base.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		GraceDays:  domain.IntPtr(14),
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	snap, err = svc.InstallLicense(context.Background(), eeToken, domain.ActorSnapshot{Role: "owner", Permissions: []string{"*"}})
	if err != nil {
		t.Fatalf("InstallLicense: %v", err)
	}
	if string(snap.BuildEdition) != "ce" || snap.Edition != domain.EditionEE || snap.License.Status != domain.LicenseActive || !snap.Features.SSO || !snap.Features.ApprovalGate {
		t.Fatalf("expected active EE, got %+v", snap)
	}
	if snap.Quotas.ManagedHosts.Limit != -1 || snap.Quotas.ManagedHosts.SoftLimited || !snap.Quotas.ManagedHosts.CanAdd {
		t.Fatalf("expected unlimited EE host quota, got %+v", snap.Quotas.ManagedHosts)
	}
	boot, err := svc.Bootstrap(context.Background())
	if err != nil || string(boot.BuildEdition) != "ce" || boot.Edition != domain.EditionEE || len(boot.AuthProviders) != 2 {
		t.Fatalf("unexpected EE bootstrap: %+v err=%v", boot, err)
	}

	// Invalid install must NOT overwrite active EE token
	if _, err := svc.InstallLicense(context.Background(), "bad-token", domain.ActorSnapshot{}); !errors.Is(err, domain.ErrInvalidLicense) {
		t.Fatalf("expected ErrInvalidLicense, got %v", err)
	}
	if repo.token != eeToken {
		t.Fatalf("invalid license overwrote existing stored token")
	}

	// Already-expired signed license install MUST be rejected and NOT overwrite active EE token
	expiredToken, err := domain.SignLicense(domain.LicensePayload{
		Version:    1,
		LicensedTo: "Old Expired Org",
		Edition:    domain.EditionEE,
		MaxHosts:   domain.Unlimited,
		MaxSeats:   domain.Unlimited,
		Features:   []string{"*"},
		IssuedAt:   base.Add(-60 * 24 * time.Hour).Format(time.RFC3339),
		ExpiresAt:  base.Add(-30 * 24 * time.Hour).Format(time.RFC3339),
		GraceDays:  domain.IntPtr(14),
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InstallLicense(context.Background(), expiredToken, domain.ActorSnapshot{}); !errors.Is(err, domain.ErrLicenseExpired) {
		t.Fatalf("expected ErrLicenseExpired when installing expired license, got %v", err)
	}
	if repo.token != eeToken {
		t.Fatalf("expired license overwrote active EE license")
	}

	// 3. Grace window retains EE
	now = base.Add(35 * 24 * time.Hour)
	snap, err = svc.Capabilities(context.Background(), domain.ActorSnapshot{})
	if err != nil || snap.Edition != domain.EditionEE || snap.License.Status != domain.LicenseGrace {
		t.Fatalf("expected EE grace, got %+v err=%v", snap, err)
	}

	// 4. Expired falls back to CE soft limits (with over-quota hosts=5)
	usage.hosts = 5
	now = base.Add(50 * 24 * time.Hour)
	snap, err = svc.Capabilities(context.Background(), domain.ActorSnapshot{})
	if err != nil {
		t.Fatalf("Capabilities expired: %v", err)
	}
	if snap.Edition != domain.EditionCE || snap.License.Status != domain.LicenseExpired || snap.Features.ApprovalGate {
		t.Fatalf("expected CE fallback on expired license, got %+v", snap)
	}
	if snap.Quotas.ManagedHosts.Limit != 3 || !snap.Quotas.ManagedHosts.Exceeded || snap.Quotas.ManagedHosts.CanAdd {
		t.Fatalf("expected over-quota CE metric on expired fallback, got %+v", snap.Quotas.ManagedHosts)
	}

	// 5. Corrupted stored token reports invalid and falls back to CE
	repo.token = "corrupted.token"
	snap, err = svc.Capabilities(context.Background(), domain.ActorSnapshot{})
	if err != nil || snap.Edition != domain.EditionCE || snap.License.Status != domain.LicenseInvalid {
		t.Fatalf("expected invalid status + CE fallback, got %+v err=%v", snap, err)
	}

	// 6. Remove license reverts to community
	snap, err = svc.RemoveLicense(context.Background(), domain.ActorSnapshot{})
	if err != nil || snap.Edition != domain.EditionCE || snap.License.Status != domain.LicenseCommunity {
		t.Fatalf("expected community after remove, got %+v err=%v", snap, err)
	}
}
