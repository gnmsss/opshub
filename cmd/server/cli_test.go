package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"opshub/internal/app"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	setupdomain "opshub/internal/modules/setup/domain"
	upgradeapp "opshub/internal/modules/sysupgrade/app"
	upgradedomain "opshub/internal/modules/sysupgrade/domain"
	upgradeinfra "opshub/internal/modules/sysupgrade/infra"
	platformconfig "opshub/internal/platform/config"
	"opshub/internal/platform/extension"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func TestVersionCommandTextAndJSON(t *testing.T) {
	// Default plain text output stays backward compatible.
	var textBuf bytes.Buffer
	if err := runVersion(nil, &textBuf); err != nil {
		t.Fatalf("runVersion plain: %v", err)
	}
	if strings.HasPrefix(strings.TrimSpace(textBuf.String()), "{") {
		t.Fatalf("plain version output must not be JSON: %q", textBuf.String())
	}

	// --json emits exact required fields + SHA-256 fingerprint of DefaultLicensePublicKey().
	var jsonBuf bytes.Buffer
	if err := runVersion([]string{"--json"}, &jsonBuf); err != nil {
		t.Fatalf("runVersion --json: %v", err)
	}
	var info VersionInfo
	if err := json.Unmarshal(jsonBuf.Bytes(), &info); err != nil {
		t.Fatalf("unmarshal version --json: %v (raw=%s)", err, jsonBuf.String())
	}
	wantFP := sha256.Sum256(entitlementdomain.DefaultLicensePublicKey())
	wantFPHex := hex.EncodeToString(wantFP[:])
	if info.Edition != app.BuildEdition || info.OS != runtime.GOOS || info.Arch != runtime.GOARCH {
		t.Fatalf("unexpected version --json metadata: %+v", info)
	}
	if info.LicensePublicKeyFingerprint != wantFPHex || len(info.LicensePublicKeyFingerprint) != 64 {
		t.Fatalf("fingerprint=%q, want %q", info.LicensePublicKeyFingerprint, wantFPHex)
	}
}

func TestMigrateSubcommandSQLiteAndConfigResolution(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "migrate-data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	box, err := secret.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	customDB := filepath.Join(dataDir, "custom-opshub.db")
	if err := platformconfig.SaveAtomic(dataDir, platformconfig.ServerConfig{
		Initialized: true,
		Database: platformconfig.DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: customDB,
		},
	}, box, ""); err != nil {
		t.Fatal(err)
	}

	// runMigrate should read config.yaml and migrate custom-opshub.db cleanly.
	if err := runMigrate([]string{"--data", dataDir}); err != nil {
		t.Fatalf("runMigrate: %v", err)
	}

	st, err := store.Open(customDB)
	if err != nil {
		t.Fatalf("open migrated db: %v", err)
	}
	defer st.Close()

	var ver int
	if err := st.PlatformDB().QueryRowContext(t.Context(), `SELECT MAX(version) FROM schema_version`).Scan(&ver); err != nil || ver < 43 {
		t.Fatalf("expected schema_version >= 43, got ver=%d err=%v", ver, err)
	}

	// In EE builds (-tags ee), ee_schema_migrations must also be populated.
	if app.BuildEdition == "ee" {
		var eeCount int
		if err := st.PlatformDB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM ee_schema_migrations`).Scan(&eeCount); err != nil || eeCount == 0 {
			t.Fatalf("expected EE migrations applied in ee build, got count=%d err=%v", eeCount, err)
		}
	}
}

type mockSupervisorCoord struct {
	released atomic.Bool
}

func (m *mockSupervisorCoord) IsHAMode() bool { return true }
func (m *mockSupervisorCoord) AcquireClusterUpgrade(context.Context, string, string, time.Duration) ([]extension.ClusterUpgradeReplica, error) {
	return nil, nil
}
func (m *mockSupervisorCoord) VerifyClusterVersionConverged(context.Context, string) ([]extension.ClusterUpgradeReplica, bool, error) {
	return nil, true, nil
}
func (m *mockSupervisorCoord) ReleaseClusterUpgradeLease(context.Context, string, string) error {
	return nil
}
func (m *mockSupervisorCoord) ReleaseClusterUpgrade(context.Context, string) error {
	m.released.Store(true)
	return nil
}

// [BUG-V21-11] Verifies runUpgradeSupervisor removes .supervisor.env on exit,
// records a clear SUPERVISOR_INIT_FAILED error in upgrade-state.json when config/DSN
// decryption fails, and best-effort releases HA cluster.maintenance & lease.
func TestBUGV2111_RunUpgradeSupervisorCleansEnvFileAndRecoversOnInitFailure(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	otherDir := filepath.Join(tmp, "other-key")
	_ = os.MkdirAll(dataDir, 0o700)
	_ = os.MkdirAll(otherDir, 0o700)

	// Encrypt config.yaml with otherBox, while dataDir has its own distinct secret.key
	// so platformconfig.Resolve fails decrypting database.dsn_enc.
	otherBox, err := secret.Open(otherDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secret.Open(dataDir); err != nil {
		t.Fatal(err)
	}
	if err := platformconfig.SaveAtomic(dataDir, platformconfig.ServerConfig{
		Initialized: true,
		Database:    platformconfig.DatabaseConfig{Driver: "postgres"},
	}, otherBox, "postgres://u:p@127.0.0.1:5432/opshub"); err != nil {
		t.Fatal(err)
	}

	upgID := "upg-bugv2111-initfail"
	stateStore := upgradeinfra.NewStateStore(dataDir)
	if err := stateStore.SaveState(&upgradedomain.UpgradeState{
		UpgradeID: upgID,
		State:     upgradedomain.StateQuiescingBackingUp,
		OwnerNode: "node-B",
	}); err != nil {
		t.Fatal(err)
	}
	envFile, err := upgradeapp.WriteSupervisorEnvFile(stateStore.UpgradeDir(upgID), []string{
		"OPSHUB_SECRET_KEY=dummy",
		"PATH=/usr/bin",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(envFile); err != nil {
		t.Fatalf("expected .supervisor.env to exist before runUpgradeSupervisor: %v", err)
	}

	mockCoord := &mockSupervisorCoord{}
	origFactory := supervisorClusterCoordFactory
	supervisorClusterCoordFactory = func(_ context.Context, _ *platformconfig.ResolvedConfig, _ string, _ *slog.Logger) (extension.ClusterUpgradeCoordinator, func(), error) {
		return mockCoord, func() {}, nil
	}
	t.Cleanup(func() { supervisorClusterCoordFactory = origFactory })
	t.Setenv("OPSHUB_DB_DSN", "postgres://u:p@127.0.0.1:5432/opshub")

	runErr := runUpgradeSupervisor([]string{"--upgrade-id", upgID, "--data", dataDir})
	if runErr == nil {
		t.Fatalf("expected runUpgradeSupervisor to fail on DSN decryption mismatch")
	}
	if _, err := os.Stat(envFile); !os.IsNotExist(err) {
		t.Fatalf(".supervisor.env was NOT deleted on runUpgradeSupervisor early exit (err=%v)", err)
	}
	st, lerr := stateStore.LoadState()
	if lerr != nil {
		t.Fatalf("LoadState: %v", lerr)
	}
	if st.State != upgradedomain.StateIdle || st.ErrorCode != "SUPERVISOR_INIT_FAILED" || st.Error == "" {
		t.Fatalf("expected IDLE + SUPERVISOR_INIT_FAILED in upgrade-state.json, got %+v", st)
	}
	if !mockCoord.released.Load() {
		t.Fatalf("expected runUpgradeSupervisor init failure to release HA cluster.maintenance & lease")
	}
}

// [BUG-V21-09] Verifies default --peer-listen is :9443 (never colliding with HTTPS :8443)
// and explicit/implicit port collisions return a structured setupdomain.ValidationError
// instead of a naked 500 or late bind error.
func TestBUGV2109_DefaultPeerListenPortAndConflictValidation(t *testing.T) {
	if defaultPeerListenAddr != ":9443" {
		t.Fatalf("defaultPeerListenAddr=%q, want :9443 (must not collide with HTTPS :8443)", defaultPeerListenAddr)
	}
	// Common HTTPS --listen :8443 with default EE HA peer-listen (:9443) MUST NOT conflict!
	if err := validatePeerListenConflict(":8443", "", true); err != nil {
		t.Fatalf("expected :8443 + default peer-listen (:9443) to succeed, got %v", err)
	}
	// Distinct interfaces on same port MUST be allowed.
	if err := validatePeerListenConflict("10.0.0.1:8443", "10.0.0.2:8443", false); err != nil {
		t.Fatalf("distinct bind IPs on same port should not conflict: %v", err)
	}
	// Explicit or implicit collisions MUST return a clear *setupdomain.ValidationError.
	for _, tc := range []struct {
		name            string
		listen          string
		peerListen      string
		autoDefaultPeer bool
	}{
		{"ExplicitSamePort", ":8443", ":8443", false},
		{"WildcardVsSpecificSamePort", "0.0.0.0:8443", "127.0.0.1:8443", false},
		{"IPv6WildcardVsDefault", "[::]:9443", "", true},
		{"Listen9443VsDefault9443", ":9443", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validatePeerListenConflict(tc.listen, tc.peerListen, tc.autoDefaultPeer)
			if err == nil {
				t.Fatalf("expected port conflict error for listen=%q peer=%q auto=%v", tc.listen, tc.peerListen, tc.autoDefaultPeer)
			}
			var ve *setupdomain.ValidationError
			if !errors.As(err, &ve) || ve.Field != "peer_listen" {
				t.Fatalf("expected *setupdomain.ValidationError(field=peer_listen), got %T (%v)", err, err)
			}
		})
	}
}
