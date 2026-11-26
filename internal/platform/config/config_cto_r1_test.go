package config

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDecideStartupModeZeroByteSQLiteEntersSetupMode(t *testing.T) {
	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "opshub.db")
	// 0-byte stray opshub.db MUST NOT skip Setup Mode ([P1-1]).
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res := &ResolvedConfig{
		DataDir:    dataDir,
		DBDriver:   "sqlite",
		SQLitePath: dbPath,
	}
	dec, err := DecideStartupMode(context.Background(), res, nil)
	if err != nil {
		t.Fatalf("DecideStartupMode: %v", err)
	}
	if dec.Mode != ModeSetup {
		t.Fatalf("0-byte opshub.db should enter ModeSetup, got %s (%s)", dec.Mode, dec.Reason)
	}

	// Non-empty opshub.db still seamlessly enters ModeNormal (v2.0.0 compatibility).
	if err := os.WriteFile(dbPath, []byte("SQLite format 3\x00dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	dec, err = DecideStartupMode(context.Background(), res, nil)
	if err != nil {
		t.Fatalf("DecideStartupMode (non-empty): %v", err)
	}
	if dec.Mode != ModeNormal || dec.Reason != "legacy_sqlite_detected" {
		t.Fatalf("non-empty opshub.db should enter ModeNormal, got %+v", dec)
	}
}

func TestUpgradeStateGuardStartingAndProbingPowerLoss(t *testing.T) {
	writeState := func(t *testing.T, dir string, st UpgradeState) {
		t.Helper()
		raw, _ := json.Marshal(st)
		if err := os.WriteFile(UpgradeStatePath(dir), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Active supervisor PID + future deadline -> allowed (supervisor just started new server to probe).
	dirAlive := t.TempDir()
	writeState(t, dirAlive, UpgradeState{
		UpgradeID:     "upg-alive",
		State:         UpgradeStateStarting,
		SupervisorPID: os.Getpid(),
		ProbeDeadline: time.Now().UTC().Add(time.Minute).Format(time.RFC3339),
	})
	if err := CheckUpgradeStateGuard(dirAlive); err != nil {
		t.Fatalf("expected active STARTING_AND_PROBING within deadline to be allowed, got %v", err)
	}

	// 2. Expired probe_deadline (power loss / hung supervisor) -> BLOCKED!
	dirExpired := t.TempDir()
	writeState(t, dirExpired, UpgradeState{
		UpgradeID:     "upg-expired",
		State:         UpgradeStateStarting,
		SupervisorPID: os.Getpid(),
		ProbeDeadline: time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339),
	})
	if err := CheckUpgradeStateGuard(dirExpired); !errors.Is(err, ErrUpgradeDirtyState) {
		t.Fatalf("expected ErrUpgradeDirtyState for expired STARTING_AND_PROBING, got %v", err)
	}

	// 3. Dead supervisor PID -> BLOCKED!
	dirDead := t.TempDir()
	writeState(t, dirDead, UpgradeState{
		UpgradeID:     "upg-dead",
		State:         UpgradeStateStarting,
		SupervisorPID: 99999999,
		ProbeDeadline: time.Now().UTC().Add(time.Minute).Format(time.RFC3339),
	})
	if err := CheckUpgradeStateGuard(dirDead); !errors.Is(err, ErrUpgradeDirtyState) {
		t.Fatalf("expected ErrUpgradeDirtyState for dead supervisor PID in STARTING_AND_PROBING, got %v", err)
	}

	// 4. [R2-P2-3] Missing BOTH probe_deadline AND supervisor_pid -> BLOCKED defensively!
	dirMissingMeta := t.TempDir()
	writeState(t, dirMissingMeta, UpgradeState{
		UpgradeID:     "upg-missing-meta",
		State:         UpgradeStateStarting,
		SupervisorPID: 0,
		ProbeDeadline: "",
	})
	if err := CheckUpgradeStateGuard(dirMissingMeta); !errors.Is(err, ErrUpgradeDirtyState) {
		t.Fatalf("expected ErrUpgradeDirtyState when STARTING_AND_PROBING lacks both probe_deadline and supervisor_pid, got %v", err)
	}
}

// [BUG-V21-05] Covers all 5 ROLLING_BACK guard cases so restored previous binaries
// are allowed to boot ONLY when rollback_restored=true + alive supervisor_pid + valid unexpired probe_deadline.
func TestUpgradeStateGuardRollingBackRestoredStates(t *testing.T) {
	writeState := func(t *testing.T, dir string, st UpgradeState) {
		t.Helper()
		raw, _ := json.Marshal(st)
		if err := os.WriteFile(UpgradeStatePath(dir), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. rollback_restored=false (mid-restore crash/power loss) -> BLOCKED!
	d1 := t.TempDir()
	writeState(t, d1, UpgradeState{
		UpgradeID:        "upg-rb-not-restored",
		State:            UpgradeStateRollingBack,
		RollbackRestored: false,
		SupervisorPID:    os.Getpid(),
		ProbeDeadline:    time.Now().UTC().Add(time.Minute).Format(time.RFC3339),
	})
	if err := CheckUpgradeStateGuard(d1); !errors.Is(err, ErrUpgradeDirtyState) {
		t.Fatalf("expected ErrUpgradeDirtyState when rollback_restored=false, got %v", err)
	}

	// 2. rollback_restored=true + alive PID + future deadline -> ALLOWED!
	d2 := t.TempDir()
	writeState(t, d2, UpgradeState{
		UpgradeID:        "upg-rb-ok",
		State:            UpgradeStateRollingBack,
		RollbackRestored: true,
		SupervisorPID:    os.Getpid(),
		ProbeDeadline:    time.Now().UTC().Add(time.Minute).Format(time.RFC3339),
	})
	if err := CheckUpgradeStateGuard(d2); err != nil {
		t.Fatalf("expected ROLLING_BACK with rollback_restored=true + alive supervisor + valid deadline to be allowed, got %v", err)
	}

	// 3. rollback_restored=true + dead supervisor PID -> BLOCKED!
	d3 := t.TempDir()
	writeState(t, d3, UpgradeState{
		UpgradeID:        "upg-rb-dead-pid",
		State:            UpgradeStateRollingBack,
		RollbackRestored: true,
		SupervisorPID:    99999999,
		ProbeDeadline:    time.Now().UTC().Add(time.Minute).Format(time.RFC3339),
	})
	if err := CheckUpgradeStateGuard(d3); !errors.Is(err, ErrUpgradeDirtyState) {
		t.Fatalf("expected ErrUpgradeDirtyState for dead supervisor PID in ROLLING_BACK, got %v", err)
	}

	// 4. rollback_restored=true + expired probe_deadline -> BLOCKED!
	d4 := t.TempDir()
	writeState(t, d4, UpgradeState{
		UpgradeID:        "upg-rb-expired",
		State:            UpgradeStateRollingBack,
		RollbackRestored: true,
		SupervisorPID:    os.Getpid(),
		ProbeDeadline:    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
	})
	if err := CheckUpgradeStateGuard(d4); !errors.Is(err, ErrUpgradeDirtyState) {
		t.Fatalf("expected ErrUpgradeDirtyState for expired probe_deadline in ROLLING_BACK, got %v", err)
	}

	// 5. rollback_restored=true + missing probe_deadline -> BLOCKED!
	d5 := t.TempDir()
	writeState(t, d5, UpgradeState{
		UpgradeID:        "upg-rb-no-deadline",
		State:            UpgradeStateRollingBack,
		RollbackRestored: true,
		SupervisorPID:    os.Getpid(),
		ProbeDeadline:    "",
	})
	if err := CheckUpgradeStateGuard(d5); !errors.Is(err, ErrUpgradeDirtyState) {
		t.Fatalf("expected ErrUpgradeDirtyState for empty probe_deadline in ROLLING_BACK, got %v", err)
	}
}
