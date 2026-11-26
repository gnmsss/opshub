package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"opshub/internal/modules/sysupgrade/domain"
	"opshub/internal/modules/sysupgrade/infra"
	platformconfig "opshub/internal/platform/config"
	"opshub/internal/server/store"
)

type fakeServiceController struct {
	mu           sync.Mutex
	active       bool
	stopCount    int
	startCount   int
	binPath      string
	onStart      func(binContent string) error
	lastStarted  string
}

func (c *fakeServiceController) Stop(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active = false
	c.stopCount++
	return nil
}

func (c *fakeServiceController) Start(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.startCount++
	raw, _ := os.ReadFile(c.binPath)
	c.lastStarted = string(raw)
	if c.onStart != nil {
		if err := c.onStart(string(raw)); err != nil {
			c.active = false
			return err
		}
	}
	c.active = true
	return nil
}

func (c *fakeServiceController) IsActive(_ context.Context) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active
}

type supervisorTestFixture struct {
	dataDir    string
	dbPath     string
	liveBin    string
	stagedBin  string
	cfgPath    string
	upgradeID  string
	stateStore *infra.StateStore
	manifest   *domain.BackupManifest
}

func setupSQLiteSupervisorFixture(t *testing.T, upgradeID string) *supervisorTestFixture {
	t.Helper()
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dataDir, "opshub.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	// Seed sentinel business row in real SQLite DB.
	if _, err := st.CreateUser(context.Background(), "sentinel-owner", "$2a$10$sentinelhash"); err != nil {
		t.Fatalf("seed sentinel user: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	cfgPath := platformconfig.ConfigPath(dataDir)
	if err := os.WriteFile(cfgPath, []byte("version: 1\ninitialized: true\nlisten: ':8080'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "secret.key"), []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}

	liveBin := filepath.Join(tmp, "opshub-server")
	if err := os.WriteFile(liveBin, []byte("OLD-V2.1.0-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	stagedBin := filepath.Join(tmp, "staged-opshub-server")
	if err := os.WriteFile(stagedBin, []byte("NEW-V2.2.0-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}

	stateStore := infra.NewStateStore(dataDir)
	manifest, err := infra.CreateSnapshot(context.Background(), stateStore, infra.SnapshotOptions{
		UpgradeID:     upgradeID,
		FromVersion:   "v2.1.0",
		TargetVersion: "v2.2.0",
		DataDir:       dataDir,
		BinaryPath:    liveBin,
		DBDriver:      "sqlite",
		DBDSN:         dbPath,
	})
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}

	if err := stateStore.SaveState(&domain.UpgradeState{
		UpgradeID:             upgradeID,
		State:                 domain.StateQuiescingBackingUp,
		FromVersion:           "v2.1.0",
		TargetVersion:         "v2.2.0",
		Edition:               "ce",
		Source:                "offline",
		StartedAt:             time.Now().UTC().Format(time.RFC3339),
		BackupDir:             stateStore.UpgradeDir(upgradeID),
		StagedBinaryPath:      stagedBin,
		TargetBinaryPath:      liveBin,
		DBDriver:              "sqlite",
		DBSchemaVersionBefore: manifest.SchemaVersion,
	}); err != nil {
		t.Fatalf("SaveState: %v", err)
	}

	return &supervisorTestFixture{
		dataDir:    dataDir,
		dbPath:     dbPath,
		liveBin:    liveBin,
		stagedBin:  stagedBin,
		cfgPath:    cfgPath,
		upgradeID:  upgradeID,
		stateStore: stateStore,
		manifest:   manifest,
	}
}

// Fault Injection 2A: SQLite migration failure leaves dirty DDL/data ->
// Supervisor must NOT start new service, must restore old binary & opshub.db.bak,
// verify PRAGMA integrity_check == "ok", keep sentinel data 100% intact, and land in ROLLED_BACK.
func TestFaultInjection_2_SQLiteMigrationFailureAutoRollback(t *testing.T) {
	fx := setupSQLiteSupervisorFixture(t, "upg-fi2-migrate-fail")
	svcCtrl := &fakeServiceController{active: true, binPath: fx.liveBin}

	// Simulate bad v2.2.0 migrate that creates a dirty table + mutates users, then exits 1.
	badMigrate := func(ctx context.Context, binaryPath, dataDir string) error {
		db, err := sql.Open("sqlite", fx.dbPath)
		if err != nil {
			return err
		}
		defer db.Close()
		if _, err := db.ExecContext(ctx, `CREATE TABLE dirty_partial_v220 (id INTEGER PRIMARY KEY); DELETE FROM users;`); err != nil {
			return err
		}
		return errors.New("migration v99 syntax error: exit status 1")
	}

	var probedVersion string
	sup := NewSupervisor(SupervisorConfig{
		DataDir:          fx.dataDir,
		DBDSN:            fx.dbPath,
		Service:          svcCtrl,
		RunMigrate:       badMigrate,
		UpgradeWatchdog:  2 * time.Second,
		RollbackWatchdog: 2 * time.Second,
		PollInterval:     20 * time.Millisecond,
		HealthCheck: func(_ context.Context, expectedVersion string) error {
			probedVersion = expectedVersion
			return nil
		},
	})

	err := sup.Run(context.Background(), fx.upgradeID)
	if err == nil {
		t.Fatalf("expected Supervisor.Run to report migration failure error")
	}
	if svcCtrl.startCount != 1 || svcCtrl.lastStarted != "OLD-V2.1.0-BINARY" {
		t.Fatalf("new service must NOT have been started; expected 1 start of OLD binary, got startCount=%d last=%q",
			svcCtrl.startCount, svcCtrl.lastStarted)
	}
	if probedVersion != "v2.1.0" {
		t.Fatalf("expected rollback health probe for v2.1.0, got %q", probedVersion)
	}

	// Verify live binary restored byte-for-byte.
	liveBytes, _ := os.ReadFile(fx.liveBin)
	if string(liveBytes) != "OLD-V2.1.0-BINARY" {
		t.Fatalf("live binary not restored: %q", string(liveBytes))
	}

	// Verify SQLite integrity_check == ok, dirty table GONE, sentinel user 100% intact.
	if err := infra.VerifySQLiteIntegrity(context.Background(), fx.dbPath); err != nil {
		t.Fatalf("restored sqlite integrity check failed: %v", err)
	}
	db, err := sql.Open("sqlite", fx.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var dirtyCount int
	_ = db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='dirty_partial_v220'`).Scan(&dirtyCount)
	if dirtyCount != 0 {
		t.Fatalf("dirty partial table survived rollback!")
	}
	var userCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users WHERE username = 'sentinel-owner'`).Scan(&userCount); err != nil || userCount != 1 {
		t.Fatalf("sentinel user lost after rollback: count=%d err=%v", userCount, err)
	}

	// Verify state is ROLLED_BACK and history archived.
	st, err := fx.stateStore.LoadState()
	if err != nil || st.State != domain.StateRolledBack {
		t.Fatalf("expected final state ROLLED_BACK, got state=%+v err=%v", st, err)
	}
	hist, err := fx.stateStore.LoadHistory()
	if err != nil || len(hist) != 1 || hist[0].State != domain.StateRolledBack {
		t.Fatalf("expected 1 ROLLED_BACK history entry, got %+v err=%v", hist, err)
	}
}

// Fault Injection 3: New binary passes migrate, then either crashes immediately on startup (3A)
// or hangs/returns HTTP 500 until the watchdog expires (3B) -> automatic full rollback to ROLLED_BACK.
func TestFaultInjection_3_StartupCrashAndWatchdogTimeoutAutoRollback(t *testing.T) {
	t.Run("3A_ImmediateCrashOnStartup", func(t *testing.T) {
		fx := setupSQLiteSupervisorFixture(t, "upg-fi3a-crash")
		svcCtrl := &fakeServiceController{
			active:  true,
			binPath: fx.liveBin,
			onStart: func(binContent string) error {
				if binContent == "NEW-V2.2.0-BINARY" {
					return errors.New("exit status 1: crash on boot")
				}
				return nil
			},
		}

		sup := NewSupervisor(SupervisorConfig{
			DataDir:          fx.dataDir,
			DBDSN:            fx.dbPath,
			Service:          svcCtrl,
			RunMigrate:       func(context.Context, string, string) error { return nil },
			UpgradeWatchdog:  200 * time.Millisecond,
			RollbackWatchdog: 1 * time.Second,
			PollInterval:     20 * time.Millisecond,
			HealthCheck: func(_ context.Context, expected string) error {
				if !svcCtrl.IsActive(context.Background()) {
					return errors.New("service not active")
				}
				if expected == "v2.1.0" {
					return nil
				}
				return errors.New("unexpected probe")
			},
		})
		if err := sup.Run(context.Background(), fx.upgradeID); err == nil {
			t.Fatalf("expected error on new binary crash")
		}
		st, _ := fx.stateStore.LoadState()
		if st.State != domain.StateRolledBack {
			t.Fatalf("expected ROLLED_BACK after startup crash, got %s", st.State)
		}
		got, _ := os.ReadFile(fx.liveBin)
		if string(got) != "OLD-V2.1.0-BINARY" {
			t.Fatalf("expected old binary restored, got %q", string(got))
		}
	})

	t.Run("3B_WatchdogTimeoutHTTP500", func(t *testing.T) {
		fx := setupSQLiteSupervisorFixture(t, "upg-fi3b-timeout")
		svcCtrl := &fakeServiceController{active: true, binPath: fx.liveBin}

		// Real HTTP probe server: returns 500 while NEW binary is running, 200 + v2.1.0 once OLD binary restored.
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			binBytes, _ := os.ReadFile(fx.liveBin)
			if string(binBytes) == "NEW-V2.2.0-BINARY" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			switch r.URL.Path {
			case "/api/public/bootstrap":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"mode":"normal"}`))
			case "/api/version":
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(map[string]string{"version": "v2.1.0"})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer ts.Close()

		sup := NewSupervisor(SupervisorConfig{
			DataDir:          fx.dataDir,
			DBDSN:            fx.dbPath,
			ProbeBaseURL:     ts.URL,
			Service:          svcCtrl,
			RunMigrate:       func(context.Context, string, string) error { return nil },
			UpgradeWatchdog:  180 * time.Millisecond,
			RollbackWatchdog: 2 * time.Second,
			PollInterval:     30 * time.Millisecond,
		})
		if err := sup.Run(context.Background(), fx.upgradeID); err == nil {
			t.Fatalf("expected watchdog timeout error")
		}
		st, _ := fx.stateStore.LoadState()
		if st.State != domain.StateRolledBack {
			t.Fatalf("expected ROLLED_BACK after watchdog timeout, got %s (err=%s, rbErr=%s)", st.State, st.Error, st.RollbackError)
		}
		got, _ := os.ReadFile(fx.liveBin)
		if string(got) != "OLD-V2.1.0-BINARY" {
			t.Fatalf("expected old binary restored, got %q", string(got))
		}
	})
}

// Fault Injection 4: Backup snapshot corrupted so rollback itself fails ->
// MUST land in ROLLBACK_FAILED_HALTED, NEVER falsely report success, NEVER delete <upgradeDir>,
// record exact manual recovery commands, and platformconfig.CheckUpgradeStateGuard MUST block restart!
func TestFaultInjection_4_RollbackFailureHaltsAndBlocksStartupGuard(t *testing.T) {
	fx := setupSQLiteSupervisorFixture(t, "upg-fi4-halt")
	svcCtrl := &fakeServiceController{active: true, binPath: fx.liveBin}

	// Corrupt opshub.db.bak so rollback SHA-256 verification fails!
	if err := os.WriteFile(fx.manifest.DBBackupFile, []byte("CORRUPTED-SNAPSHOT-BYTES"), 0o600); err != nil {
		t.Fatal(err)
	}

	sup := NewSupervisor(SupervisorConfig{
		DataDir:          fx.dataDir,
		DBDSN:            fx.dbPath,
		Service:          svcCtrl,
		RunMigrate:       func(context.Context, string, string) error { return errors.New("migrate boom") },
		UpgradeWatchdog:  200 * time.Millisecond,
		RollbackWatchdog: 200 * time.Millisecond,
		PollInterval:     20 * time.Millisecond,
	})
	err := sup.Run(context.Background(), fx.upgradeID)
	if err == nil {
		t.Fatalf("expected error on ROLLBACK_FAILED_HALTED")
	}

	st, serr := fx.stateStore.LoadState()
	if serr != nil {
		t.Fatalf("LoadState: %v", serr)
	}
	if st.State != domain.StateRollbackFailedHalted {
		t.Fatalf("expected ROLLBACK_FAILED_HALTED, got %q", st.State)
	}
	if st.RollbackError == "" || len(st.ManualRecoveryCommands) == 0 {
		t.Fatalf("expected rollback_error and manual_recovery_commands populated, got %+v", st)
	}
	joinedCmds := strings.Join(st.ManualRecoveryCommands, "\n")
	if !strings.Contains(joinedCmds, fx.manifest.ServerBackupPath) || !strings.Contains(joinedCmds, fx.manifest.DBBackupFile) {
		t.Fatalf("manual recovery commands missing absolute backup paths: %s", joinedCmds)
	}

	// All snapshot files in <upgradeDir> MUST remain preserved!
	for _, p := range []string{fx.manifest.ServerBackupPath, fx.manifest.DBBackupFile, fx.manifest.ConfigBackupPath} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("CRITICAL: backup file %s was deleted during ROLLBACK_FAILED_HALTED: %v", p, err)
		}
	}

	// Startup guard MUST refuse silent restart!
	guardErr := platformconfig.CheckUpgradeStateGuard(fx.dataDir)
	if !errors.Is(guardErr, platformconfig.ErrUpgradeDirtyState) {
		t.Fatalf("expected CheckUpgradeStateGuard to return ErrUpgradeDirtyState, got %v", guardErr)
	}
}

func TestSupervisor_HappyPathCommittedAndPrunesSnapshots(t *testing.T) {
	fx := setupSQLiteSupervisorFixture(t, "upg-happy-5")
	// Pre-seed 4 older snapshots to verify KeepSnapshots=3 prunes oldest 2 while preserving active snapshot.
	base := time.Now().Add(-5 * time.Hour)
	for i := 1; i <= 4; i++ {
		dir := fx.stateStore.UpgradeDir(fmt.Sprintf("upg-old-%d", i))
		_ = os.MkdirAll(dir, 0o700)
		ts := base.Add(time.Duration(i) * time.Hour)
		_ = os.Chtimes(dir, ts, ts)
	}

	svcCtrl := &fakeServiceController{active: true, binPath: fx.liveBin}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/public/bootstrap":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"mode":"normal"}`))
		case "/api/version":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]string{"version": "v2.2.0"})
		}
	}))
	defer ts.Close()

	sup := NewSupervisor(SupervisorConfig{
		DataDir:          fx.dataDir,
		DBDSN:            fx.dbPath,
		ProbeBaseURL:     ts.URL,
		Service:          svcCtrl,
		RunMigrate:       func(context.Context, string, string) error { return nil },
		UpgradeWatchdog:  2 * time.Second,
		RollbackWatchdog: 1 * time.Second,
		PollInterval:     20 * time.Millisecond,
		KeepSnapshots:    3,
	})
	if err := sup.Run(context.Background(), fx.upgradeID); err != nil {
		t.Fatalf("expected happy path COMMITTED, got err=%v", err)
	}
	st, _ := fx.stateStore.LoadState()
	if st.State != domain.StateCommitted {
		t.Fatalf("expected COMMITTED, got %s", st.State)
	}
	got, _ := os.ReadFile(fx.liveBin)
	if string(got) != "NEW-V2.2.0-BINARY" {
		t.Fatalf("expected new binary active, got %q", string(got))
	}
	// Startup guard must ALLOW startup in COMMITTED state.
	if err := platformconfig.CheckUpgradeStateGuard(fx.dataDir); err != nil {
		t.Fatalf("CheckUpgradeStateGuard should allow COMMITTED, got %v", err)
	}
	// Oldest 2 snapshots pruned, active snapshot retained.
	if _, err := os.Stat(fx.stateStore.UpgradeDir("upg-old-1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected upg-old-1 pruned")
	}
	if _, err := os.Stat(fx.stateStore.UpgradeDir("upg-happy-5")); err != nil {
		t.Fatalf("expected active snapshot upg-happy-5 retained")
	}
}

type fakeHubQuiescer struct {
	quiesced atomic.Bool
}

func (f *fakeHubQuiescer) SetQuiesceWrites(q bool) { f.quiesced.Store(q) }
func (f *fakeHubQuiescer) QuiesceWrites() bool     { return f.quiesced.Load() }

func TestMaintenanceBarrier_Enforces503AndRollsBackOnTimeout(t *testing.T) {
	hubQ := &fakeHubQuiescer{}
	b := NewMaintenanceBarrier(hubQ, nil)
	b.SetTimeout(120 * time.Millisecond)

	var drained, resumed atomic.Bool
	b.RegisterDrainer("cron", func(context.Context) error {
		drained.Store(true)
		return nil
	}, func() {
		resumed.Store(true)
	})

	if _, err := b.Acquire(context.Background(), "upg-b1", "v2.2.0"); err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if !b.Active() || !hubQ.QuiesceWrites() || !drained.Load() {
		t.Fatalf("expected all barrier layers active")
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	wrapped := b.HTTPMiddleware(next)

	// Blocked write & WS terminal requests -> 503 SYSTEM_UPGRADING.
	for _, tc := range []struct {
		method string
		path   string
		ws     bool
	}{
		{http.MethodPost, "/api/servers", false},
		{http.MethodDelete, "/api/sites/1", false},
		{http.MethodGet, "/api/servers/1/terminal", true},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.ws {
			req.Header.Set("Upgrade", "websocket")
		}
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "SYSTEM_UPGRADING") {
			t.Fatalf("%s %s expected 503 SYSTEM_UPGRADING, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Allowed read-only endpoints during upgrade -> 200 OK.
	for _, p := range []string{"/api/public/bootstrap", "/api/system/upgrade/status", "/api/version"} {
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200 during maintenance, got %d", p, rec.Code)
		}
	}

	if err := b.Release(context.Background(), "upg-b1"); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if b.Active() || hubQ.QuiesceWrites() || !resumed.Load() {
		t.Fatalf("expected all barrier layers released")
	}

	// Failing/timing-out drainer must cleanly roll back all previously engaged layers!
	b2 := NewMaintenanceBarrier(hubQ, nil)
	b2.SetTimeout(60 * time.Millisecond)
	var firstResumed atomic.Bool
	b2.RegisterDrainer("first", func(context.Context) error { return nil }, func() { firstResumed.Store(true) })
	b2.RegisterDrainer("stuck", func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}, nil)
	if _, err := b2.Acquire(context.Background(), "upg-b2", "v2.2.0"); err == nil {
		t.Fatalf("expected timeout error from stuck drainer")
	}
	if b2.Active() || hubQ.QuiesceWrites() || !firstResumed.Load() {
		t.Fatalf("barrier failed to roll back layers cleanly on timeout: active=%v hubQ=%v firstResumed=%v",
			b2.Active(), hubQ.QuiesceWrites(), firstResumed.Load())
	}
}

// Helper subprocess executed by TestFaultInjection_BUGV2105_RealSubprocessEnforcesCheckUpgradeStateGuardOnRollback.
// Line 1 runs the REAL config.CheckUpgradeStateGuard(dataDir) — exiting 1 if blocked!
func TestHelperRollBackTargetProcess(t *testing.T) {
	if os.Getenv("OPSHUB_TEST_GUARD_HELPER") != "1" {
		return
	}
	dataDir := os.Getenv("OPSHUB_TEST_DATA_DIR")
	listenAddr := os.Getenv("OPSHUB_TEST_LISTEN_ADDR")
	ver := os.Getenv("OPSHUB_TEST_VERSION")

	// Real startup guard check (never bypassed!).
	if err := platformconfig.CheckUpgradeStateGuard(dataDir); err != nil {
		fmt.Fprintf(os.Stderr, "guard blocked startup: %v\n", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/public/bootstrap", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"setup_required":false}`))
	})
	mux.HandleFunc("/api/version", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"version": ver})
	})
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen failed: %v\n", err)
		os.Exit(2)
	}
	_ = http.Serve(ln, mux)
	os.Exit(0)
}

type realSubprocessServiceController struct {
	mu          sync.Mutex
	cmd         *exec.Cmd
	testBin     string
	dataDir     string
	liveBin     string
	listenAddr  string
	failNewBoot bool
}

func (c *realSubprocessServiceController) Stop(_ context.Context) error {
	c.mu.Lock()
	cmd := c.cmd
	c.cmd = nil
	c.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
	return nil
}

func (c *realSubprocessServiceController) Start(_ context.Context) error {
	_ = c.Stop(context.Background())
	raw, err := os.ReadFile(c.liveBin)
	if err != nil {
		return err
	}
	ver := "v2.1.0"
	if string(raw) == "NEW-V2.2.0-BINARY" {
		if c.failNewBoot {
			// Simulate new version starting without ever becoming healthy (watchdog timeout).
			ver = "v0.0.0-broken"
		} else {
			ver = "v2.2.0"
		}
	}
	cmd := exec.Command(c.testBin, "-test.run=^TestHelperRollBackTargetProcess$")
	cmd.Env = append(os.Environ(),
		"OPSHUB_TEST_GUARD_HELPER=1",
		"OPSHUB_TEST_DATA_DIR="+c.dataDir,
		"OPSHUB_TEST_LISTEN_ADDR="+c.listenAddr,
		"OPSHUB_TEST_VERSION="+ver,
	)
	if err := cmd.Start(); err != nil {
		return err
	}
	c.mu.Lock()
	c.cmd = cmd
	c.mu.Unlock()
	return nil
}

func (c *realSubprocessServiceController) IsActive(_ context.Context) bool {
	c.mu.Lock()
	cmd := c.cmd
	c.mu.Unlock()
	return cmd != nil && cmd.Process != nil && cmd.ProcessState == nil
}

// [BUG-V21-05] Real end-to-end subprocess test verifying that the restored previous
// binary executes the REAL config.CheckUpgradeStateGuard(dataDir) on boot and
// converges cleanly to ROLLED_BACK (never ROLLBACK_FAILED_HALTED) on BOTH
// MIGRATION_FAILED and HEALTH_WATCHDOG_FAILED!
func TestFaultInjection_BUGV2105_RealSubprocessEnforcesCheckUpgradeStateGuardOnRollback(t *testing.T) {
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	pickAddr := func(t *testing.T) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}

	for _, tc := range []struct {
		name      string
		failMig   bool
		wantCode  string
	}{
		{"MigrationFailed_RealChildPassesGuard", true, "MIGRATION_FAILED"},
		{"HealthWatchdogFailed_RealChildPassesGuard", false, "HEALTH_WATCHDOG_FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := setupSQLiteSupervisorFixture(t, "upg-bugv2105-"+tc.wantCode)
			addr := pickAddr(t)
			ctrl := &realSubprocessServiceController{
				testBin:     testBin,
				dataDir:     fx.dataDir,
				liveBin:     fx.liveBin,
				listenAddr:  addr,
				failNewBoot: !tc.failMig,
			}
			t.Cleanup(func() { _ = ctrl.Stop(context.Background()) })

			sup := NewSupervisor(SupervisorConfig{
				DataDir:          fx.dataDir,
				DBDSN:            fx.dbPath,
				ProbeBaseURL:     "http://" + addr,
				Service:          ctrl,
				UpgradeWatchdog:  500 * time.Millisecond,
				RollbackWatchdog: 5 * time.Second,
				PollInterval:     40 * time.Millisecond,
				RunMigrate: func(context.Context, string, string) error {
					if tc.failMig {
						return errors.New("injected migration failure")
					}
					return nil
				},
			})

			runErr := sup.Run(context.Background(), fx.upgradeID)
			if runErr == nil {
				t.Fatalf("expected rollback error return from Supervisor.Run")
			}

			st, serr := fx.stateStore.LoadState()
			if serr != nil {
				t.Fatalf("LoadState: %v", serr)
			}
			if st.State != domain.StateRolledBack {
				t.Fatalf("expected ROLLED_BACK (real child must pass CheckUpgradeStateGuard!), got state=%s err=%q rollback_err=%q",
					st.State, st.Error, st.RollbackError)
			}
			if st.ErrorCode != tc.wantCode {
				t.Fatalf("expected error_code=%s, got %s", tc.wantCode, st.ErrorCode)
			}
			if st.RollbackRestored {
				t.Fatalf("expected rollback_restored cleared after reaching terminal ROLLED_BACK")
			}
		})
	}
}
