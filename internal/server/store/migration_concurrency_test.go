package store

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func verifyMigratedSchema(t *testing.T, dbPath string) {
	t.Helper()
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("verify Open(%s): %v", dbPath, err)
	}
	defer st.Close()

	var version int
	if err := st.db.QueryRowContext(context.Background(), `SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&version); err != nil {
		t.Fatalf("query schema_version: %v", err)
	}
	if version != len(migrations) {
		t.Fatalf("schema_version=%d want %d", version, len(migrations))
	}

	// Verify migration 16 (native_setup_attempts) table, indexes, and triggers exist intact.
	var tblCount int
	if err := st.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='native_setup_attempts'`).Scan(&tblCount); err != nil || tblCount != 1 {
		t.Fatalf("native_setup_attempts table count=%d err=%v", tblCount, err)
	}
	var trigCount int
	if err := st.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND tbl_name='native_setup_attempts'`).Scan(&trigCount); err != nil || trigCount != 2 {
		t.Fatalf("native_setup_attempts trigger count=%d err=%v want 2", trigCount, err)
	}
	var idxCount int
	if err := st.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND tbl_name='native_setup_attempts' AND name IN ('native_setup_target','native_setup_active','native_setup_execute_audit')`).Scan(&idxCount); err != nil || idxCount != 3 {
		t.Fatalf("native_setup_attempts index count=%d err=%v want 3", idxCount, err)
	}
}

// TestSQLiteMigrationChildHelper executes inside a spawned OS subprocess to
// exercise genuine cross-process SQLite migration concurrency.
func TestSQLiteMigrationChildHelper(t *testing.T) {
	dbPath := os.Getenv("OPSHUB_TEST_MIGRATE_CHILD_DB")
	if dbPath == "" {
		return
	}
	mode := os.Getenv("OPSHUB_TEST_MIGRATE_CHILD_MODE")
	pauseAtStr := os.Getenv("OPSHUB_TEST_MIGRATE_PAUSE_AT")
	readyFile := os.Getenv("OPSHUB_TEST_MIGRATE_READY_FILE")
	resumeFile := os.Getenv("OPSHUB_TEST_MIGRATE_RESUME_FILE")

	if pauseAtStr != "" {
		pauseAt, err := strconv.Atoi(pauseAtStr)
		if err != nil {
			t.Fatalf("invalid OPSHUB_TEST_MIGRATE_PAUSE_AT=%q: %v", pauseAtStr, err)
		}
		hook := func(ver int) {
			if ver != pauseAt {
				return
			}
			if readyFile != "" {
				_ = os.WriteFile(readyFile, []byte(strconv.Itoa(ver)), 0o600)
			}
			if resumeFile != "" {
				deadline := time.Now().Add(15 * time.Second)
				for time.Now().Before(deadline) {
					if _, err := os.Stat(resumeFile); err == nil {
						return
					}
					time.Sleep(15 * time.Millisecond)
				}
			}
		}
		testBeforeMigrationHook.Store(&hook)
		defer testBeforeMigrationHook.Store(nil)
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("child(%s) store.Open failed: %v", mode, err)
	}
	defer st.Close()

	ctx := context.Background()
	switch mode {
	case "serve":
		// Simulate opshub-server ensureAdmin path.
		n, err := st.CountUsers(ctx)
		if err != nil {
			t.Fatalf("child(serve) CountUsers: %v", err)
		}
		if n == 0 {
			if _, err := st.CreateUser(ctx, "admin", "initial-hash"); err != nil {
				// Another concurrent serve child may have inserted admin first.
				if !strings.Contains(err.Error(), "UNIQUE constraint failed") {
					t.Fatalf("child(serve) CreateUser: %v", err)
				}
			}
		}
	case "reset-password":
		// Simulate opshub-server reset-password opening DB and reading/updating users.
		var ver int
		if err := st.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&ver); err != nil {
			t.Fatalf("child(reset-password) query schema_version: %v", err)
		}
		if ver != len(migrations) {
			t.Fatalf("child(reset-password) saw incomplete schema_version=%d want %d", ver, len(migrations))
		}
		if _, err := st.CountUsers(ctx); err != nil {
			t.Fatalf("child(reset-password) CountUsers: %v", err)
		}
	}
}

// TestSQLiteMigrationCrossProcessConcurrency spawns 8 independent OS processes
// simultaneously against an empty SQLite DB (4 simulating serve + 4 simulating
// reset-password), verifying 0 migration failures and 0 SQLITE_BUSY errors.
func TestSQLiteMigrationCrossProcessConcurrency(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "concurrent_proc.db")

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	startGate := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		mode := "reset-password"
		if i%2 == 0 {
			mode = "serve"
		}
		go func(idx int, m string) {
			defer wg.Done()
			<-startGate
			cmd := exec.Command(os.Args[0], "-test.run=^TestSQLiteMigrationChildHelper$")
			cmd.Env = append(os.Environ(),
				"OPSHUB_TEST_MIGRATE_CHILD_DB="+dbPath,
				"OPSHUB_TEST_MIGRATE_CHILD_MODE="+m,
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				errs <- fmt.Errorf("worker %d (%s) failed: %v\n%s", idx, m, err, string(out))
			}
		}(i, mode)
	}

	close(startGate)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatal(err)
	}
	verifyMigratedSchema(t, dbPath)
}

// TestSQLiteMigrationSlowWindowCrossProcess deterministically reproduces the
// native amd64 first-install race: Process A pauses right before migration 16
// (native_setup_attempts) after committing v1..v15, while Process B
// (reset-password) opens the exact same DB concurrently. Process B MUST block
// cleanly on the migration lock until Process A finishes v16..v43, then succeed
// with 0 errors and never re-execute migration 16.
func TestSQLiteMigrationSlowWindowCrossProcess(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "slow_window.db")
	readyFile := filepath.Join(dir, "at_mig16.ready")
	resumeFile := filepath.Join(dir, "at_mig16.resume")

	procA := exec.Command(os.Args[0], "-test.run=^TestSQLiteMigrationChildHelper$")
	procA.Env = append(os.Environ(),
		"OPSHUB_TEST_MIGRATE_CHILD_DB="+dbPath,
		"OPSHUB_TEST_MIGRATE_CHILD_MODE=serve",
		"OPSHUB_TEST_MIGRATE_PAUSE_AT=16",
		"OPSHUB_TEST_MIGRATE_READY_FILE="+readyFile,
		"OPSHUB_TEST_MIGRATE_RESUME_FILE="+resumeFile,
	)
	aDone := make(chan struct {
		out []byte
		err error
	}, 1)
	go func() {
		out, err := procA.CombinedOutput()
		aDone <- struct {
			out []byte
			err error
		}{out: out, err: err}
	}()
	t.Cleanup(func() {
		_ = os.WriteFile(resumeFile, []byte("go"), 0o600)
	})

	// Wait until Process A has committed migrations 1..15 and paused right before migration 16.
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
		select {
		case res := <-aDone:
			t.Fatalf("Process A exited prematurely before migration 16: err=%v\n%s", res.err, string(res.out))
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for Process A to reach migration 16 pause point")
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Launch Process B (reset-password) while Process A is mid-migration at version 15 -> 16!
	procB := exec.Command(os.Args[0], "-test.run=^TestSQLiteMigrationChildHelper$")
	procB.Env = append(os.Environ(),
		"OPSHUB_TEST_MIGRATE_CHILD_DB="+dbPath,
		"OPSHUB_TEST_MIGRATE_CHILD_MODE=reset-password",
	)
	bDone := make(chan struct {
		out []byte
		err error
	}, 1)
	go func() {
		out, err := procB.CombinedOutput()
		bDone <- struct {
			out []byte
			err error
		}{out: out, err: err}
	}()

	// Process B must stay blocked while Process A holds the migration lock.
	select {
	case res := <-bDone:
		t.Fatalf("Process B returned while Process A still held migration lock! err=%v\n%s", res.err, string(res.out))
	case <-time.After(200 * time.Millisecond):
	}

	// Release Process A to finish migrations 16..43 and unlock.
	if err := os.WriteFile(resumeFile, []byte("go"), 0o600); err != nil {
		t.Fatalf("write resumeFile: %v", err)
	}

	resA := <-aDone
	if resA.err != nil {
		t.Fatalf("Process A failed: %v\n%s", resA.err, string(resA.out))
	}
	resB := <-bDone
	if resB.err != nil {
		t.Fatalf("Process B failed: %v\n%s", resB.err, string(resB.out))
	}

	verifyMigratedSchema(t, dbPath)
}

// TestSQLiteMigrationMultiHandleConcurrency launches 12 concurrent goroutines
// opening independent Store instances against a single empty SQLite DB with a
// deliberate slow window at migration 16, exercising both in-process and file
// locking under -race.
func TestSQLiteMigrationMultiHandleConcurrency(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "multi_handle.db")

	var mig16Runs atomic.Int32
	hook := func(ver int) {
		if ver == 16 {
			mig16Runs.Add(1)
			time.Sleep(80 * time.Millisecond)
		}
	}
	testBeforeMigrationHook.Store(&hook)
	t.Cleanup(func() { testBeforeMigrationHook.Store(nil) })

	const goroutines = 12
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	start := make(chan struct{})

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			st, err := Open(dbPath)
			if err != nil {
				errs <- fmt.Errorf("goroutine %d Open: %w", idx, err)
				return
			}
			defer st.Close()
			if _, err := st.CountUsers(context.Background()); err != nil {
				errs <- fmt.Errorf("goroutine %d CountUsers: %w", idx, err)
			}
		}(i)
	}

	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatal(err)
	}
	if got := mig16Runs.Load(); got != 1 {
		t.Fatalf("migration 16 executed %d times across %d concurrent openers, want exactly 1", got, goroutines)
	}
	verifyMigratedSchema(t, dbPath)
}

// TestSQLiteMigrationRollbackAtomicity verifies that a failing migration rolls
// back both its partial DDL and its schema_version insert atomically, allowing
// a subsequent Open to succeed cleanly without leaving orphan tables.
func TestSQLiteMigrationRollbackAtomicity(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "rollback_atomicity.db")

	// Inject a failing synthetic migration at the end of migrations slice.
	orig := migrations
	broken := append(append([]string(nil), orig...), `
		CREATE TABLE rollback_probe_table (id INTEGER PRIMARY KEY);
		CREATE TABLE rollback_probe_table (id INTEGER PRIMARY KEY);
	`)
	migrations = broken
	t.Cleanup(func() { migrations = orig })

	if _, err := Open(dbPath); err == nil {
		t.Fatal("expected broken synthetic migration to fail")
	}

	// Restore clean migrations and verify neither rollback_probe_table nor the
	// failed version number was committed.
	migrations = orig
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("recovery Open after rollback failed: %v", err)
	}
	defer st.Close()

	var probeExists int
	if err := st.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='rollback_probe_table'`).Scan(&probeExists); err != nil {
		t.Fatalf("check rollback_probe_table: %v", err)
	}
	if probeExists != 0 {
		t.Fatalf("expected rollback_probe_table to be rolled back atomically, found %d", probeExists)
	}
	var ver int
	if err := st.db.QueryRowContext(context.Background(), `SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&ver); err != nil {
		t.Fatalf("query schema_version: %v", err)
	}
	if ver != len(orig) {
		t.Fatalf("schema_version=%d want %d", ver, len(orig))
	}
}

// TestSQLiteFilePermissionsHardened0600 verifies that opening a SQLite store
// creates/tightens opshub.db and its companion -wal, -shm, and .migrate.lock
// files to mode 0600 (even when pre-existing files had looser 0644 perms).
func TestSQLiteFilePermissionsHardened0600(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "opshub.db")

	// Pre-create loose 0644 file to verify existing installations are also tightened.
	if err := os.WriteFile(dbPath, nil, 0o644); err != nil {
		t.Fatalf("precreate db: %v", err)
	}
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Perform a write to ensure -wal/-shm are materialized if WAL is active.
	if _, err := st.CreateUser(context.Background(), "perm-admin", "hash"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	for _, candidate := range []string{dbPath, dbPath + ".migrate.lock", dbPath + "-wal", dbPath + "-shm"} {
		info, err := os.Stat(candidate)
		if err != nil {
			if os.IsNotExist(err) && (strings.HasSuffix(candidate, "-wal") || strings.HasSuffix(candidate, "-shm")) {
				continue
			}
			t.Fatalf("stat %s: %v", candidate, err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("%s mode=%#o, want 0600", candidate, mode)
		}
	}
}
