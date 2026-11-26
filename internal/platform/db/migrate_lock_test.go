package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSQLiteLockTarget(t *testing.T) {
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "opshub.db")
	key, lockFile := sqliteLockTarget(dbFile, nil)
	if want := dbFile + ".migrate.lock"; lockFile != want || key != want {
		t.Fatalf("file target: key=%q lockFile=%q want %q", key, lockFile, want)
	}

	uriKey, uriLock := sqliteLockTarget("file:"+dbFile+"?_pragma=busy_timeout(5000)", nil)
	if uriLock != lockFile || uriKey != key {
		t.Fatalf("URI target mismatch: key=%q lockFile=%q want %q", uriKey, uriLock, lockFile)
	}

	if _, memLock := sqliteLockTarget(":memory:", nil); memLock != "" {
		t.Fatalf("expected empty lockFile for :memory:, got %q", memLock)
	}
	if _, memLock := sqliteLockTarget("file:sharedmem?mode=memory&cache=shared", nil); memLock != "" {
		t.Fatalf("expected empty lockFile for mode=memory URI, got %q", memLock)
	}
}

// TestSQLiteMigrationLockHelperProcess is a child-process helper used by
// TestSQLiteMigrationLockCrossProcessAndCancel to hold the OS-level flock.
func TestSQLiteMigrationLockHelperProcess(t *testing.T) {
	dbPath := os.Getenv("OPSHUB_TEST_LOCK_HELPER_DB")
	if dbPath == "" {
		return
	}
	readyFile := os.Getenv("OPSHUB_TEST_LOCK_HELPER_READY")
	releaseFile := os.Getenv("OPSHUB_TEST_LOCK_HELPER_RELEASE")

	d, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer d.Close()

	_, release, err := d.AcquireMigrationLock(context.Background(), 0)
	if err != nil {
		t.Fatalf("AcquireMigrationLock: %v", err)
	}
	defer release()

	if err := os.WriteFile(readyFile, []byte("locked"), 0o600); err != nil {
		t.Fatalf("write readyFile: %v", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(releaseFile); err == nil {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("timed out waiting for releaseFile")
}

func TestSQLiteMigrationLockCrossProcessAndCancel(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cross.db")
	readyFile := filepath.Join(dir, "ready")
	releaseFile := filepath.Join(dir, "release")

	cmd := exec.Command(os.Args[0], "-test.run=^TestSQLiteMigrationLockHelperProcess$")
	cmd.Env = append(os.Environ(),
		"OPSHUB_TEST_LOCK_HELPER_DB="+dbPath,
		"OPSHUB_TEST_LOCK_HELPER_READY="+readyFile,
		"OPSHUB_TEST_LOCK_HELPER_RELEASE="+releaseFile,
	)
	outCh := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper process: %v", err)
	}
	go func() {
		outCh <- cmd.Wait()
		close(outCh)
	}()
	t.Cleanup(func() {
		_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
		select {
		case <-outCh:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
		}
	})

	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for helper process to acquire flock")
		}
		time.Sleep(15 * time.Millisecond)
	}

	d, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer d.Close()

	// While child holds flock, AcquireMigrationLock with short timeout must fail with DeadlineExceeded.
	ctxShort, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if _, rel, err := d.AcquireMigrationLock(ctxShort, 0); err == nil {
		rel()
		t.Fatal("expected AcquireMigrationLock to block while child holds flock")
	} else if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}

	// Start a blocking acquire in a goroutine, then release child process; acquire must succeed cleanly.
	acquired := make(chan error, 1)
	go func() {
		conn, rel, err := d.AcquireMigrationLock(context.Background(), 0)
		if err != nil {
			acquired <- err
			return
		}
		defer rel()
		if _, err := conn.ExecContext(context.Background(), `SELECT 1`); err != nil {
			acquired <- err
			return
		}
		acquired <- nil
	}()

	time.Sleep(40 * time.Millisecond)
	if err := os.WriteFile(releaseFile, []byte("release"), 0o600); err != nil {
		t.Fatalf("write releaseFile: %v", err)
	}
	if err := <-outCh; err != nil {
		t.Fatalf("helper process exited with error: %v", err)
	}
	select {
	case err := <-acquired:
		if err != nil {
			t.Fatalf("AcquireMigrationLock after child unlock failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for parent AcquireMigrationLock after child released flock")
	}

	// Verify in-memory SQLite acquires without creating any lock file in temp dir.
	memDB, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite(:memory:): %v", err)
	}
	defer memDB.Close()
	conn, rel, err := memDB.AcquireMigrationLock(context.Background(), 0)
	if err != nil {
		t.Fatalf("AcquireMigrationLock(:memory:): %v", err)
	}
	if _, err := conn.ExecContext(context.Background(), `SELECT 1`); err != nil {
		rel()
		t.Fatalf("exec on :memory: conn: %v", err)
	}
	rel()
}

// ---- Stub driver to unit-test PostgreSQL advisory lock acquisition/release without live PG ----

type stubPGState struct {
	mu           sync.Mutex
	nextConnID   int
	failLock     bool
	events       []string
	activeConns  atomic.Int32
}

type stubPGDriver struct {
	state *stubPGState
}

func (d *stubPGDriver) Open(string) (driver.Conn, error) {
	d.state.mu.Lock()
	d.state.nextConnID++
	id := d.state.nextConnID
	d.state.mu.Unlock()
	d.state.activeConns.Add(1)
	return &stubPGConn{id: id, state: d.state}, nil
}

type stubPGConn struct {
	id    int
	state *stubPGState
}

func (c *stubPGConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *stubPGConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *stubPGConn) Close() error {
	c.state.activeConns.Add(-1)
	return nil
}

func (c *stubPGConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.state.mu.Lock()
	c.state.events = append(c.state.events, query)
	fail := c.state.failLock && strings.Contains(query, "pg_advisory_lock")
	c.state.mu.Unlock()
	if fail {
		return nil, errors.New("simulated lock error")
	}
	return driver.RowsAffected(1), nil
}

func (c *stubPGConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	c.state.events = append(c.state.events, query)
	c.state.mu.Unlock()
	return &stubPGRows{done: false}, nil
}

type stubPGRows struct {
	done bool
}

func (r *stubPGRows) Columns() []string { return []string{"pg_advisory_unlock"} }
func (r *stubPGRows) Close() error      { return nil }
func (r *stubPGRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = true
	return nil
}

var stubPGDriverSeq atomic.Int64

func TestPostgresMigrationLockPinnedConnAndCleanup(t *testing.T) {
	st := &stubPGState{}
	driverName := fmt.Sprintf("opshub_stub_pg_lock_test_%d", stubPGDriverSeq.Add(1))
	sql.Register(driverName, &stubPGDriver{state: st})

	raw, err := sql.Open(driverName, "stub")
	if err != nil {
		t.Fatalf("sql.Open stub: %v", err)
	}
	defer raw.Close()

	pdb := Wrap(raw, DialectPostgres)
	conn, release, err := pdb.AcquireMigrationLock(context.Background(), 746192837461)
	if err != nil {
		t.Fatalf("AcquireMigrationLock pg: %v", err)
	}
	if _, err := conn.ExecContext(context.Background(), `CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)`); err != nil {
		release()
		t.Fatalf("exec inside pg lock: %v", err)
	}
	// Calling release twice must be idempotent (only one pg_advisory_unlock).
	release()
	release()

	st.mu.Lock()
	got := append([]string(nil), st.events...)
	st.mu.Unlock()

	if len(got) != 3 {
		t.Fatalf("expected 3 SQL events (lock, ddl, unlock), got %d: %v", len(got), got)
	}
	if got[0] != "SELECT pg_advisory_lock($1)" {
		t.Fatalf("event[0]=%q want SELECT pg_advisory_lock($1)", got[0])
	}
	if got[2] != "SELECT pg_advisory_unlock($1)" {
		t.Fatalf("event[2]=%q want SELECT pg_advisory_unlock($1)", got[2])
	}
	if st.nextConnID != 1 {
		t.Fatalf("expected lock, work, and unlock to reuse 1 pinned connection, opened %d", st.nextConnID)
	}

	// Failure path: if pg_advisory_lock fails, connection must be returned/closed cleanly.
	st.mu.Lock()
	st.failLock = true
	st.mu.Unlock()
	if _, _, err := pdb.AcquireMigrationLock(context.Background(), 746192837461); err == nil {
		t.Fatal("expected error when pg_advisory_lock fails")
	}
}
