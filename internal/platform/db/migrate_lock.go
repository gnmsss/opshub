package db

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
)

var (
	sqliteMemLocksMu sync.Mutex
	sqliteMemLocks   = map[string]chan struct{}{}
)

func sqliteInProcessSem(key string) chan struct{} {
	sqliteMemLocksMu.Lock()
	defer sqliteMemLocksMu.Unlock()
	sem, ok := sqliteMemLocks[key]
	if !ok {
		sem = make(chan struct{}, 1)
		sqliteMemLocks[key] = sem
	}
	return sem
}

// sqliteLockTarget resolves the in-process serialization key and optional
// on-disk lockfile path for a SQLite database path/DSN.
// In-memory SQLite databases receive only an in-process key (lockFile == "").
func sqliteLockTarget(dbPath string, sqlDB *sql.DB) (key string, lockFile string) {
	raw := strings.TrimSpace(dbPath)
	if raw == "" || raw == ":memory:" {
		return fmt.Sprintf("memory:%p", sqlDB), ""
	}
	clean := raw
	query := ""
	if strings.HasPrefix(strings.ToLower(clean), "file:") {
		clean = clean[len("file:"):]
	}
	if idx := strings.IndexByte(clean, '?'); idx >= 0 {
		query = strings.ToLower(clean[idx+1:])
		clean = clean[:idx]
	}
	if clean == "" || clean == ":memory:" || strings.Contains(query, "mode=memory") {
		return "memory:" + raw, ""
	}
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	} else {
		clean = filepath.Clean(clean)
	}
	lockFile = clean + ".migrate.lock"
	return lockFile, lockFile
}

// AcquireMigrationLock acquires an exclusive cross-process and cross-connection
// migration lock and returns a single pinned *Conn plus a release function that
// closes the connection and releases all locks in the proper order.
//
//   - On SQLite, an in-process lock and an OS-level flock on
//     "<dbPath>.migrate.lock" (for file-backed DBs) are acquired BEFORE opening
//     the pinned SQLite connection, preventing both concurrent schema-version
//     TOCTOU races and startup PRAGMA journal_mode(WAL) SQLITE_BUSY contention.
//   - On PostgreSQL, a single pinned *Conn is acquired and locked via
//     pg_advisory_lock(pgAdvisoryKey), and release() executes
//     pg_advisory_unlock(pgAdvisoryKey) on that exact same connection before
//     closing it (zero connection-pool lock leaks).
func (d *DB) AcquireMigrationLock(ctx context.Context, pgAdvisoryKey int64) (*Conn, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if d.dialect == DialectPostgres {
		conn, err := d.Conn(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("acquire migration connection: %w", err)
		}
		if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(?)`, pgAdvisoryKey); err != nil {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("acquire postgres advisory lock: %w", err)
		}
		var once sync.Once
		release := func() {
			once.Do(func() {
				var released bool
				_ = conn.QueryRowContext(context.Background(), `SELECT pg_advisory_unlock(?)`, pgAdvisoryKey).Scan(&released)
				_ = conn.Close()
			})
		}
		return conn, release, nil
	}

	key, lockFile := sqliteLockTarget(d.sqlitePath, d.sqlDB)
	sem := sqliteInProcessSem(key)
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("acquire sqlite in-process migration lock: %w", ctx.Err())
	}

	var unlockFile func()
	if lockFile != "" {
		var err error
		unlockFile, err = acquireFileLock(ctx, lockFile)
		if err != nil {
			<-sem
			return nil, nil, fmt.Errorf("acquire sqlite migration file lock %s: %w", lockFile, err)
		}
		if err := EnsureSQLiteFilePrivate(d.sqlitePath, true); err != nil {
			unlockFile()
			<-sem
			return nil, nil, fmt.Errorf("harden sqlite file permissions: %w", err)
		}
	}

	conn, err := d.Conn(ctx)
	if err != nil {
		if unlockFile != nil {
			unlockFile()
		}
		<-sem
		return nil, nil, fmt.Errorf("acquire migration connection: %w", err)
	}
	if lockFile != "" {
		_ = TightenSQLitePermissions(d.sqlitePath)
	}

	var once sync.Once
	release := func() {
		once.Do(func() {
			_ = conn.Close()
			if lockFile != "" {
				_ = TightenSQLitePermissions(d.sqlitePath)
			}
			if unlockFile != nil {
				unlockFile()
			}
			<-sem
		})
	}
	return conn, release, nil
}
