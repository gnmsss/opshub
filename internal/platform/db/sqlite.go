package db

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// SQLiteDSN formats a SQLite connection DSN with OpsHub's standard WAL,
// foreign_keys, and busy_timeout pragmas.
func SQLiteDSN(path string) string {
	return fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)", path)
}

// sqliteResolvedFilePath returns the filesystem path for a file-backed SQLite
// path/DSN, or "" for in-memory databases.
func sqliteResolvedFilePath(path string) string {
	raw := strings.TrimSpace(path)
	if raw == "" || raw == ":memory:" {
		return ""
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
		return ""
	}
	if abs, err := filepath.Abs(clean); err == nil {
		return abs
	}
	return filepath.Clean(clean)
}

// EnsureSQLiteFilePrivate pre-creates a missing file-backed SQLite database
// file with mode 0600 and tightens the DB file plus its -wal, -shm, and
// .migrate.lock companions to 0600 so non-owner local users cannot read it.
func EnsureSQLiteFilePrivate(path string, createIfMissing bool) error {
	filePath := sqliteResolvedFilePath(path)
	if filePath == "" {
		return nil
	}
	if createIfMissing {
		f, err := os.OpenFile(filePath, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return TightenSQLitePermissions(filePath)
}

// TightenSQLitePermissions sets mode 0600 on an existing file-backed SQLite
// database and its companion -wal, -shm, and .migrate.lock files.
func TightenSQLitePermissions(path string) error {
	filePath := sqliteResolvedFilePath(path)
	if filePath == "" {
		return nil
	}
	var firstErr error
	for _, candidate := range []string{
		filePath,
		filePath + "-wal",
		filePath + "-shm",
		filePath + ".migrate.lock",
	} {
		if err := os.Chmod(candidate, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// OpenSQLite opens a SQLite database with OpsHub's standard concurrency and
// pragma configuration.
func OpenSQLite(path string) (*DB, error) {
	if err := TightenSQLitePermissions(path); err != nil {
		return nil, fmt.Errorf("tighten sqlite permissions: %w", err)
	}
	raw, err := sql.Open("sqlite", SQLiteDSN(path))
	if err != nil {
		return nil, err
	}
	raw.SetMaxOpenConns(1)
	d := Wrap(raw, DialectSQLite)
	d.sqlitePath = path
	return d, nil
}
