package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
)

const (
	defaultPGMaxOpenConns    = 25
	defaultPGMaxIdleConns    = 10
	defaultPGConnMaxLifetime = 30 * time.Minute
	defaultPGConnMaxIdleTime = 5 * time.Minute
)

// PostgresConfig holds connection pool tuning for PostgreSQL deployments.
type PostgresConfig struct {
	DSN             string
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	ConnMaxIdleTime time.Duration
	DriverName      string
}

// OpenPostgres opens a PostgreSQL database using the pgx/v5 database/sql driver
// (default "pgx"), configures production connection pooling, and verifies
// connectivity with PingContext.
func OpenPostgres(cfg PostgresConfig) (*DB, error) {
	if strings.TrimSpace(cfg.DSN) == "" {
		return nil, fmt.Errorf("db: postgres DSN is required")
	}
	driver := cfg.DriverName
	if driver == "" {
		driver = "pgx"
	}
	raw, err := sql.Open(driver, cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("db: open postgres (%s): %w", RedactDSN(cfg.DSN), err)
	}

	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = defaultPGMaxOpenConns
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = defaultPGMaxIdleConns
	}
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}
	maxLife := cfg.ConnMaxLifetime
	if maxLife <= 0 {
		maxLife = defaultPGConnMaxLifetime
	}
	maxIdleTime := cfg.ConnMaxIdleTime
	if maxIdleTime <= 0 {
		maxIdleTime = defaultPGConnMaxIdleTime
	}

	raw.SetMaxOpenConns(maxOpen)
	raw.SetMaxIdleConns(maxIdle)
	raw.SetConnMaxLifetime(maxLife)
	raw.SetConnMaxIdleTime(maxIdleTime)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := raw.PingContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("db: ping postgres (%s): %w", RedactDSN(cfg.DSN), err)
	}
	return Wrap(raw, DialectPostgres), nil
}

var kvPasswordRe = regexp.MustCompile(`(?i)(\bpassword\s*=\s*)('(?:\\'|[^'])*'|[^\s]+)`)

// RedactDSN masks embedded passwords in PostgreSQL URI or libpq key=value DSNs
// so startup logs and error messages never expose database credentials.
func RedactDSN(dsn string) string {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err == nil {
			if u.User != nil {
				if _, hasPw := u.User.Password(); hasPw {
					u.User = url.UserPassword(u.User.Username(), "REDACTED")
				}
			}
			q := u.Query()
			changed := false
			for k := range q {
				if strings.EqualFold(k, "password") {
					q.Set(k, "REDACTED")
					changed = true
				}
			}
			if changed {
				u.RawQuery = q.Encode()
			}
			return u.String()
		}
		// Fallback for malformed URL-like DSNs with user:pass@host
		if at := strings.LastIndex(trimmed, "@"); at > 0 {
			if schemeEnd := strings.Index(trimmed, "://"); schemeEnd >= 0 && schemeEnd+3 < at {
				creds := trimmed[schemeEnd+3 : at]
				if colon := strings.Index(creds, ":"); colon >= 0 {
					return trimmed[:schemeEnd+3] + creds[:colon] + ":REDACTED" + trimmed[at:]
				}
			}
		}
	}
	return kvPasswordRe.ReplaceAllString(trimmed, "${1}REDACTED")
}

// IsUniqueViolation reports whether err represents a UNIQUE or PRIMARY KEY
// constraint violation on either PostgreSQL (SQLSTATE 23505 via *pgconn.PgError)
// or SQLite.
func IsUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "PRIMARY KEY constraint failed") ||
		strings.Contains(msg, "constraint failed: UNIQUE")
}
