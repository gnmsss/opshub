// Package db provides portable SQL dialect helpers (placeholder rebinding,
// portable UPSERT generation, and thin DB/Tx wrappers) shared between SQLite
// and PostgreSQL across OpsHub 1.0 bounded contexts.
package db

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Dialect identifies the SQL backend dialect.
type Dialect string

const (
	DialectSQLite   Dialect = "sqlite"
	DialectPostgres Dialect = "postgres"
)

var sqlIdentRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// Rebind converts '?' bind placeholders into dialect-native placeholders:
//   - SQLite:   '?' (unchanged)
//   - Postgres: '$1', '$2', ...
//
// Question marks inside single-quoted string literals ('...'), double-quoted
// identifiers ("..."), line comments (-- ...\n), and block comments (/* ... */)
// are preserved verbatim.
func Rebind(dialect Dialect, query string) string {
	if dialect != DialectPostgres {
		return query
	}
	if !strings.ContainsRune(query, '?') {
		return query
	}
	var out strings.Builder
	out.Grow(len(query) + 16)
	param := 1
	n := len(query)
	for i := 0; i < n; i++ {
		ch := query[i]
		switch ch {
		case '\'':
			out.WriteByte(ch)
			i++
			for i < n {
				out.WriteByte(query[i])
				if query[i] == '\'' {
					if i+1 < n && query[i+1] == '\'' {
						i++
						out.WriteByte(query[i])
					} else {
						break
					}
				}
				i++
			}
		case '"':
			out.WriteByte(ch)
			i++
			for i < n {
				out.WriteByte(query[i])
				if query[i] == '"' {
					if i+1 < n && query[i+1] == '"' {
						i++
						out.WriteByte(query[i])
					} else {
						break
					}
				}
				i++
			}
		case '-':
			if i+1 < n && query[i+1] == '-' {
				out.WriteString("--")
				i += 2
				for i < n && query[i] != '\n' {
					out.WriteByte(query[i])
					i++
				}
				if i < n {
					out.WriteByte(query[i])
				}
			} else {
				out.WriteByte(ch)
			}
		case '/':
			if i+1 < n && query[i+1] == '*' {
				out.WriteString("/*")
				i += 2
				for i < n {
					if query[i] == '*' && i+1 < n && query[i+1] == '/' {
						out.WriteString("*/")
						i++
						break
					}
					out.WriteByte(query[i])
					i++
				}
			} else {
				out.WriteByte(ch)
			}
		case '?':
			out.WriteByte('$')
			out.WriteString(strconv.Itoa(param))
			param++
		default:
			out.WriteByte(ch)
		}
	}
	return out.String()
}

func validateIdentifiers(kind string, cols []string) error {
	for _, c := range cols {
		if !sqlIdentRe.MatchString(c) {
			return fmt.Errorf("db: invalid %s identifier %q", kind, c)
		}
	}
	return nil
}

// UpsertClause returns a portable SQLite & PostgreSQL ON CONFLICT clause:
//   - If updateCols is non-empty:
//     ON CONFLICT (c1, c2) DO UPDATE SET u1 = EXCLUDED.u1, u2 = EXCLUDED.u2
//   - If updateCols is empty:
//     ON CONFLICT (c1, c2) DO NOTHING
func UpsertClause(_ Dialect, conflictCols, updateCols []string) (string, error) {
	if len(conflictCols) == 0 {
		return "", fmt.Errorf("db: conflict columns are required")
	}
	if err := validateIdentifiers("conflict column", conflictCols); err != nil {
		return "", err
	}
	if err := validateIdentifiers("update column", updateCols); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("ON CONFLICT (")
	b.WriteString(strings.Join(conflictCols, ", "))
	b.WriteString(") ")
	if len(updateCols) == 0 {
		b.WriteString("DO NOTHING")
		return b.String(), nil
	}
	b.WriteString("DO UPDATE SET ")
	for i, col := range updateCols {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(col)
		b.WriteString(" = EXCLUDED.")
		b.WriteString(col)
	}
	return b.String(), nil
}

// UpsertSQL builds a complete portable INSERT ... ON CONFLICT (...) DO UPDATE/NOTHING
// statement with dialect-rebound bind placeholders.
func UpsertSQL(dialect Dialect, table string, insertCols, conflictCols, updateCols []string) (string, error) {
	if !sqlIdentRe.MatchString(table) {
		return "", fmt.Errorf("db: invalid table identifier %q", table)
	}
	if len(insertCols) == 0 {
		return "", fmt.Errorf("db: insert columns are required")
	}
	if err := validateIdentifiers("insert column", insertCols); err != nil {
		return "", err
	}
	clause, err := UpsertClause(dialect, conflictCols, updateCols)
	if err != nil {
		return "", err
	}
	placeholders := make([]string, len(insertCols))
	for i := range placeholders {
		placeholders[i] = "?"
	}
	stmt := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s) %s",
		table,
		strings.Join(insertCols, ", "),
		strings.Join(placeholders, ", "),
		clause,
	)
	return Rebind(dialect, stmt), nil
}

// Queryer abstracts *DB and *Tx for portable repository queries.
type Queryer interface {
	Dialect() Dialect
	Rebind(query string) string
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// DB wraps *sql.DB with automatic dialect-aware placeholder rebinding.
type DB struct {
	sqlDB      *sql.DB
	dialect    Dialect
	sqlitePath string
}

// Wrap constructs a dialect-aware DB wrapper around an existing *sql.DB.
func Wrap(sqlDB *sql.DB, dialect Dialect) *DB {
	if dialect == "" {
		dialect = DialectSQLite
	}
	return &DB{sqlDB: sqlDB, dialect: dialect}
}

func (d *DB) SQL() *sql.DB           { return d.sqlDB }
func (d *DB) Dialect() Dialect       { return d.dialect }
func (d *DB) SQLitePath() string     { return d.sqlitePath }
func (d *DB) Rebind(q string) string { return Rebind(d.dialect, q) }

func (d *DB) Exec(query string, args ...any) (sql.Result, error) {
	return d.sqlDB.Exec(d.Rebind(query), args...)
}

func (d *DB) Query(query string, args ...any) (*sql.Rows, error) {
	return d.sqlDB.Query(d.Rebind(query), args...)
}

func (d *DB) QueryRow(query string, args ...any) *sql.Row {
	return d.sqlDB.QueryRow(d.Rebind(query), args...)
}

func (d *DB) Begin() (*Tx, error) {
	tx, err := d.sqlDB.Begin()
	if err != nil {
		return nil, err
	}
	return &Tx{tx: tx, dialect: d.dialect}, nil
}

func (d *DB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return d.sqlDB.ExecContext(ctx, d.Rebind(query), args...)
}

func (d *DB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return d.sqlDB.QueryContext(ctx, d.Rebind(query), args...)
}

func (d *DB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return d.sqlDB.QueryRowContext(ctx, d.Rebind(query), args...)
}

// InsertReturningID executes an INSERT statement and returns the generated integer
// key column value portably across SQLite (LastInsertId) and PostgreSQL (RETURNING).
func (d *DB) InsertReturningID(ctx context.Context, query, idCol string, args ...any) (int64, error) {
	return insertReturningID(ctx, d, query, idCol, args...)
}

func (d *DB) BeginTx(ctx context.Context, opts *sql.TxOptions) (*Tx, error) {
	tx, err := d.sqlDB.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &Tx{tx: tx, dialect: d.dialect}, nil
}

// Conn returns a single pinned *Conn from the pool with dialect-aware rebinding.
// Use this for PostgreSQL session-scoped operations such as pg_advisory_lock
// so lock acquisition, work, and pg_advisory_unlock execute on the exact same
// physical database connection.
func (d *DB) Conn(ctx context.Context) (*Conn, error) {
	c, err := d.sqlDB.Conn(ctx)
	if err != nil {
		return nil, err
	}
	return &Conn{conn: c, dialect: d.dialect}, nil
}

func (d *DB) Close() error { return d.sqlDB.Close() }

// Conn wraps a single pinned *sql.Conn with automatic dialect-aware placeholder rebinding.
type Conn struct {
	conn    *sql.Conn
	dialect Dialect
}

func (c *Conn) Dialect() Dialect       { return c.dialect }
func (c *Conn) Rebind(q string) string { return Rebind(c.dialect, q) }

func (c *Conn) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return c.conn.ExecContext(ctx, c.Rebind(query), args...)
}

func (c *Conn) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return c.conn.QueryContext(ctx, c.Rebind(query), args...)
}

func (c *Conn) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return c.conn.QueryRowContext(ctx, c.Rebind(query), args...)
}

func (c *Conn) BeginTx(ctx context.Context, opts *sql.TxOptions) (*Tx, error) {
	tx, err := c.conn.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &Tx{tx: tx, dialect: c.dialect}, nil
}

func (c *Conn) Close() error { return c.conn.Close() }

// Tx wraps *sql.Tx with automatic dialect-aware placeholder rebinding.
type Tx struct {
	tx      *sql.Tx
	dialect Dialect
}

func (t *Tx) Dialect() Dialect       { return t.dialect }
func (t *Tx) Rebind(q string) string { return Rebind(t.dialect, q) }

func (t *Tx) Exec(query string, args ...any) (sql.Result, error) {
	return t.tx.Exec(t.Rebind(query), args...)
}

func (t *Tx) Query(query string, args ...any) (*sql.Rows, error) {
	return t.tx.Query(t.Rebind(query), args...)
}

func (t *Tx) QueryRow(query string, args ...any) *sql.Row {
	return t.tx.QueryRow(t.Rebind(query), args...)
}

func (t *Tx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return t.tx.ExecContext(ctx, t.Rebind(query), args...)
}

func (t *Tx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return t.tx.QueryContext(ctx, t.Rebind(query), args...)
}

func (t *Tx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return t.tx.QueryRowContext(ctx, t.Rebind(query), args...)
}

// InsertReturningID executes an INSERT statement within tx and returns the
// generated integer key column value portably across SQLite and PostgreSQL.
func (t *Tx) InsertReturningID(ctx context.Context, query, idCol string, args ...any) (int64, error) {
	return insertReturningID(ctx, t, query, idCol, args...)
}

// AdvisoryXactLock acquires a PostgreSQL transaction-scoped advisory lock
// (automatically released on Commit or Rollback) to serialize cross-replica
// quota checks or critical mutations. On SQLite it is a no-op.
func (t *Tx) AdvisoryXactLock(ctx context.Context, key int64) error {
	if t.dialect != DialectPostgres {
		return nil
	}
	_, err := t.ExecContext(ctx, `SELECT pg_advisory_xact_lock(?)`, key)
	return err
}

func (t *Tx) Commit() error   { return t.tx.Commit() }
func (t *Tx) Rollback() error { return t.tx.Rollback() }

func insertReturningID(ctx context.Context, q Queryer, query, idCol string, args ...any) (int64, error) {
	if !sqlIdentRe.MatchString(idCol) {
		return 0, fmt.Errorf("db: invalid returning column identifier %q", idCol)
	}
	if q.Dialect() == DialectPostgres {
		trimmed := strings.TrimRight(strings.TrimSpace(query), ";")
		var id int64
		if err := q.QueryRowContext(ctx, trimmed+" RETURNING "+idCol, args...).Scan(&id); err != nil {
			return 0, err
		}
		return id, nil
	}
	res, err := q.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}
