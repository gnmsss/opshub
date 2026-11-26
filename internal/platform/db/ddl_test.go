package db

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestTranslateDDLPostgres(t *testing.T) {
	sqliteDDL := `
PRAGMA foreign_keys = ON;
CREATE TABLE users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	avatar BLOB,
	created_at INTEGER NOT NULL
);
CREATE TABLE metrics (
	server_id TEXT NOT NULL,
	ts INTEGER NOT NULL,
	PRIMARY KEY (server_id, ts)
) WITHOUT ROWID;
CREATE TABLE audit_entries (
	id INTEGER PRIMARY KEY,
	created_at INTEGER NOT NULL
);
CREATE TABLE channels (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL CHECK(length(CAST(name AS BLOB)) BETWEEN 1 AND 64)
);
INSERT INTO backup_storages (name, created_at) VALUES ('local', strftime('%s','now'));
CREATE TRIGGER test_trig BEFORE UPDATE OF mode ON servers WHEN NEW.mode IS NOT OLD.mode BEGIN SELECT RAISE(ABORT,'server mode immutable'); END;
`
	if got := TranslateDDL(DialectSQLite, sqliteDDL); got != sqliteDDL {
		t.Fatalf("SQLite TranslateDDL must be a no-op")
	}

	pg := TranslateDDL(DialectPostgres, sqliteDDL)
	mustContain := []string{
		"id BIGSERIAL PRIMARY KEY",
		"avatar BYTEA",
		"created_at BIGINT NOT NULL",
		"octet_length(name)",
		"CAST(EXTRACT(EPOCH FROM NOW()) AS BIGINT)",
		"CREATE OR REPLACE FUNCTION test_trig_fn() RETURNS TRIGGER",
		"NEW.mode IS DISTINCT FROM OLD.mode",
		"RAISE EXCEPTION 'server mode immutable'",
		"CREATE TRIGGER test_trig BEFORE UPDATE OF mode ON servers FOR EACH ROW EXECUTE FUNCTION test_trig_fn();",
	}
	for _, want := range mustContain {
		if !strings.Contains(pg, want) {
			t.Errorf("translated PG DDL missing %q\n--- got ---\n%s", want, pg)
		}
	}
	mustNotContain := []string{
		"PRAGMA",
		"AUTOINCREMENT",
		"WITHOUT ROWID",
		"strftime",
		"AS BLOB",
	}
	for _, bad := range mustNotContain {
		if strings.Contains(pg, bad) {
			t.Errorf("translated PG DDL still contains %q\n--- got ---\n%s", bad, pg)
		}
	}
}

func TestRedactDSN(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{
			in:   "postgres://opshub:super-secret-pw@db.internal:5432/opshub?sslmode=require",
			want: "postgres://opshub:REDACTED@db.internal:5432/opshub?sslmode=require",
		},
		{
			in:   "postgresql://opshub@localhost:5432/opshub?password=mysecret&sslmode=disable",
			want: "postgresql://opshub@localhost:5432/opshub?password=REDACTED&sslmode=disable",
		},
		{
			in:   "host=localhost port=5432 user=opshub password=topsecret dbname=opshub sslmode=disable",
			want: "host=localhost port=5432 user=opshub password=REDACTED dbname=opshub sslmode=disable",
		},
		{
			in:   "host=localhost password='my secret pw' dbname=opshub",
			want: "host=localhost password=REDACTED dbname=opshub",
		},
	}
	for _, tc := range cases {
		got := RedactDSN(tc.in)
		if got != tc.want {
			t.Errorf("RedactDSN(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if strings.Contains(got, "super-secret") || strings.Contains(got, "topsecret") || strings.Contains(got, "mysecret") || strings.Contains(got, "my secret pw") {
			t.Errorf("RedactDSN leaked secret in %q", got)
		}
	}
}

func TestInsertReturningIDSQLite(t *testing.T) {
	d, err := OpenSQLite(filepath.Join(t.TempDir(), "ret.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer d.Close()

	ctx := context.Background()
	if _, err := d.ExecContext(ctx, `CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	id1, err := d.InsertReturningID(ctx, `INSERT INTO items (name) VALUES (?)`, "id", "alpha")
	if err != nil || id1 != 1 {
		t.Fatalf("InsertReturningID 1: id=%d err=%v", id1, err)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	id2, err := tx.InsertReturningID(ctx, `INSERT INTO items (name) VALUES (?)`, "id", "beta")
	if err != nil || id2 != 2 {
		t.Fatalf("tx.InsertReturningID 2: id=%d err=%v", id2, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
}
