package store

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPostgresBackupSourceRevisionMigrateAndPersist(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "pre-source-revision.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_version (version INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	previous := slices.Index(migrations, postgresBackupSourceRevisionMigration)
	if previous < 1 {
		t.Fatal("missing PostgreSQL source migration")
	}
	for i, migration := range migrations[:previous] {
		if _, err := db.ExecContext(ctx, migration); err != nil {
			t.Fatalf("previous migration %d: %v", i+1, err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO schema_version (version) VALUES (?);
	  INSERT INTO servers (id,name,secret_hash,created_at) VALUES ('fixture','fixture','fixture-not-secret',1);
	  INSERT INTO db_instances (id,server_id,name,type,mode,host,port,username,password,version,created_at)
	  VALUES (7,'fixture','old label','postgres','host','127.0.0.1',5432,'fixture-user','encrypted-fixture','fixture-v1',1),
	         (8,'fixture','other','mysql','host','127.0.0.2',3306,'fixture-user','encrypted-fixture','fixture-v1',2)`, previous); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	check := func(id, rev int64, host string) *DBInstance {
		t.Helper()
		row, err := s.GetDBInstance(ctx, id)
		if err != nil || row.PostgresBackupRevision != rev || row.Host != host || row.Password != "encrypted-fixture" {
			t.Fatal("unexpected source state (redacted)")
		}
		return row
	}
	source := check(7, 1, "127.0.0.1")
	source.Name, source.Version = "new label", "fixture-v2"
	if err := s.SaveDBInstance(ctx, source); err != nil {
		t.Fatal(err)
	}
	check(7, 1, "127.0.0.1")
	// Old writers that still use the ungated update syntax cannot skip the
	// revision. It advances on every effective PostgreSQL connection change.
	for _, host := range []string{"127.0.0.2", "127.0.0.1"} {
		if _, err := s.db.ExecContext(ctx, `UPDATE db_instances SET host=? WHERE id=7`, host); err != nil {
			t.Fatal(err)
		}
	}
	stored := check(7, 3, "127.0.0.1")
	raw, err := json.Marshal(stored)
	if err != nil || strings.Contains(string(raw), "revision") || strings.Contains(string(raw), "encrypted-fixture") {
		t.Fatal("internal configuration evidence leaked to API JSON")
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE db_instances SET host='127.0.0.3' WHERE id=8`); err != nil {
		t.Fatal(err)
	}
	check(8, 1, "127.0.0.3")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	check(7, 3, "127.0.0.1")
	// Exceeding the schema bound must roll back both the revision and
	// connection edit, rather than admit another change under the old identity.
	const max = 9007199254740991
	if _, err := s.db.ExecContext(ctx, `UPDATE db_instances SET postgres_backup_revision=? WHERE id=7`, max); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE db_instances SET host='127.0.0.5' WHERE id=7`); err == nil {
		t.Fatal("edit succeeded without an available source revision")
	}
	check(7, max, "127.0.0.1")
}
