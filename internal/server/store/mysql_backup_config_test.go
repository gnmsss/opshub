package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestMySQLBackupRevisionMigratesWithoutRewritingHistory(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "pre-mysql-backup-plan.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "CREATE TABLE schema_version(version INTEGER NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	previous := slices.Index(migrations, mysqlBackupSourceRevisionMigration)
	if previous < 1 {
		t.Fatal("missing MySQL source revision migration")
	}
	for i, migration := range migrations[:previous] {
		if _, err := db.ExecContext(ctx, migration); err != nil {
			t.Fatalf("migration %d: %v", i+1, err)
		}
	}
	if _, err := db.ExecContext(ctx, `
	  INSERT INTO schema_version (version) VALUES (?);
	  INSERT INTO servers (id,name,secret_hash,created_at) VALUES ('test-host','fixture','synthetic',1);
	  INSERT INTO db_instances (id,server_id,name,type,mode,host,port,username,password,version,created_at)
	  VALUES (7,'test-host','mysql','mysql','host','127.0.0.1',3306,'fixture-user','sealed-fixture','fixture-v1',1),
	         (8,'test-host','pg','postgres','host','127.0.0.1',5432,'fixture-user','sealed-fixture','fixture-v1',2);
	  INSERT INTO backup_records (id,server_id,kind,source,label,storage_id,location,size,status,started_at,finished_at,error)
	  VALUES (9,'test-host','mysql','{"instance_id":7,"database":"fixture"}','old',1,'/synthetic/old.sql.gz',5,'success',1,2,'')`, previous); err != nil {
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
	get := func(uintRev int64) *DBInstance {
		t.Helper()
		i, dst, err := s.ReadMySQLBackupConfiguration(ctx, "test-host", 7, 1)
		if err != nil || i.MySQLBackupRevision != uintRev || i.PostgresBackupRevision != 1 ||
			i.Host != "127.0.0.1" || i.Password != "sealed-fixture" || dst.ID != 1 || dst.Revision < 1 {
			t.Fatal("unexpected migrated configuration")
		}
		return i
	}
	inst := get(1)
	for _, attempt := range []struct {
		host       string
		instanceID int64
		storageID  int64
		want       error
	}{
		{"other-host", 7, 1, ErrMySQLBackupSource},
		{"test-host", 8, 1, ErrMySQLBackupSource},
		{"test-host", 7, 1000, ErrMySQLBackupStorage},
	} {
		i, d, err := s.ReadMySQLBackupConfiguration(ctx, attempt.host, attempt.instanceID, attempt.storageID)
		if !errors.Is(err, attempt.want) || i != nil || d != nil {
			t.Fatal("out-of-scope snapshot returned partial configuration", err)
		}
	}
	inst.Name, inst.Version = "renamed", "different display observation"
	if err := s.SaveDBInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	get(1)
	for _, edit := range []string{"127.0.0.2", "127.0.0.1"} {
		if _, err := s.db.ExecContext(ctx, "UPDATE db_instances SET host=? WHERE id=7", edit); err != nil {
			t.Fatal(err)
		}
	}
	after := get(3)
	encoded, err := json.Marshal(after)
	if err != nil || strings.Contains(string(encoded), "revision") || strings.Contains(string(encoded), "sealed-fixture") {
		t.Fatal("internal connection details exposed")
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE db_instances SET port=15432 WHERE id=8"); err != nil {
		t.Fatal(err)
	}
	pg, err := s.GetDBInstance(ctx, 8)
	if err != nil || pg.MySQLBackupRevision != 1 || pg.PostgresBackupRevision != 2 {
		t.Fatal("new trigger changed Postgres revision semantics")
	}
	row, err := s.GetRecord(ctx, 9)
	if err != nil || row.Status != "success" || row.Location != "/synthetic/old.sql.gz" ||
		row.Size != 5 || row.ArtifactSHA256 != "" || row.StorageRevision != 0 {
		t.Fatal("migration mutated/backfilled historical SQL backup record")
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	onDisk, _, err := reopened.ReadMySQLBackupConfiguration(ctx, "test-host", 7, 1)
	if err != nil || onDisk.MySQLBackupRevision != 3 {
		t.Fatal("reopened source lost binding revision")
	}
}
