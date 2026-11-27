package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBackupArtifactEvidenceAtomic(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "synthetic.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h, other := artifactTestServer(t, s, "host-A"), artifactTestServer(t, s, "host-B")
	target := &Storage{Name: "synthetic target", Type: "server", Config: StorageConfig{Dir: "/synthetic/target-one", SecretKey: "synthetic-secret-not-in-record"}}
	if err := s.SaveStorage(ctx, target); err != nil || target.Revision != 1 {
		t.Fatalf("insert: %v", err)
	}
	selected, err := s.GetStorage(ctx, target.ID)
	if err != nil || selected.Revision != 1 {
		t.Fatalf("read revision: %v", err)
	}
	target.Config.Dir = "/synthetic/target-two"
	if err := s.SaveStorage(ctx, target); err != nil || target.Revision != 2 {
		t.Fatalf("advance revision: %v", err)
	}
	attempt := &BackupRecord{ServerID: h, StorageID: target.ID, Kind: "dir", Status: "running", StartedAt: 100}
	if err := s.SaveRecord(ctx, attempt); err != nil {
		t.Fatal(err)
	}
	done := *attempt
	done.Status, done.Location, done.Size, done.FinishedAt = "success", "/synthetic/target-one/synthetic.tar.gz", 128, 101
	done.ArtifactSHA256, done.StorageRevision = strings.Repeat("a", 64), selected.Revision
	for _, change := range []func(*BackupRecord){
		func(x *BackupRecord) { x.Status = "failed" },
		func(x *BackupRecord) { x.ArtifactSHA256 = "" },
		func(x *BackupRecord) { x.ArtifactSHA256 = strings.Repeat("G", 64) },
		func(x *BackupRecord) { x.StorageRevision = 3 },
		func(x *BackupRecord) { x.StorageRevision = -1 },
		func(x *BackupRecord) { x.StorageID++ },
		func(x *BackupRecord) { x.ServerID = other },
		func(x *BackupRecord) { x.Kind = "mysql" },
		func(x *BackupRecord) { x.StartedAt++ },
		func(x *BackupRecord) { x.FinishedAt = 99 },
		func(x *BackupRecord) { x.Size = 0 },
	} {
		bad := done
		change(&bad)
		if err := s.SaveRecord(ctx, &bad); err == nil {
			t.Fatal("invalid record completed")
		}
		r, err := s.GetRecord(ctx, attempt.ID)
		if err != nil || r.Status != "running" || r.Location != "" || r.Size != 0 || r.ArtifactSHA256 != "" || r.StorageRevision != 0 {
			t.Fatal("invalid evidence partly persisted")
		}
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER reject_fixture_success BEFORE UPDATE ON backup_records
		WHEN NEW.status='success' BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRecord(ctx, &done); err == nil {
		t.Fatal("injected write failure was not observed")
	}
	if got, err := s.GetRecord(ctx, done.ID); err != nil || got.Status != "running" || got.ArtifactSHA256 != "" || got.StorageRevision != 0 {
		t.Fatal("state after failed write")
	}
	if _, err := s.db.ExecContext(ctx, `DROP TRIGGER reject_fixture_success`); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRecord(ctx, &done); err != nil {
		t.Fatal(err)
	}
	done.ArtifactSHA256 = strings.Repeat("b", 64)
	if err := s.SaveRecord(ctx, &done); !errors.Is(err, ErrNotFound) {
		t.Fatalf("terminal replace: %v", err)
	}
	another := &BackupRecord{ServerID: h, StorageID: target.ID, Kind: "dir", Status: "running", StartedAt: 100}
	if err := s.SaveRecord(ctx, another); err != nil {
		t.Fatal(err)
	}
	another.Status, another.FinishedAt = "failed", 101
	if err := s.SaveRecord(ctx, another); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.GetRecord(ctx, attempt.ID)
	if err != nil || got.ArtifactSHA256 != strings.Repeat("a", 64) || got.StorageRevision != 1 || got.Status != "success" ||
		got.Location != done.Location || got.ServerID != h || got.StorageID != target.ID || got.Size != 128 {
		t.Fatal("completed evidence did not reopen as selected")
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), "synthetic-secret") || strings.Contains(string(raw), "target-two") {
		t.Fatal("storage configuration leaked to record")
	}
	failed, err := s.GetRecord(ctx, another.ID)
	if err != nil || failed.Status != "failed" || failed.ArtifactSHA256 != "" || failed.StorageRevision != 0 {
		t.Fatal("failed attempt was given evidence")
	}
}

func artifactTestServer(t *testing.T, s *Store, name string) string {
	t.Helper()
	ctx := t.Context()
	u, err := s.CreateUser(ctx, name, "synthetic-not-a-login")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.CreateEnrollToken(ctx, u.ID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	host, _, err := s.RegisterServer(ctx, tok, HostInfo{Hostname: name})
	if err != nil {
		t.Fatal(err)
	}
	return host.ID
}

func TestBackupArtifactEvidenceMigrationLeavesPriorRecordUnverified(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "prior-synthetic.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_version (version INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for i, migration := range migrations {
		if migration == backupArtifactEvidenceMigration {
			break
		}
		if _, err := db.ExecContext(ctx, migration); err != nil {
			t.Fatalf("fixture migration %d: %v", i+1, err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO schema_version(version) VALUES (?)`, i+1); err != nil {
			t.Fatal(err)
		}
	}
	// Seed with the columns that actually existed before this migration.
	const host = "prior-synthetic-host"
	if _, err := db.ExecContext(ctx, `INSERT INTO servers(id,name,secret_hash,created_at,mode)
	  VALUES (?, ?, 'synthetic', 100, 'agent')`, host, host); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO backup_records
	  (server_id,kind,source,label,storage_id,location,size,status,started_at,finished_at)
	  VALUES (?, 'dir','{}','fixture',1,'/prior/fixture.tar.gz',123,'success',100,101)`, host); err != nil {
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
	st, err := s.GetStorage(ctx, 1)
	if err != nil || st.Revision != 1 {
		t.Fatal("prior storage initial revision not available")
	}
	r, err := s.GetRecord(context.Background(), 1)
	if err != nil || r.ServerID != host || r.Location != "/prior/fixture.tar.gz" || r.Size != 123 ||
		r.Status != "success" || r.ArtifactSHA256 != "" || r.StorageRevision != 0 {
		t.Fatal("prior record changed or was given evidence")
	}
	r.ArtifactSHA256, r.StorageRevision = strings.Repeat("a", 64), 1
	if err := s.SaveRecord(ctx, r); !errors.Is(err, ErrNotFound) {
		t.Fatal("historical completion was changed")
	}
}

func TestSQLBackupRecordsCannotClaimDirectoryEvidence(t *testing.T) {
	ctx := t.Context()
	s, err := Open(filepath.Join(t.TempDir(), "synthetic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	host := artifactTestServer(t, s, "synthetic-sql-host")
	storage := &Storage{
		Name: "synthetic local backup", Type: "server",
		Config: StorageConfig{Dir: "/synthetic/local"},
	}
	if err := s.SaveStorage(ctx, storage); err != nil {
		t.Fatal(err)
	}
	// MySQL and MariaDB currently use the same mysql record kind.
	for _, kind := range []string{"postgres", "mysql"} {
		t.Run(kind, func(t *testing.T) {
			record := BackupRecord{
				ServerID: host, StorageID: storage.ID, Kind: kind, Status: "running", StartedAt: 100,
				Source: BackupSource{InstanceID: 7, Database: "synthetic"},
			}
			if err := s.SaveRecord(ctx, &record); err != nil {
				t.Fatal(err)
			}
			done := record
			done.Status, done.Location, done.Size, done.FinishedAt = "success", "/synthetic/local/dump.sql.gz", 128, 101
			wrong := done
			wrong.ArtifactSHA256, wrong.StorageRevision = strings.Repeat("a", 64), storage.Revision
			if err := s.SaveRecord(ctx, &wrong); err == nil {
				t.Fatal("SQL record claimed directory-only integrity evidence")
			}
			got, err := s.GetRecord(ctx, record.ID)
			if err != nil || *got != record {
				t.Fatal("rejected evidence changed the running record")
			}
			if err := s.SaveRecord(ctx, &done); err != nil {
				t.Fatal("legacy SQL backup success without evidence no longer works")
			}
			if err := s.SaveRecord(ctx, &wrong); err == nil {
				t.Fatal("historical SQL evidence was backfilled")
			}
			got, err = s.GetRecord(ctx, record.ID)
			if err != nil || *got != done {
				t.Fatal("stored SQL completion differed from the original non-evidenced record")
			}
		})
	}
}
