package store

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestPostgresPublicationAtomicCompletionAndNoBackfill(t *testing.T) {
	ctx := t.Context()
	s, err := Open(filepath.Join(t.TempDir(), "publication.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	host := artifactTestServer(t, s, "synthetic-publication")
	inst := DBInstance{ServerID: host, Name: "fixture", Type: "postgres", Mode: "host", Host: "127.0.0.1", Port: 5432}
	if err := s.SaveDBInstance(ctx, &inst); err != nil {
		t.Fatal(err)
	}
	target := Storage{Name: "fixture", Type: "server", Config: StorageConfig{Dir: "/synthetic"}}
	if err := s.SaveStorage(ctx, &target); err != nil {
		t.Fatal(err)
	}
	base := "opshub-postgres-" + strings.Repeat("c", 32) + ".sql.gz"
	plan := BackupRecord{ServerID: host, Kind: "postgres", Source: BackupSource{InstanceID: inst.ID, Database: "fixture_db"}, StorageID: target.ID, Status: "running", StartedAt: 100}
	if id, err := s.BeginPostgresPublication(ctx, plan, 2, target.Revision, base); err == nil || id != 0 {
		t.Fatal("stale source reserved")
	}
	if id, err := s.BeginPostgresPublication(ctx, plan, 1, target.Revision+1, base); err == nil || id != 0 {
		t.Fatal("stale destination reserved")
	}
	id, err := s.BeginPostgresPublication(ctx, plan, 1, target.Revision, base)
	if err != nil || id < 1 {
		t.Fatal(err)
	}
	check := func(want string, size int64, digest string) {
		t.Helper()
		r, err := s.GetRecord(ctx, id)
		if err != nil || r.Status != want || r.Size != size || r.ArtifactSHA256 != "" || r.StorageRevision != 0 {
			t.Fatal("unexpected legacy record from SQL publication")
		}
		var version, sourceRev, storeRev, bytes int64
		var format, sum string
		err = s.db.QueryRowContext(ctx, `SELECT version,instance_revision,storage_revision,format,archive_bytes,archive_sha256 FROM postgres_backup_publications WHERE record_id=?`, id).
			Scan(&version, &sourceRev, &storeRev, &format, &bytes, &sum)
		if err != nil || version != 1 || sourceRev != 1 || storeRev != target.Revision || format != "pg_dump_plain_gzip" || bytes != size || sum != digest {
			t.Fatal("unexpected evidence state")
		}
	}
	check("running", 0, "")
	r := plan
	r.ID, r.Status, r.Location, r.Size, r.FinishedAt = id, "success", "/synthetic/"+base, 64, 101
	digest := strings.Repeat("1", 64)
	if s.SaveRecord(ctx, &r) == nil {
		t.Fatal("generic completion skipped publication evidence")
	}
	old := plan
	if err := s.SaveRecord(ctx, &old); err != nil {
		t.Fatal(err)
	}
	old.Status, old.Location, old.Size, old.FinishedAt = r.Status, r.Location, r.Size, r.FinishedAt
	if s.ConfirmPostgresPublication(ctx, old, 1, target.Revision, digest) == nil {
		t.Fatal("legacy record was backfilled")
	}
	if err := s.SaveRecord(ctx, &old); err != nil {
		t.Fatal("legacy completion behavior changed:", err)
	}
	for _, wrong := range []func(*BackupRecord){
		func(v *BackupRecord) { v.Source.Database = "different" },
		func(v *BackupRecord) { v.Location += "-different" },
		func(v *BackupRecord) { v.StartedAt++ },
		func(v *BackupRecord) { v.StorageID++ },
		func(v *BackupRecord) { v.ServerID = "different" },
	} {
		x := r
		wrong(&x)
		if s.ConfirmPostgresPublication(ctx, x, 1, target.Revision, digest) == nil {
			t.Fatal("wrong attempt completed")
		}
		check("running", 0, "")
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER fail_synthetic_before_completion BEFORE UPDATE OF status ON backup_records
	  WHEN NEW.status='success' BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END`); err != nil {
		t.Fatal(err)
	}
	if s.ConfirmPostgresPublication(ctx, r, 1, target.Revision, digest) == nil {
		t.Fatal("failed transaction reported success")
	}
	check("running", 0, "")
	if _, err := s.db.ExecContext(ctx, `DROP TRIGGER fail_synthetic_before_completion`); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmPostgresPublication(ctx, r, 1, target.Revision, digest); err != nil {
		t.Fatal(err)
	}
	check("success", 64, digest)
	if s.ConfirmPostgresPublication(ctx, r, 1, target.Revision, strings.Repeat("2", 64)) == nil {
		t.Fatal("duplicate receipt changed evidence")
	}
	check("success", 64, digest)
}
