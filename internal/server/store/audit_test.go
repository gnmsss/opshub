package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestAuditCompletionCASAndFaults(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	u, err := s.CreateUser(ctx, "audit", "hash")
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Exec(`CREATE TRIGGER fail_audit_start BEFORE INSERT ON audit_entries BEGIN SELECT RAISE(ABORT,'injected'); END`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.StartAuditEntry(ctx, u, "POST /test", ""); err == nil {
		t.Fatal("start accepted")
	}
	if _, err = s.db.Exec(`DROP TRIGGER fail_audit_start`); err != nil {
		t.Fatal(err)
	}
	id, err := s.StartAuditEntry(ctx, u, "POST /test", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`CREATE TRIGGER fail_audit_finish BEFORE UPDATE ON audit_entries BEGIN SELECT RAISE(ABORT,'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if err = s.CompleteAuditEntry(ctx, id, 200, "response_recorded"); err == nil {
		t.Fatal("finish accepted")
	}
	rows, err := s.ListAuditEntries(ctx, 0, 10)
	if err != nil || len(rows) != 1 || rows[0].Outcome != "pending" || rows[0].FinishedAt != 0 || rows[0].HTTPStatus != 0 {
		t.Fatalf("lost pending: %+v %v", rows, err)
	}
	if _, err = s.db.Exec(`DROP TRIGGER fail_audit_finish`); err != nil {
		t.Fatal(err)
	}
	if err = s.CompleteAuditEntry(ctx, id, 200, "interrupted"); err != nil {
		t.Fatal(err)
	}
	if err = s.FinishAuditEntry(ctx, id, 500); err == nil {
		t.Fatal("rewrote sealed outcome")
	}
	if err = s.CompleteAuditEntry(ctx, id+1, 200, "response_recorded"); err == nil {
		t.Fatal("missing ID accepted")
	}
	rows, err = s.ListAuditEntries(ctx, 0, 10)
	if err != nil || rows[0].Outcome != "interrupted" || rows[0].FinishedAt <= 0 || rows[0].HTTPStatus != 200 {
		t.Fatalf("bad completion %+v %v", rows, err)
	}
}

func TestAuditLegacyMigrationPreservesUncertainty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`CREATE TABLE schema_version(version INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err = db.Exec(migrations[i]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = db.Exec(`INSERT INTO schema_version VALUES(5); INSERT INTO audit_entries VALUES(1,10,1,'u','POST /x','',200),(2,11,1,'u','POST /y','',0)`); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows, err := s.ListAuditEntries(t.Context(), 0, 10)
	if err != nil || len(rows) != 2 || rows[0].Outcome != "pending" || rows[1].Outcome != "legacy_recorded" || rows[0].FinishedAt != 0 || rows[1].FinishedAt != 0 {
		t.Fatalf("fabricated old completion: %+v %v", rows, err)
	}
	if err = s.FinishAuditEntry(t.Context(), 1, 201); err == nil {
		t.Fatal("rewrote legacy")
	}
}
