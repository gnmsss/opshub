package e2e

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"opshub/internal/server/backup"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func waitRecord(t *testing.T, st *store.Store, id int64) *store.BackupRecord {
	t.Helper()
	for i := 0; i < 100; i++ {
		r, err := st.GetRecord(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if r.Status != "running" {
			return r
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("backup did not finish")
	return nil
}

// TestDirBackupRestoreRetention backs up a directory to "server" storage
// through a real agent, restores it after deletion, and checks retention.
func TestDirBackupRestoreRetention(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux GNU ln -T and stat -c for the actual server-local publisher; simulated publication and retention tests are portable")
	}
	e := startServer(t)
	serverID, _ := connectAgent(t, e)
	ctx := context.Background()
	box, _ := secret.Open(t.TempDir())
	bk := backup.NewManager(e.store, e.hub, box, slog.New(slog.NewTextHandler(io.Discard, nil)))

	work := t.TempDir()
	src := filepath.Join(work, "site")
	os.MkdirAll(filepath.Join(src, "css"), 0o755)
	os.WriteFile(filepath.Join(src, "index.html"), []byte("<h1>你好</h1>"), 0o644)
	os.WriteFile(filepath.Join(src, "css", "a.css"), []byte("body{}"), 0o644)

	storage := &store.Storage{Name: "local", Type: "server", Config: store.StorageConfig{Dir: filepath.Join(work, "backups")}}
	if err := e.store.SaveStorage(ctx, storage); err != nil {
		t.Fatal(err)
	}
	job := &store.BackupJob{Name: "site", ServerID: serverID, Kind: "dir", Source: store.BackupSource{Path: src},
		StorageID: storage.ID, Schedule: store.Schedule{Kind: "daily", Hour: 3}, Keep: 2, Enabled: true}
	if err := e.store.SaveJob(ctx, job); err != nil {
		t.Fatal(err)
	}

	var recs []*store.BackupRecord
	for i := 0; i < 3; i++ {
		rec, err := bk.RunJob(ctx, job)
		if err != nil {
			t.Fatal(err)
		}
		r := waitRecord(t, e.store, rec.ID)
		if r.Status != "success" || r.Size == 0 {
			t.Fatalf("backup %d: %+v", i, r)
		}
		recs = append(recs, r)
		time.Sleep(1100 * time.Millisecond) // distinct timestamps in file names
	}
	time.Sleep(300 * time.Millisecond) // retention runs right after the record is saved

	// Retention: only the newest 2 remain, the oldest file is gone.
	left, _ := e.store.ListRecords(ctx, job.ID, 10)
	if len(left) != 2 || left[0].ID != recs[2].ID || left[1].ID != recs[1].ID {
		t.Fatalf("retention kept wrong records: %+v", left)
	}
	if _, err := os.Stat(recs[0].Location); !os.IsNotExist(err) {
		t.Fatal("oldest backup file should be deleted")
	}
	if fi, err := os.Stat(recs[2].Location); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup file must exist with mode 0600: %v %v", err, fi)
	}

	// Restore after deleting the directory.
	os.RemoveAll(src)
	if err := bk.Restore(ctx, recs[2]); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(src, "index.html")); err != nil || string(b) != "<h1>你好</h1>" {
		t.Fatalf("restore: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(src, "css", "a.css")); err != nil {
		t.Fatal("nested file not restored")
	}

	// Download streams the archive.
	d, err := bk.Open(ctx, recs[2])
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, d)
	d.Close()
	if n != recs[2].Size {
		t.Fatalf("download size %d, want %d", n, recs[2].Size)
	}

	// A failing backup is recorded as failed with a reason.
	rec, err := bk.Start(ctx, backup.Spec{ServerID: serverID, Kind: "dir", Source: store.BackupSource{Path: filepath.Join(work, "nope")}, StorageID: storage.ID}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := waitRecord(t, e.store, rec.ID); r.Status != "failed" || r.Error == "" {
		t.Fatalf("expected failure with message, got %+v", r)
	}
}
