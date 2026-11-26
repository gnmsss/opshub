package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenStoreHardensDataDir0700AndSQLite0600(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "opshub-data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatalf("mkdir 0755: %v", err)
	}
	if err := os.Chmod(dataDir, 0o755); err != nil {
		t.Fatalf("chmod dir 0755: %v", err)
	}

	st, err := openStore(dataDir, "sqlite", "")
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer st.Close()

	dirInfo, err := os.Stat(dataDir)
	if err != nil {
		t.Fatalf("stat dataDir: %v", err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("dataDir perm=%#o, want 0700", got)
	}

	dbPath := filepath.Join(dataDir, "opshub.db")
	for _, f := range []string{dbPath, dbPath + ".migrate.lock"} {
		info, err := os.Stat(f)
		if err != nil {
			t.Fatalf("stat %s: %v", f, err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("%s perm=%#o, want 0600", f, got)
		}
	}
}
