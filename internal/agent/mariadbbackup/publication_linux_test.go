package mariadbbackup

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Local filesystem fixture only: no MariaDB binary, CA, connection or SQL.
func TestManualMariaDBExactInodeLinuxPublication(t *testing.T) {
	if os.Getenv("OPSHUB_MARIADB_LOCAL_FS_TEST") != "1" || os.Geteuid() == 0 {
		t.Skip("explicit ordinary-user Linux temp filesystem fixture only")
	}
	dir := t.TempDir()
	root, err := os.Open(dir)
	if err != nil {
		t.Fatal("test directory unavailable")
	}
	defer root.Close()
	proc := openProcFD()
	if proc < 0 {
		t.Fatal("required procfs unavailable")
	}
	defer unix.Close(proc)
	stage := func(marker string) (*os.File, Receipt) {
		t.Helper()
		fd, err := unix.Openat(int(root.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
		if err != nil {
			t.Fatal("required anonymous file support absent")
		}
		f := os.NewFile(uintptr(fd), "test-stage")
		t.Cleanup(func() { _ = f.Close() })
		if f.Chmod(0600) != nil {
			t.Fatal("stage mode unavailable")
		}
		r, err := capture(t.Context(), f, 1024, 1024, func(w io.Writer) error {
			_, err := io.WriteString(w, marker)
			return err
		})
		if err != nil {
			t.Fatal("capture failed")
		}
		return f, r
	}
	first, evidence := stage("opaque first fixture")
	name := "opshub-mariadb-00000000000000000000000000000001.sql.gz"
	got := publishHeldArchive(t.Context(), int(root.Fd()), proc, first, name, evidence)
	path := filepath.Join(dir, name)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal("published inode unavailable")
	}
	defer f.Close()
	a, x := f.Stat()
	b, y := first.Stat()
	raw, readErr := io.ReadAll(f)
	sum := sha256.Sum256(raw)
	if got.Status != LocalPublished || got.Archive != name || got.Bytes != int64(len(raw)) || got.SHA256 != hex.EncodeToString(sum[:]) ||
		x != nil || y != nil || readErr != nil || !os.SameFile(a, b) {
		t.Fatal("publication differed from held archive")
	}
	other, second := stage("opaque other fixture")
	collision := publishHeldArchive(t.Context(), int(root.Fd()), proc, other, name, second)
	after, afterErr := os.ReadFile(path)
	if afterErr != nil || string(after) != string(raw) || collision.Status != PublishCollision || collision.SHA256 != "" ||
		!validStage(int(other.Fd()), second.Bytes, 0, 0400) {
		t.Fatal("existing archive changed or collision returned evidence")
	}
}
