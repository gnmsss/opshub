package mariadbbackup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMariaDBDurableIntentPublicationNeverRenews(t *testing.T) {
	if os.Getenv("OPSHUB_MARIADB_LOCAL_FS_TEST") != "1" || os.Geteuid() == 0 {
		t.Skip("explicit ordinary-user Linux temp filesystem fixture only")
	}
	open := func(path string) *os.File {
		t.Helper()
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	payload := []byte("inert fixture intent\n")
	contender := []byte("another archive and target intent\n")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	d := t.TempDir()
	handle := open(d)
	if publishRestoreClaim(ctx, int(handle.Fd()), payload) || publishRestoreClaim(t.Context(), int(handle.Fd()), make([]byte, 257)) {
		t.Fatal("invalid or canceled input reserved slot")
	}
	if _, err := os.Lstat(filepath.Join(d, restoreClaimSlot)); !os.IsNotExist(err) {
		t.Fatal("unexpected predispatch marker")
	}
	other := open(d)
	var wg sync.WaitGroup
	results := make(chan bool, 2)
	for i, f := range []*os.File{handle, other} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			candidate := payload
			if i != 0 {
				candidate = contender
			}
			results <- publishRestoreClaim(t.Context(), int(f.Fd()), candidate)
		}()
	}
	wg.Wait()
	close(results)
	wins := 0
	for win := range results {
		if win {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("expected one contender, got %d", wins)
	}
	_ = handle.Close()
	_ = other.Close()
	// Fresh descriptor, no retained claim state; alternate receipts must see
	// the existing marker. This is not a simulated power-loss test.
	fresh := open(d)
	defer fresh.Close()
	path := filepath.Join(d, restoreClaimSlot)
	before, err := os.ReadFile(path)
	if err != nil || (!bytes.Equal(before, payload) && !bytes.Equal(before, contender)) {
		t.Fatal("no exact final intent bytes")
	}
	if publishRestoreClaim(t.Context(), int(fresh.Fd()), []byte("different configuration\n")) {
		t.Fatal("reopened state granted a second slot")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("prior intent modified")
	}

	for _, kind := range []string{"malformed", "directory", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			h := open(dir)
			defer h.Close()
			marker := filepath.Join(dir, restoreClaimSlot)
			switch kind {
			case "malformed":
				if err := os.WriteFile(marker, []byte("bad"), 0400); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(marker, 0700); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink("absent", marker); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Lstat(marker)
			if err != nil {
				t.Fatal(err)
			}
			if publishRestoreClaim(t.Context(), int(h.Fd()), payload) {
				t.Fatal("invalid prior marker gave permission")
			}
			after, err := os.Lstat(marker)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("invalid prior marker replaced")
			}
		})
	}
	var st unix.Stat_t
	if unix.Fstat(int(fresh.Fd()), &st) != nil {
		t.Fatal("cannot stat test directory")
	}
	wrong := restoreClaimIdentity{dev: uint64(st.Dev), ino: st.Ino + 1}
	if claimRootMatches(int(fresh.Fd()), wrong) {
		t.Fatal("unrelated directory adopted")
	}
}
