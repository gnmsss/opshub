package backup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const mariaDBFixtureDump = "/usr/bin/mariadb-dump"

var mariaDBFixtureVersion = regexp.MustCompile(`\b11\.8\.6-MariaDB\b`)

func verifiedMariaDBFixtureExecutable() bool {
	for _, path := range []string{"/", "/usr", "/usr/bin", mariaDBFixtureDump} {
		var st unix.Stat_t
		if unix.Lstat(path, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			return false
		}
		if path == mariaDBFixtureDump {
			if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0111 == 0 || st.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
				return false
			}
		} else if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return false
		}
	}
	// Exclude root-owned script wrappers too. This is only a local
	// shape check, not cryptographic provenance or a privilege grant.
	fd, err := unix.Open(mariaDBFixtureDump, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), "installed-mariadb-dump")
	if f == nil {
		_ = unix.Close(fd)
		return false
	}
	defer f.Close()
	var hdr [4]byte
	_, err = io.ReadFull(f, hdr[:])
	return err == nil && hdr == [4]byte{0x7f, 'E', 'L', 'F'}
}

func mariaDBOptionsFixtureFD(t *testing.T, raw []byte) *os.File {
	t.Helper()
	fd, err := unix.MemfdCreate("opshub-mariadb-fixture", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatal("fixture requires ordinary sealed memfd support")
	}
	f := os.NewFile(uintptr(fd), "synthetic-options")
	if f == nil {
		_ = unix.Close(fd)
		t.Fatal("could not bind synthetic FD")
	}
	t.Cleanup(func() { _ = f.Close() })
	if len(raw) == 0 || len(raw) > 512 || f.Chmod(0600) != nil {
		t.Fatal("invalid synthetic options")
	}
	n, err := f.Write(raw)
	if err != nil || n != len(raw) {
		t.Fatal("could not write synthetic options")
	}
	const seals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, seals); err != nil {
		t.Fatal("could not seal synthetic options")
	}
	offset, err := f.Seek(0, io.SeekStart)
	if err != nil || offset != 0 {
		t.Fatal("could not rewind synthetic options")
	}
	return f
}

// No server connection, SQL, restore, publication, or real credentials.
// Requires an approved disposable nonroot Linux with the normally installed,
// independently trusted MariaDB 11.8.6 client.
func TestMariaDBNativeOptionsLinux(t *testing.T) {
	if testing.Short() || os.Getenv("OPSHUB_MARIADB_LINUX_OPTIONS") != "1" {
		t.Skip("opt in only in a disposable Linux fixture with trusted MariaDB 11.8.6 tools")
	}
	if os.Geteuid() == 0 || !verifiedMariaDBFixtureExecutable() {
		t.Fatal("requires an ordinary user and the exact installed root-owned MariaDB executable")
	}
	m, spec, _, _ := newDatabasePlanFixture(t, "mysql", 39123)
	plan, err := m.prepareBackupPlan(t.Context(), spec)
	if err != nil {
		t.Fatal("could not freeze synthetic plan")
	}
	client, err := m.plannedDatabaseClient(plan)
	if err != nil {
		t.Fatal("could not unseal synthetic credential")
	}
	raw, ok := mariaDBOptionsFixtureFile(client, plan.spec)
	if !ok {
		t.Fatal("could not build the restricted synthetic fixture")
	}
	defer clear(raw)
	fd := mariaDBOptionsFixtureFD(t, raw)
	temp := t.TempDir()
	home := filepath.Join(temp, "home")
	other := filepath.Join(temp, "other-home")
	if os.Mkdir(home, 0700) != nil || os.Mkdir(other, 0700) != nil {
		t.Fatal("temporary environment unavailable")
	}
	// These are owned decoys, not a probe of actual system/user defaults.
	decoy := []byte("[client]\nuser=wrong_fixture_user\nhost=127.0.0.2\nport=39124\n[mariadb-dump]\nmax-allowed-packet=1024\n")
	if os.WriteFile(filepath.Join(home, ".my.cnf"), decoy, 0600) != nil ||
		os.WriteFile(filepath.Join(other, "my.cnf"), decoy, 0600) != nil {
		t.Fatal("could not build synthetic conflicting defaults")
	}
	run := func(version, includeFD bool) (*mariaDBFixtureOutput, *mariaDBFixtureOutput, error) {
		t.Helper()
		dest, err := m.plannedBackupStorage(t.Context(), plan)
		if err != nil || dest.Type != "server" || dest.Config.Dir != "/synthetic/original" {
			t.Fatal("synthetic plan changed before probe")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		args := []string{"--defaults-file=/proc/self/fd/3", "--print-defaults"}
		if version {
			args = []string{"--no-defaults", "--version"}
		}
		cmd := exec.CommandContext(ctx, mariaDBFixtureDump, args...)
		cmd.Dir = temp
		cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin", "HOME=" + home, "MARIADB_HOME=" + other}
		if includeFD {
			cmd.ExtraFiles = []*os.File{fd}
		}
		cmd.WaitDelay = time.Second
		stdout, stderr := new(mariaDBFixtureOutput), new(mariaDBFixtureOutput)
		cmd.Stdout, cmd.Stderr = stdout, stderr
		err = cmd.Run()
		if stdout.overflow || stderr.overflow || ctx.Err() != nil {
			t.Fatal("native probe exceeded its bound")
		}
		return stdout, stderr, err
	}

	versionOut, versionErr, err := run(true, false)
	if err != nil || versionErr.Len() != 0 || !mariaDBFixtureVersion.Match(versionOut.Bytes()) {
		t.Fatal("the exact installed MariaDB 11.8.6 client was not verified")
	}
	out, diagnostic, err := run(false, true)
	// This human-oriented output is unquoted. Do not tokenize it or use
	// it as machine evidence; compare only the exact known-safe fixture.
	expected := mariaDBFixtureDump + " would have been started with the following arguments:\n" +
		"--user=synthetic_user --password=fixture-only-password --host=127.0.0.1 --port=39123 --protocol=tcp --quick \n"
	if err != nil || diagnostic.Len() != 0 || !bytes.Equal(out.Bytes(), []byte(expected)) {
		t.Fatal("native options did not match the synthetic fixture exactly")
	}
	out, diagnostic, err = run(false, false)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() <= 0 || out.Len() != 0 ||
		!bytes.Contains(diagnostic.Bytes(), []byte("Could not open required defaults file")) {
		t.Fatal("missing inherited FD did not demonstrably fail closed")
	}
}
