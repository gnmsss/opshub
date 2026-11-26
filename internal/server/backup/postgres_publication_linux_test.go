//go:build linux

package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"opshub/internal/agent/control"
	"opshub/internal/server/store"
)

func publicationFixtureString(t *testing.T) string {
	t.Helper()
	var raw [16]byte
	if _, e := rand.Read(raw[:]); e != nil {
		t.Fatal("fixture randomness")
	}
	return hex.EncodeToString(raw[:])
}

func publicationRootTool(t *testing.T, name string) {
	t.Helper()
	f, err := os.Stat(name)
	if err != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0111 == 0 || f.Mode().Perm()&0022 != 0 {
		t.Fatal("required preinstalled root-managed tool unavailable:", name)
	}
	st, ok := f.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		t.Fatal("unexpected tool owner:", name)
	}
}

func publicationFixtureOutput(t *testing.T, cmd *exec.Cmd, input string) []byte {
	t.Helper()
	out := &restoreFixtureOutput{limit: 32 << 10}
	cmd.Stdin = strings.NewReader(input)
	cmd.Stdout, cmd.Stderr = out, io.Discard // never print SQL, credentials, or process output on failure
	if err := cmd.Run(); err != nil {
		t.Fatal("synthetic command failed:", filepath.Base(cmd.Path))
	}
	return out.buf.Bytes()
}

// PostgreSQL's data-directory lock file documents these lines in
// src/include/utils/pidfile.h. Never address a process by the contents.
func publicationPostmasterReady(data string, pid, port int) bool {
	f, err := os.OpenFile(filepath.Join(data, "postmaster.pid"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		return false
	}
	own, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || own.Uid != uint32(os.Geteuid()) || own.Nlink != 1 {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	lines := strings.Split(string(raw), "\n")
	return err == nil && len(raw) <= 4096 && len(lines) == 9 && lines[8] == "" &&
		lines[0] == strconv.Itoa(pid) && lines[1] == data && lines[3] == strconv.Itoa(port) &&
		lines[4] == "" && lines[5] == "127.0.0.1" && strings.TrimSpace(lines[7]) == "ready"
}

func TestPostgresPublicationLinuxAgent(t *testing.T) {
	if testing.Short() || os.Getenv("OPSHUB_POSTGRES_LINUX_PUBLICATION") != "1" {
		t.Skip("opt in only on a new isolated Linux fixture host with existing fixed-path GNU and PostgreSQL tools")
	}
	if os.Geteuid() == 0 {
		t.Fatal("run only as an unprivileged test user")
	}
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		switch key {
		case "PATH", "HOME", "TMPDIR", "LC_ALL", "OPSHUB_POSTGRES_LINUX_PUBLICATION":
		default:
			t.Fatal("run compiled test with the documented minimal environment")
		}
	}
	if os.Getenv("PATH") != "/usr/bin:/bin" || os.Getenv("LC_ALL") != "C" {
		t.Fatal("fixture requires fixed tool path and locale")
	}
	allocated, err := os.MkdirTemp("/tmp", "opshub-pg-native-")
	if err != nil {
		t.Fatal("private fixture directory")
	}
	stopped := true
	t.Cleanup(func() {
		if !stopped {
			t.Errorf("fixture stop unconfirmed; retained this test's private directory: %s", allocated)
			return
		}
		if err := os.RemoveAll(allocated); err != nil {
			t.Error("unable to remove owned test directory")
		}
	})
	root, err := filepath.EvalSymlinks(allocated)
	if err != nil || os.Chmod(root, 0700) != nil {
		t.Fatal("private fixture directory")
	}
	t.Setenv("HOME", root)
	t.Setenv("TMPDIR", root)
	for _, tool := range []string{"/bin/sh", "/usr/bin/env", "/usr/bin/pg_dump", "/usr/bin/gzip", "/usr/bin/sha256sum", "/usr/bin/stat", "/usr/bin/ln", "/usr/bin/head", "/usr/bin/cat", "/usr/bin/id", "/usr/bin/mktemp", "/usr/bin/rm", "/usr/bin/rmdir"} {
		publicationRootTool(t, tool)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	bin := restoreFixtureBin(t)
	f := restoreFixtureCluster{root: root, bin: bin, data: filepath.Join(root, "cluster")}
	for _, tool := range []string{"initdb", "postgres", "psql", "pg_dump"} {
		publicationRootTool(t, filepath.Join(bin, tool))
	}
	resultDir := filepath.Join(root, "archive")
	if err := os.Mkdir(resultDir, 0700); err != nil {
		t.Fatal("private archive directory")
	}
	reserved, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal("fixture loopback unavailable")
	}
	defer func() {
		if reserved != nil {
			_ = reserved.Close()
		}
	}()
	port := reserved.Addr().(*net.TCPAddr).Port
	if port < 1024 {
		t.Fatal("fixture port selection")
	}
	// Both version probes run as the same UID and in the same owned work
	// directory as Agent Exec. Explicit --host keeps a Debian wrapper out
	// of default-cluster selection. Do not substitute private tools/PATH.
	probeCtx, cancelProbe := context.WithTimeout(ctx, 5*time.Second)
	defer cancelProbe()
	wrapped := publicationVersionProbe(probeCtx, "/usr/bin/pg_dump", resultDir, port)
	direct := publicationVersionProbe(probeCtx, filepath.Join(bin, "pg_dump"), resultDir, port)
	dumpVersion := strings.TrimSpace(string(publicationFixtureOutput(t, wrapped, "")))
	sourceVersion := strings.TrimSpace(string(publicationFixtureOutput(t, direct, "")))
	if dumpVersion != sourceVersion || !strings.HasPrefix(dumpVersion, "pg_dump (PostgreSQL) ") {
		t.Fatal("fixed /usr/bin pg_dump does not match the native source tool under explicit loopback selectors")
	}
	cancelProbe()

	for _, tool := range []string{"/usr/bin/stat", "/usr/bin/ln", "/usr/bin/head", "/usr/bin/mktemp", "/usr/bin/sha256sum"} {
		if b := publicationFixtureOutput(t, exec.CommandContext(ctx, tool, "--version"), ""); !bytes.Contains(b, []byte("GNU coreutils")) {
			t.Fatal("fixed tools lack GNU semantics")
		}
	}

	adminPass, dumpPass, cluster := publicationFixtureString(t), publicationFixtureString(t), publicationFixtureString(t)
	secretFile := filepath.Join(root, "bootstrap.secret")
	if err := os.WriteFile(secretFile, []byte(adminPass+"\n"), 0600); err != nil {
		t.Fatal("temporary synthetic bootstrap input")
	}
	publicationFixtureOutput(t, f.command(ctx, "initdb", "-D", f.data, "-U", restoreFixtureAdmin,
		"--auth-local=reject", "--auth-host=scram-sha-256", "--pwfile="+secretFile, "--no-locale", "--encoding=UTF8", "--no-sync"), "")
	if os.Remove(secretFile) != nil {
		t.Fatal("temporary synthetic bootstrap cleanup")
	}

	// The postmaster must itself bind this single address. The readiness
	// query independently confirms its unique fixture identity before use.
	server := f.command(context.Background(), "postgres", "-D", f.data, "-p", strconv.Itoa(port),
		"-c", "listen_addresses=127.0.0.1", "-c", "unix_socket_directories=", "-c", "ssl=off",
		"-c", "shared_buffers=16MB", "-c", "password_encryption=scram-sha-256", "-c", "cluster_name=opshub_"+cluster)
	server.Stdout, server.Stderr = io.Discard, io.Discard
	if err := reserved.Close(); err != nil {
		t.Fatal("could not release the fixture port")
	}
	reserved = nil
	if server.Start() != nil {
		t.Fatal("owned PostgreSQL process not started")
	}
	stopped = false
	done := make(chan struct{})
	var waitErr error
	go func() { waitErr = server.Wait(); close(done) }()
	t.Cleanup(func() {
		if err := server.Process.Signal(os.Interrupt); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Error("owned PostgreSQL fixture stop not confirmed")
		}
		select {
		case <-done:
			stopped = waitErr == nil
			if waitErr != nil {
				t.Error("owned PostgreSQL fixture exited unsuccessfully")
			}
		case <-time.After(10 * time.Second):
			t.Error("owned PostgreSQL fixture did not stop")
		}
	})
	psql := func(c context.Context, db, role, password string, extra ...string) *exec.Cmd {
		args := []string{"-Xw", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p", strconv.Itoa(port), "-U", role, "-d", db}
		proc := f.command(c, "psql", append(args, extra...)...)
		proc.Env = append(proc.Env, "PGPASSWORD="+password, "PGSSLMODE=disable")
		return proc
	}
	ready, stopReady := context.WithTimeout(ctx, 15*time.Second)
	defer stopReady()
	requireOwnLive := func() {
		t.Helper()
		select {
		case <-done:
			t.Fatal("the owned PostgreSQL fixture has exited")
		default:
		}
	}
	for {
		requireOwnLive()
		if publicationPostmasterReady(f.data, server.Process.Pid, port) {
			requireOwnLive()
			break
		}
		select {
		case <-ready.Done():
			t.Fatal("own loopback PostgreSQL fixture not ready")
		case <-time.After(50 * time.Millisecond):
		}
	}
	probe, stop := context.WithTimeout(ready, 2*time.Second)
	defer stop()
	observed := publicationFixtureOutput(t, psql(probe, "postgres", restoreFixtureAdmin, adminPass, "-Atq", "-c",
		"SELECT current_setting('cluster_name') || '|' || host(inet_server_addr()) || '|' || current_setting('unix_socket_directories')"), "")
	if strings.TrimSpace(string(observed)) != "opshub_"+cluster+"|127.0.0.1|" {
		t.Fatal("wrong database endpoint")
	}
	requireOwnLive()

	publicationFixtureOutput(t, psql(ctx, "postgres", restoreFixtureAdmin, adminPass, "-q", "-f", "-"),
		"CREATE ROLE "+publicationFixtureRole+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+dumpPass+"';\n"+
			"CREATE DATABASE "+publicationFixtureDB+" OWNER "+publicationFixtureRole+" TEMPLATE template0;\n")
	publicationFixtureOutput(t, psql(ctx, publicationFixtureDB, publicationFixtureRole, dumpPass, "-q", "-f", "-"),
		"CREATE TABLE public.fixture (n integer PRIMARY KEY, value text NOT NULL);\nINSERT INTO public.fixture VALUES (7,'fixture-one'),(43,'fixture-two');\n")

	wire := &publicationFixtureExec{delegate: control.New(slog.New(slog.NewTextHandler(io.Discard, nil))), port: port, dir: resultDir, password: dumpPass}
	m, spec, inst, storage := newPublicationWire(t, ctx, true, wire)
	requireOwnLive()
	if !publicationPostmasterReady(f.data, server.Process.Pid, port) {
		t.Fatal("owned PostgreSQL listener readiness changed")
	}
	id, err := m.publishPostgresWithEvidence(ctx, spec)
	if err != nil || id <= 0 || wire.calls.Load() != 1 || wire.guarded.Load() != 1 {
		t.Fatal("real trusted Agent publication not confirmed")
	}
	row, err := m.store.GetRecord(ctx, id)
	if err != nil || row.Status != "success" || filepath.Dir(row.Location) != resultDir ||
		!publicationFixtureArchive.MatchString("OPSHUB_ARCHIVE="+filepath.Base(row.Location)) {
		t.Fatal("published record missing or outside owned fixture")
	}
	files, err := os.ReadDir(resultDir)
	if err != nil || len(files) != 1 || files[0].Name() != filepath.Base(row.Location) {
		t.Fatal("expected one final archive and no stage record")
	}
	input, err := os.OpenFile(row.Location, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal("read exact owned archive")
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() <= 0 || info.Size() > restoreFixtureCap {
		t.Fatal("unexpected archive mode/size")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 {
		t.Fatal("archive is not the single owned final artifact")
	}
	archive, err := io.ReadAll(io.LimitReader(input, restoreFixtureCap+1))
	if err != nil || int64(len(archive)) != info.Size() {
		t.Fatal("exact archive bytes unconfirmed")
	}
	scope := store.PostgresPublicationTarget{RecordID: id, ServerID: spec.ServerID, InstanceID: inst.ID, StorageID: storage.ID, Database: publicationFixtureDB}
	ev, err := m.store.PostgresPublicationEvidence(ctx, scope)
	if err != nil || ev.Bytes != row.Size || ev.Bytes != int64(len(archive)) || ev.SHA256 != fmt.Sprintf("%x", sha256.Sum256(archive)) {
		t.Fatal("same committed artifact bytes were not confirmed")
	}
	if m.preflightPostgresArchive(ctx, scope, bytes.NewReader(archive)) != nil {
		t.Fatal("real archive failed controller preflight")
	}
	bad := bytes.Clone(archive)
	bad[8] ^= 1
	if m.preflightPostgresArchive(ctx, scope, bytes.NewReader(bad)) == nil {
		t.Fatal("same-size mutation passed controller preflight")
	}
	wrong := scope
	wrong.Database = "other_fixture"
	if m.preflightPostgresArchive(ctx, wrong, bytes.NewReader(archive)) == nil {
		t.Fatal("wrong database passed controller preflight")
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal("wrong archive encoding")
	}
	plain, err := io.ReadAll(io.LimitReader(gz, restoreFixtureCap+1))
	if closeErr := gz.Close(); err != nil || closeErr != nil || int64(len(plain)) > restoreFixtureCap ||
		!bytes.Contains(plain, []byte("COPY public.fixture (n, value) FROM stdin;\n7\tfixture-one\n43\tfixture-two\n")) {
		t.Fatal("archive does not contain the intended synthetic source rows")
	}
	t.Log("native loopback PostgreSQL -> fixed production GNU script via actual TLS Hub and Agent Exec -> exact SQLite v1 evidence and read-only preflight; no restore")
}
