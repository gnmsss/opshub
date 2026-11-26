package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
)

const (
	restoreFixturePort         = "45817" // Unix socket suffix: neither cluster listens on TCP.
	restoreFixtureAdmin        = "opshub_fixture_bootstrap"
	restoreFixtureRole         = "opshub_fixture_user"
	restoreFixtureSource       = "opshub_fixture_src"
	restoreFixtureDest         = "opshub_fixture_dst"
	restoreFixtureCap    int64 = 1 << 20
)

type restoreFixtureCluster struct {
	bin    string
	root   string
	data   string
	socket string
}

func restoreFixtureBin(t *testing.T) string {
	t.Helper()
	// Do not accept executable overrides or search ambient PATH. These are
	// existing local system/Homebrew packages; this test installs nothing.
	dirs := []string{"/usr/lib/postgresql/17/bin", "/usr/lib/postgresql/18/bin"}
	if runtime.GOOS == "darwin" {
		dirs = []string{"/opt/homebrew/opt/postgresql@17/bin", "/usr/local/opt/postgresql@17/bin"}
	}
	for _, dir := range dirs {
		complete := true
		for _, name := range []string{"postgres", "initdb", "psql", "pg_dump"} {
			st, err := os.Stat(filepath.Join(dir, name))
			if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 || st.Mode().Perm()&0022 != 0 {
				complete = false
				break
			}
		}
		if complete {
			return dir
		}
	}
	t.Fatal("no complete preinstalled supported PostgreSQL fixture tools")
	return ""
}

func (f restoreFixtureCluster) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, filepath.Join(f.bin, name), args...)
	cmd.Dir = f.root
	cmd.Env = []string{"PATH=" + f.bin + ":/usr/bin:/bin", "HOME=" + f.root, "LC_ALL=C", "PGPASSFILE=/dev/null"}
	return cmd
}

type restoreFixtureOutput struct {
	buf   bytes.Buffer
	limit int
}

func (o *restoreFixtureOutput) Write(p []byte) (int, error) {
	if len(p) > o.limit-o.buf.Len() {
		return 0, errors.New("fixture tool exceeded output limit")
	}
	return o.buf.Write(p)
}

func fixtureOutput(t *testing.T, cmd *exec.Cmd) []byte {
	t.Helper()
	out, diagnostics := &restoreFixtureOutput{limit: int(restoreFixtureCap)}, &restoreFixtureOutput{limit: 1024}
	cmd.Stdout, cmd.Stderr = out, diagnostics
	if err := cmd.Run(); err != nil {
		// Preserve a small, synthetic tool diagnostic only; never print the
		// dump, environment or process command arguments.
		t.Fatalf("fixture tool %s failed: %v; %s", filepath.Base(cmd.Path), err, diagnostics.buf.Bytes())
	}
	return out.buf.Bytes()
}

func openRestoreFixtureCluster(t *testing.T, ctx context.Context, bin string) restoreFixtureCluster {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "oh-pg-")
	if err != nil {
		t.Fatal(err)
	}
	f := restoreFixtureCluster{bin: bin, root: root, data: filepath.Join(root, "data"), socket: filepath.Join(root, "s")}
	var server *exec.Cmd
	var exited chan struct{}
	var waitErr error
	t.Cleanup(func() {
		if server != nil {
			select {
			case <-exited:
			default:
				// This is the foreground process we started, never a
				// read PID or an unrelated existing PostgreSQL service.
				if err := server.Process.Signal(os.Interrupt); err != nil && !errors.Is(err, os.ErrProcessDone) {
					t.Errorf("could not signal the owned fixture; retained %s: %v", f.root, err)
					return
				}
				select {
				case <-exited:
				case <-time.After(20 * time.Second):
					t.Errorf("could not confirm fixture stop; retained %s", f.root)
					return
				}
			}
			if waitErr != nil {
				t.Errorf("fixture exited unexpectedly; retained %s: %v", f.root, waitErr)
				return
			}
		}
		if err := os.RemoveAll(f.root); err != nil {
			t.Errorf("failed to remove owned fixture: %v", err)
		}
	})
	if dir, err := os.Stat(f.root); err != nil || dir.Mode().Perm() != 0700 {
		t.Fatal("fixture root is not private")
	}
	if err := os.Mkdir(f.socket, 0700); err != nil {
		t.Fatal(err)
	}
	fixtureOutput(t, f.command(ctx, "initdb", "-D", f.data, "-U", restoreFixtureAdmin, "--auth-local=trust", "--auth-host=reject", "--no-locale", "--encoding=UTF8", "--no-sync"))
	log, err := os.OpenFile(filepath.Join(f.root, "fixture.log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	cmd := f.command(context.Background(), "postgres", "-D", f.data, "-c", "listen_addresses=", "-c", "unix_socket_permissions=0700",
		"-c", "shared_buffers=16MB", "-p", restoreFixturePort, "-k", f.socket)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		_ = log.Close()
		t.Fatal("did not start a new fixture process:", err)
	}
	server, exited = cmd, make(chan struct{})
	go func() {
		waitErr = cmd.Wait()
		_ = log.Close()
		close(exited)
	}()
	ready, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	for {
		probe, cancelProbe := context.WithTimeout(ready, 500*time.Millisecond)
		result, err := f.psql(probe, "postgres", restoreFixtureAdmin, "-Atq", "-c",
			"SELECT current_setting('listen_addresses') = '' AND inet_server_addr() IS NULL").Output()
		cancelProbe()
		if err == nil {
			if strings.TrimSpace(string(result)) != "t" {
				t.Fatal("fixture is not Unix-only")
			}
			break
		}
		select {
		case <-exited:
			t.Fatal("owned fixture stopped before readiness:", waitErr)
		case <-ready.Done():
			t.Fatal("owned fixture did not become ready")
		case <-time.After(40 * time.Millisecond):
		}
	}
	return f
}

func (f restoreFixtureCluster) psql(ctx context.Context, db, role string, args ...string) *exec.Cmd {
	bound := []string{"-Xw", "-v", "ON_ERROR_STOP=1", "--host=" + f.socket, "--port=" + restoreFixturePort, "--username=" + role, "--dbname=" + db}
	return f.command(ctx, "psql", append(bound, args...)...)
}

func (f restoreFixtureCluster) query(t *testing.T, ctx context.Context, db, role, q string) string {
	t.Helper()
	return strings.TrimSpace(string(fixtureOutput(t, f.psql(ctx, db, role, "-Atq", "-c", q))))
}

func (f restoreFixtureCluster) createDatabase(t *testing.T, ctx context.Context, name string) {
	t.Helper()
	if name != restoreFixtureSource && name != restoreFixtureDest {
		t.Fatal("unexpected synthetic database")
	}
	f.query(t, ctx, "postgres", restoreFixtureAdmin, "CREATE ROLE "+restoreFixtureRole+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS")
	f.query(t, ctx, "postgres", restoreFixtureAdmin, "CREATE DATABASE "+name+" OWNER "+restoreFixtureRole+" TEMPLATE template0")
	state := f.query(t, ctx, name, restoreFixtureRole, "SELECT current_database() || '|' || current_user || '|' || (NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls)::text FROM pg_roles WHERE rolname=current_user")
	if state != name+"|"+restoreFixtureRole+"|true" {
		t.Fatal("unexpected runtime restore privileges")
	}
}

// TestPostgresRestoreAcceptanceFromConfirmedV1 proves the controller and a
// real engine roundtrip together. The transport is explicitly synthetic: the
// production GNU/Agent script dials numeric TCP while these fixtures use only
// private Unix sockets. No production import path is introduced.
func TestPostgresRestoreAcceptanceFromConfirmedV1(t *testing.T) {
	if testing.Short() || os.Getenv("OPSHUB_POSTGRES_RESTORE_ACCEPTANCE") != "1" {
		t.Skip("explicitly opt in to two disposable native PostgreSQL Unix-socket clusters")
	}
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("supported only on Linux or macOS")
	}
	if os.Geteuid() == 0 {
		t.Fatal("run only as an unprivileged fixture user")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	bin := restoreFixtureBin(t)
	source := openRestoreFixtureCluster(t, ctx, bin)
	dest := openRestoreFixtureCluster(t, ctx, bin)
	source.createDatabase(t, ctx, restoreFixtureSource)
	dest.createDatabase(t, ctx, restoreFixtureDest)
	source.query(t, ctx, restoreFixtureSource, restoreFixtureRole, "CREATE TABLE public.fixture (n integer PRIMARY KEY, value text NOT NULL); INSERT INTO public.fixture VALUES (7, 'fixture-one'), (43, 'fixture-two')")
	dump := fixtureOutput(t, source.command(ctx, "pg_dump", "--no-password", "--format=plain", "--host="+source.socket, "--port="+restoreFixturePort, "--username="+restoreFixtureRole, "--dbname="+restoreFixtureSource))
	archive := pgPreflightGzip(t, string(dump))
	// Stage the fixed archive to an exclusively created private fixture
	// descriptor, then take one bounded private memory copy. No path is
	// re-opened after verification or accepted from the caller.
	f, err := os.OpenFile(filepath.Join(source.root, "only-synthetic.sql.gz"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		t.Fatal("fixture archive not private")
	}
	if n, err := f.Write(archive); err != nil || n != len(archive) {
		t.Fatal("fixture archive write incomplete")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	immutable, err := io.ReadAll(io.LimitReader(f, restoreFixtureCap+1))
	if err != nil || int64(len(immutable)) > restoreFixtureCap || !bytes.Equal(immutable, archive) {
		t.Fatal("fixture stage bytes differed")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	want := makePubEvidence(archive)

	m, spec, inst, storage := newPostgresPlanFixture(t)
	spec.Source.Database = restoreFixtureSource
	id, err := m.publishPostgresOnControl(ctx, spec, func(target string) (agentv1.AgentControlServiceClient, context.Context, error) {
		if target != spec.ServerID {
			t.Fatal("wrong synthetic publication target")
		}
		return postgresPublicationFixture{exec: func(req *agentv1.ExecRequest) (agentv1.AgentControlService_ExecClient, error) {
			if len(req.GetArgv()) != 3 || req.GetArgv()[2] != publishPostgresArchive {
				t.Fatal("unexpected product publication operation")
			}
			ack := fmt.Sprintf("%s%d:%s\n", postgresPublicationMarker, want.Bytes, want.SHA256)
			return artifactExecReply(0, ack), nil
		}}, ctx, nil
	})
	if err != nil || id <= 0 {
		t.Fatalf("OpsHub did not confirm the simulated transport publication: %v", err)
	}
	expected := store.PostgresPublicationTarget{RecordID: id, ServerID: spec.ServerID, InstanceID: inst.ID, StorageID: storage.ID, Database: restoreFixtureSource}
	unchanged := func() {
		t.Helper()
		if v := dest.query(t, ctx, restoreFixtureDest, restoreFixtureRole, "SELECT to_regclass('public.fixture') IS NULL"); v != "t" {
			t.Fatal("target was not a fresh database")
		}
	}
	unchanged()
	bad := bytes.Clone(immutable)
	bad[8] ^= 1 // equal-length gzip with different raw bytes
	if err := m.preflightPostgresArchive(ctx, expected, bytes.NewReader(bad)); err == nil {
		t.Fatal("preflight accepted different bytes")
	}
	unchanged()
	if err := m.preflightPostgresArchive(ctx, expected, bytes.NewReader(immutable)); err != nil {
		t.Fatal(err)
	}
	// Independent comparison proves the exact validated memory snapshot
	// decodes into the original trusted native tool's own output. This
	// input is not arbitrary SQL. psql can execute commands from other inputs.
	gz, err := gzip.NewReader(bytes.NewReader(immutable))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := io.ReadAll(io.LimitReader(gz, restoreFixtureCap+1))
	if closeErr := gz.Close(); err != nil || closeErr != nil || int64(len(plaintext)) > restoreFixtureCap || !bytes.Equal(plaintext, dump) {
		t.Fatal("checked gzip did not decode into its original native synthetic dump")
	}
	importer := dest.psql(ctx, restoreFixtureDest, restoreFixtureRole, "-q", "--single-transaction", "-f", "-")
	importer.Stdin = bytes.NewReader(plaintext)
	fixtureOutput(t, importer)
	const rows = "SELECT n,value FROM public.fixture ORDER BY n"
	const columns = "SELECT column_name,data_type,is_nullable FROM information_schema.columns WHERE table_schema='public' AND table_name='fixture' ORDER BY ordinal_position"
	const key = "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='public.fixture'::regclass AND contype='p'"
	if got := dest.query(t, ctx, restoreFixtureDest, restoreFixtureRole, rows); got != "7|fixture-one\n43|fixture-two" || got != source.query(t, ctx, restoreFixtureSource, restoreFixtureRole, rows) {
		t.Fatal("restored rows differ")
	}
	if got := dest.query(t, ctx, restoreFixtureDest, restoreFixtureRole, columns); got != "n|integer|NO\nvalue|text|NO" || got != source.query(t, ctx, restoreFixtureSource, restoreFixtureRole, columns) {
		t.Fatal("restored schema differs")
	}
	if got := dest.query(t, ctx, restoreFixtureDest, restoreFixtureRole, key); got != "PRIMARY KEY (n)" || got != source.query(t, ctx, restoreFixtureSource, restoreFixtureRole, key) {
		t.Fatal("restored key differs")
	}
	t.Log("real native PostgreSQL: two new Unix-only clusters; v1 controller proof with synthetic Agent transport; checked bytes restored into a new database under a restricted fixture role")
}
