package app_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"opshub/internal/modules/container/app"
	"opshub/internal/modules/container/domain"
	"opshub/internal/modules/container/infra"
	nodedomain "opshub/internal/modules/node/domain"
	platformdb "opshub/internal/platform/db"
	platformsecret "opshub/internal/platform/secret"
	"opshub/internal/server/store"
)

type memNodeExecutor struct {
	mu    sync.Mutex
	dirs  map[string]bool
	files map[string][]byte
	modes map[string]uint32
}

func newMemNodeExecutor() *memNodeExecutor {
	return &memNodeExecutor{
		dirs:  map[string]bool{},
		files: map[string][]byte{},
		modes: map[string]uint32{},
	}
}

func (m *memNodeExecutor) Exec(context.Context, string, nodedomain.ExecRequest) (*nodedomain.ExecResult, error) {
	return &nodedomain.ExecResult{ExitCode: 0}, nil
}
func (m *memNodeExecutor) ReadFile(_ context.Context, _ string, p string, _ int64) ([]byte, *nodedomain.FileMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.files[p]
	if !ok {
		return nil, nil, status.Error(codes.NotFound, "not found")
	}
	cp := append([]byte(nil), b...)
	return cp, &nodedomain.FileMeta{Path: p, Size: int64(len(cp)), Mode: m.modes[p]}, nil
}
func (m *memNodeExecutor) WriteFile(_ context.Context, _ string, p string, data []byte, mode uint32, overwrite bool) (*nodedomain.FileMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !overwrite {
		if _, exists := m.files[p]; exists {
			return nil, status.Error(codes.AlreadyExists, "exists")
		}
	}
	m.files[p] = append([]byte(nil), data...)
	m.modes[p] = mode
	return &nodedomain.FileMeta{Path: p, Size: int64(len(data)), Mode: mode}, nil
}
func (m *memNodeExecutor) ListDir(context.Context, string, string) ([]nodedomain.FileMeta, error) {
	return nil, nil
}
func (m *memNodeExecutor) MakeDir(_ context.Context, _ string, p string) error {
	m.mu.Lock()
	m.dirs[p] = true
	m.mu.Unlock()
	return nil
}
func (m *memNodeExecutor) Rename(context.Context, string, string, string) error { return nil }
func (m *memNodeExecutor) Remove(context.Context, string, []string) error       { return nil }
func (m *memNodeExecutor) Chmod(context.Context, string, string, uint32) error  { return nil }

type stubComposeRunner struct {
	mu      sync.Mutex
	upCalls []string
}

func (r *stubComposeRunner) UpDetached(_ context.Context, serverID, projectName, workDir, composeFile string, out func([]byte)) error {
	r.mu.Lock()
	r.upCalls = append(r.upCalls, serverID+":"+projectName+":"+workDir+"/"+composeFile)
	r.mu.Unlock()
	if out != nil {
		out([]byte("Container " + projectName + "-web Started\n"))
	}
	return nil
}
func (r *stubComposeRunner) DiscoverProject(context.Context, string, string) (string, string, error) {
	return "", "", domain.ErrComposeNotFound
}

func openComposeTestEnv(t *testing.T) (*store.Store, *app.ComposeService, *memNodeExecutor, *stubComposeRunner, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	u, err := st.CreateUser(context.Background(), "admin", "hash")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	tok, _, err := st.CreateEnrollToken(context.Background(), u.ID, time.Hour)
	if err != nil {
		t.Fatalf("create enroll token: %v", err)
	}
	srv, _, err := st.RegisterServer(context.Background(), tok, store.HostInfo{Hostname: "docker-host-1"})
	if err != nil {
		t.Fatalf("register server: %v", err)
	}
	box, err := platformsecret.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("secret box: %v", err)
	}
	repo := infra.NewSQLComposeRepository(platformdb.Wrap(st.DB(), platformdb.DialectSQLite))
	exec := newMemNodeExecutor()
	runner := &stubComposeRunner{}
	svc := app.NewComposeService(repo, exec, runner, box)
	return st, svc, exec, runner, srv.ID
}

func TestComposeServiceCreateReadUpdateAndRevisionConflict(t *testing.T) {
	st, svc, exec, runner, srvID := openComposeTestEnv(t)

	validYAML := "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"8080:80\"\n"
	envPlain := "# app secrets\nDB_PASS=supersecret123\nAPI_KEY=tok_xyz\n"

	// 1. Validation rejections (bad name, protected work_dir, bad YAML)
	if _, err := svc.CreateProject(context.Background(), app.ComposeCreateInput{
		ServerID:    srvID,
		Name:        "Bad_Name!",
		WorkDir:     "/opt/stacks/bad",
		ComposeYAML: validYAML,
	}, nil); !errors.Is(err, domain.ErrComposeInvalidInput) {
		t.Fatalf("expected invalid project name error, got %v", err)
	}
	if _, err := svc.CreateProject(context.Background(), app.ComposeCreateInput{
		ServerID:    srvID,
		Name:        "myapp",
		WorkDir:     "/etc/myapp",
		ComposeYAML: validYAML,
	}, nil); !errors.Is(err, domain.ErrComposeInvalidInput) {
		t.Fatalf("expected protected work_dir error, got %v", err)
	}
	if _, err := svc.CreateProject(context.Background(), app.ComposeCreateInput{
		ServerID:    srvID,
		Name:        "myapp",
		WorkDir:     "/opt/stacks/myapp",
		ComposeYAML: "version: '3'\nvolumes:\n  data:\n", // missing services
	}, nil); !errors.Is(err, domain.ErrComposeInvalidInput) {
		t.Fatalf("expected YAML missing services error, got %v", err)
	}

	// 2. Valid create with deploy=true writes files, encrypts .env at rest, and runs up -d.
	var deployLogs []string
	proj, err := svc.CreateProject(context.Background(), app.ComposeCreateInput{
		ServerID:    srvID,
		Name:        "blog-stack",
		WorkDir:     "/opt/stacks/blog-stack",
		ComposeYAML: validYAML,
		EnvContent:  envPlain,
		Deploy:      true,
	}, func(b []byte) {
		deployLogs = append(deployLogs, string(b))
	})
	if err != nil {
		t.Fatalf("CreateProject failed: %v", err)
	}
	if proj.Revision != 1 || proj.KeyVersion != 1 {
		t.Fatalf("unexpected initial revision/key_version: %+v", proj)
	}
	if len(runner.upCalls) != 1 || len(deployLogs) == 0 {
		t.Fatalf("expected up -d call and logs, got calls=%v logs=%v", runner.upCalls, deployLogs)
	}
	if exec.modes["/opt/stacks/blog-stack/.env"] != 0o600 {
		t.Fatalf("expected .env mode 0600, got %o", exec.modes["/opt/stacks/blog-stack/.env"])
	}

	// Verify .env is encrypted at rest in SQLite (no plaintext secret stored in DB!).
	var rawEnvEnc string
	if err := st.DB().QueryRow(`SELECT env_enc FROM compose_projects WHERE id = ?`, proj.ID).Scan(&rawEnvEnc); err != nil {
		t.Fatalf("query env_enc: %v", err)
	}
	if rawEnvEnc == "" || strings.Contains(rawEnvEnc, "supersecret123") {
		t.Fatalf("env_enc must be encrypted ciphertext, got %q", rawEnvEnc)
	}

	// 3. Read files returns live YAML, editable env, and masked env.
	view, err := svc.GetProjectFiles(context.Background(), "default", srvID, "blog-stack", false)
	if err != nil {
		t.Fatalf("GetProjectFiles failed: %v", err)
	}
	if view.Revision != 1 || !view.Managed || view.ComposeYAML != validYAML || view.EnvContent != envPlain {
		t.Fatalf("unexpected ComposeFilesView: %+v", view)
	}
	if strings.Contains(view.EnvMasked, "supersecret123") || !strings.Contains(view.EnvMasked, "DB_PASS=********") {
		t.Fatalf("expected masked .env, got %q", view.EnvMasked)
	}

	// 4. Fallback to decrypted env_enc if host .env is temporarily missing.
	delete(exec.files, "/opt/stacks/blog-stack/.env")
	viewFallback, err := svc.GetProjectFiles(context.Background(), "default", srvID, "blog-stack", false)
	if err != nil || viewFallback.EnvContent != envPlain {
		t.Fatalf("expected decrypted env_enc fallback, err=%v env=%q", err, viewFallback.EnvContent)
	}

	// 5. Update with matching revision increments revision to 2 and re-encrypts .env bound to rev 2.
	updatedYAML := "services:\n  web:\n    image: nginx:1.28\n"
	updatedEnv := "DB_PASS=rotated456\n"
	updated, err := svc.UpdateProjectFiles(context.Background(), app.ComposeUpdateInput{
		ServerID:         srvID,
		Project:          "blog-stack",
		ComposeYAML:      updatedYAML,
		EnvContent:       &updatedEnv,
		ExpectedRevision: 1,
		Redeploy:         true,
	}, nil)
	if err != nil {
		t.Fatalf("UpdateProjectFiles failed: %v", err)
	}
	if updated.Revision != 2 || len(runner.upCalls) != 2 {
		t.Fatalf("expected revision 2 and 2 up calls, got rev=%d calls=%d", updated.Revision, len(runner.upCalls))
	}

	// 6. Stale revision update fails with RevisionConflictError (409 CONFLICT).
	_, err = svc.UpdateProjectFiles(context.Background(), app.ComposeUpdateInput{
		ServerID:         srvID,
		Project:          "blog-stack",
		ComposeYAML:      updatedYAML,
		ExpectedRevision: 1, // stale!
	}, nil)
	var revErr *app.RevisionConflictError
	if !errors.As(err, &revErr) || revErr.Current != 2 || revErr.Expected != 1 {
		t.Fatalf("expected RevisionConflictError{expected:1,current:2}, got %v", err)
	}
}

type strictMakeDirExecutor struct {
	*memNodeExecutor
}

func (m *strictMakeDirExecutor) MakeDir(_ context.Context, _ string, p string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dirs[p] {
		return status.Error(codes.AlreadyExists, "already exists")
	}
	parent := filepath.Dir(p)
	if parent != "/" && !m.dirs[parent] {
		return status.Errorf(codes.NotFound, "mkdir %s: no such file or directory", p)
	}
	m.dirs[p] = true
	return nil
}

func TestComposeCreateProjectCreatesMissingParentDirs(t *testing.T) {
	st, _, _, _, srvID := openComposeTestEnv(t)
	box, err := platformsecret.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("secret box: %v", err)
	}
	repo := infra.NewSQLComposeRepository(platformdb.Wrap(st.DB(), platformdb.DialectSQLite))
	base := newMemNodeExecutor()
	base.dirs["/opt"] = true // /opt exists, /opt/compose does not!
	exec := &strictMakeDirExecutor{memNodeExecutor: base}
	svc := app.NewComposeService(repo, exec, &stubComposeRunner{}, box)

	proj, err := svc.CreateProject(context.Background(), app.ComposeCreateInput{
		ServerID:    srvID,
		Name:        "nested-demo",
		WorkDir:     "/opt/compose/nested-demo",
		ComposeYAML: "services:\n  web:\n    image: nginx:alpine\n",
		Deploy:      false,
	}, nil)
	if err != nil {
		t.Fatalf("CreateProject with missing parent dir failed: %v", err)
	}
	if proj.WorkDir != "/opt/compose/nested-demo" || !base.dirs["/opt/compose"] || !base.dirs["/opt/compose/nested-demo"] {
		t.Fatalf("expected parent and project dirs to be created, dirs=%v", base.dirs)
	}
}
