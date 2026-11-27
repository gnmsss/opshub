package web

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"io"
	"log/slog"
	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type setupAgent struct {
	agentv1.AgentControlServiceClient
	calls            []string
	conf             string
	execErr, readErr error
	exit             int32
	cancel           context.CancelFunc
	st               *store.Store
	id               string
	t                *testing.T
}
type setupExec struct {
	grpc.ClientStream
	messages []*agentv1.ExecResponse
}

func (s *setupExec) Recv() (*agentv1.ExecResponse, error) {
	if len(s.messages) == 0 {
		return nil, io.EOF
	}
	m := s.messages[0]
	s.messages = s.messages[1:]
	return m, nil
}
func (f *setupAgent) Exec(ctx context.Context, r *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	cmd := strings.Join(r.Argv, " ")
	f.calls = append(f.calls, cmd)
	if cmd == "nginx -v" && len(f.calls) == 1 {
		if f.execErr != nil {
			return nil, f.execErr
		}
		if f.exit != 0 {
			return &setupExec{messages: []*agentv1.ExecResponse{{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: f.exit}}}}, nil
		}
	}
	if cmd == "nginx -s reload" {
		e, err := f.st.GetWebEnv(ctx, f.id)
		if err != nil || e.NginxVersion != "1.28.0" {
			f.t.Fatal("reload before persisted validated environment", err)
		}
	}
	return &setupExec{messages: []*agentv1.ExecResponse{{Payload: &agentv1.ExecResponse_Stdout{Stdout: []byte("nginx/1.28.0")}}, {Payload: &agentv1.ExecResponse_ExitCode{}}}}, nil
}

type setupRead struct {
	grpc.ClientStream
	data   []byte
	info   *agentv1.FileInfo
	err    error
	sent   bool
	cancel context.CancelFunc
}

func (s *setupRead) Recv() (*agentv1.ReadFileResponse, error) {
	if !s.sent {
		s.sent = true
		info := s.info
		if info == nil {
			info = &agentv1.FileInfo{Size: int64(len(s.data))}
		}
		return &agentv1.ReadFileResponse{Info: info, Data: s.data}, nil
	}
	if s.cancel != nil {
		s.cancel()
	}
	if s.err != nil {
		return nil, s.err
	}
	return nil, io.EOF
}
func (f *setupAgent) ReadFile(ctx context.Context, r *agentv1.ReadFileRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ReadFileResponse], error) {
	f.calls = append(f.calls, "read "+r.Path)
	if strings.HasSuffix(r.Path, "/opshub-00-common.conf") {
		return nil, status.Error(codes.NotFound, "fixture has no common file")
	}
	if r.Path != "/etc/nginx/nginx.conf" {
		f.t.Fatal("unexpected read")
	}
	if _, ok := ctx.Deadline(); !ok {
		f.t.Fatal("unbounded preflight read")
	}
	return &setupRead{data: []byte(f.conf), err: f.readErr, cancel: f.cancel}, nil
}

func (f *setupAgent) ListDir(_ context.Context, r *agentv1.ListDirRequest, _ ...grpc.CallOption) (*agentv1.ListDirResponse, error) {
	f.calls = append(f.calls, "list "+r.Path)
	return &agentv1.ListDirResponse{Path: r.Path}, nil
}

type setupWrite struct {
	grpc.ClientStream
	f *setupAgent
}

func (s *setupWrite) Send(r *agentv1.WriteFileRequest) error {
	if h := r.GetHeader(); h != nil {
		s.f.calls = append(s.f.calls, "write "+h.Path)
	}
	return nil
}
func (s *setupWrite) CloseAndRecv() (*agentv1.WriteFileResponse, error) {
	return &agentv1.WriteFileResponse{}, nil
}
func (f *setupAgent) WriteFile(context.Context, ...grpc.CallOption) (grpc.ClientStreamingClient[agentv1.WriteFileRequest, agentv1.WriteFileResponse], error) {
	return &setupWrite{f: f}, nil
}
func setupFixture(t *testing.T) (*store.Store, *Manager, *store.WebEnv) {
	t.Helper()
	st, e := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	u, e := st.CreateUser(ctx, "synthetic", "not-a-real-password-hash")
	if e != nil {
		t.Fatal(e)
	}
	token, _, e := st.CreateEnrollToken(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	srv, _, e := st.RegisterServer(ctx, token, store.HostInfo{})
	if e != nil {
		t.Fatal(e)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := NewManager(st, hub.New(st, log), nil, log)
	env := &store.WebEnv{ServerID: srv.ID, Mode: "native", HTTPPort: 80, HTTPSPort: 443, NginxVersion: "old"}
	if e := st.SaveWebEnv(ctx, env); e != nil {
		t.Fatal(e)
	}
	return st, m, env
}
func TestSetupNativePreflightFailuresNoMutation(t *testing.T) {
	for _, name := range []string{"binary_exit", "exec_timeout", "missing_include", "comment_only", "missing_file", "permission", "partial_read_timeout", "cancel_after_read"} {
		t.Run(name, func(t *testing.T) {
			st, m, env := setupFixture(t)
			before, _ := st.GetWebEnv(context.Background(), env.ServerID)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &setupAgent{t: t, st: st, id: env.ServerID, conf: "http {\n include /etc/nginx/conf.d/*.conf;\n}"}
			switch name {
			case "binary_exit":
				f.exit = 127
			case "exec_timeout":
				f.execErr = context.DeadlineExceeded
			case "missing_include":
				f.conf = "events {}"
			case "comment_only":
				f.conf = "# include /etc/nginx/conf.d/*.conf;"
			case "missing_file":
				f.readErr = status.Error(codes.NotFound, "synthetic")
			case "permission":
				f.readErr = status.Error(codes.PermissionDenied, "synthetic")
			case "partial_read_timeout":
				f.readErr = context.DeadlineExceeded
			case "cancel_after_read":
				f.cancel = cancel
			}
			err := m.setupEnvWithControl(ctx, env, f, func(string) {})
			if err == nil {
				t.Fatal("expected failure")
			}
			for _, call := range f.calls {
				if call != "nginx -v" && call != "read /etc/nginx/nginx.conf" {
					t.Fatal("mutation before preflight", f.calls)
				}
			}
			after, e := st.GetWebEnv(context.Background(), env.ServerID)
			if e != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("environment changed", e)
			}
		})
	}
}
func TestSetupNativePreflightSuccessOrder(t *testing.T) {
	st, m, env := setupFixture(t)
	f := &setupAgent{t: t, st: st, id: env.ServerID, conf: "http {\n include /etc/nginx/conf.d/*.conf;\n}"}
	if e := m.setupEnvWithControl(context.Background(), env, f, func(string) {}); e != nil {
		t.Fatal(e)
	}
	want := []string{"nginx -v", "read /etc/nginx/nginx.conf", "mkdir -p " + strings.Join(ResolveEnv(env).Dirs(), " "), "read /etc/nginx/conf.d/opshub-00-common.conf", "list /etc/nginx/conf.d", "write /etc/nginx/conf.d/opshub-00-common.conf", "nginx -v", "nginx -t", "nginx -s reload"}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("order: %v", f.calls)
	}
}
func TestSetupEnvControlGuard(t *testing.T) {
	st, m, env := setupFixture(t)
	if e := m.SetupEnv(context.Background(), env, func(string) { t.Fatal("offline setup proceeded") }); !isControlDiagnostic(e) {
		t.Fatal(e)
	}
	ctx := context.Background()
	u, e := st.CreateUser(ctx, "ssh-owner", "synthetic")
	if e != nil {
		t.Fatal(e)
	}
	token, e := st.CreateSession(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	pub, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	key, e := ssh.NewPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	row, e := st.CreateSSHServer(ctx, u.ID, token, store.SSHConnection{ServerID: store.RandomToken(8), Name: "synthetic", Host: "192.0.2.10", Port: 22, Username: "synthetic", AuthType: "password", HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), EncryptedCredential: "synthetic-not-used"})
	if e != nil {
		t.Fatal(e)
	}
	if e = m.SetupEnv(ctx, &store.WebEnv{ServerID: row.ServerID, Mode: "native"}, func(string) { t.Fatal("SSH setup proceeded") }); !isControlDiagnostic(e) {
		t.Fatal(e)
	}
	if _, e = st.GetWebEnv(ctx, row.ServerID); !errors.Is(e, store.ErrNotFound) {
		t.Fatal("SSH env persisted", e)
	}
}

func TestSetupDockerKeepsOriginalSequence(t *testing.T) {
	st, m, env := setupFixture(t)
	env.Mode = "docker"
	env.BaseDir = "/synthetic"
	f := &setupAgent{t: t, st: st, id: env.ServerID}
	if e := m.setupEnvWithControl(context.Background(), env, f, func(string) {}); e != nil {
		t.Fatal(e)
	}
	want := []string{"mkdir -p " + strings.Join(ResolveEnv(env).Dirs(), " "), "read /synthetic/nginx/conf.d/opshub-00-common.conf", "list /synthetic/nginx/conf.d", "write /synthetic/nginx/conf.d/opshub-00-common.conf", "write /synthetic/nginx/docker-compose.yml", "docker compose version", "docker compose -p opshub-nginx -f /synthetic/nginx/docker-compose.yml up -d", "docker exec opshub-nginx nginx -v", "docker exec opshub-nginx nginx -t", "docker exec opshub-nginx nginx -s reload"}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("docker order: %v", f.calls)
	}
}

func isControlDiagnostic(err error) bool {
	var d *NativeSetupDiagnostic
	return errors.As(err, &d) && d.Stage == "control" && d.Outcome == "not_started"
}
