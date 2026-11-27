package web

import (
	"context"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"io"
	agentv1 "opshub/gen/opshub/agent/v1"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type detectAgent struct {
	mu sync.Mutex
	agentv1.AgentControlServiceClient
	calls                       []string
	execErr, readErr, dockerErr error
	exit                        int32
	noExit                      bool
	conf                        string
	containerJSON               string
	execWhitespace              bool
	partial                     bool
	execPartial                 bool
	cancel                      context.CancelFunc
}
type detectExec struct {
	setupExec
	err error
}

func (s *detectExec) Recv() (*agentv1.ExecResponse, error) {
	if len(s.messages) == 0 && s.err != nil {
		return nil, s.err
	}
	return s.setupExec.Recv()
}

type detectDocker struct {
	grpc.ClientStream
	sent       bool
	containers bool
	data       []byte
}

func (s *detectDocker) Recv() (*agentv1.DockerResponse, error) {
	if s.sent {
		return nil, io.EOF
	}
	s.sent = true
	if s.containers {
		if s.data == nil {
			s.data = []byte(`[]`)
		}
		return &agentv1.DockerResponse{Status: 200, Data: s.data}, nil
	}
	return &agentv1.DockerResponse{Status: 200, Data: []byte(`{"ServerVersion":"synthetic","APIVersion":"1.45"}`)}, nil
}
func (f *detectAgent) Docker(ctx context.Context, r *agentv1.DockerRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.DockerResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "docker "+r.Method+" "+r.Path)
	if r.Method != "GET" || (r.Path != "/info" && r.Path != "/version" && r.Path != "/containers/json?all=1") {
		panic("unexpected Docker mutation")
	}
	if f.dockerErr != nil {
		return nil, f.dockerErr
	}
	var data []byte
	if f.containerJSON != "" {
		data = []byte(f.containerJSON)
	}
	return &detectDocker{containers: strings.HasPrefix(r.Path, "/containers/json"), data: data}, nil
}
func (f *detectAgent) Exec(ctx context.Context, r *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(r.Argv, " "))
	if reflect.DeepEqual(r.Argv, []string{"__opshub_hostops_fileops__", "resolve_executable"}) {
		return nil, status.Error(codes.Unimplemented, "legacy agent")
	}
	if len(r.Argv) != 2 || (r.Argv[1] != "-v" && r.Argv[1] != "-V") {
		panic("unexpected mutation command")
	}
	if f.execErr != nil && !f.execPartial {
		return nil, f.execErr
	}
	output := "nginx/1.28.0"
	if f.execWhitespace {
		output = " \n\t"
	}
	msgs := []*agentv1.ExecResponse{{Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte(output)}}}
	if !f.noExit && !f.execPartial {
		msgs = append(msgs, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: f.exit}})
	}
	return &detectExec{setupExec: setupExec{messages: msgs}, err: f.execErr}, nil
}
func (f *detectAgent) ReadFile(ctx context.Context, r *agentv1.ReadFileRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ReadFileResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "read nginx.conf")
	if r.MaxSize != 16<<20 {
		panic("unexpected read")
	}
	if f.readErr != nil && !f.partial {
		return nil, f.readErr
	}
	return &setupRead{data: []byte(f.conf), err: f.readErr, cancel: f.cancel}, nil
}
func TestDetectionEvidenceStates(t *testing.T) {
	cases := []struct {
		name, native, config, docker string
		edit                         func(*detectAgent)
	}{
		{"verified", "verified", "include_verified", "verified", func(f *detectAgent) {}},
		{"path_lookup_missing", "path_missing", "include_verified", "verified", func(f *detectAgent) { f.execErr = status.Error(codes.NotFound, "arbitrary untranslated") }},
		{"partial_exec_notfound", "unknown", "include_verified", "verified", func(f *detectAgent) { f.execPartial = true; f.execErr = status.Error(codes.NotFound, "synthetic") }},
		{"whitespace_exec_notfound", "unknown", "include_verified", "verified", func(f *detectAgent) {
			f.execPartial = true
			f.execWhitespace = true
			f.execErr = status.Error(codes.NotFound, "synthetic")
		}},
		{"exit127_unknown", "unknown", "include_verified", "verified", func(f *detectAgent) { f.exit = 127 }},
		{"permission_unknown", "unknown", "include_verified", "verified", func(f *detectAgent) { f.execErr = status.Error(codes.PermissionDenied, "nginx not found") }},
		{"failedprecondition_unknown", "unknown", "include_verified", "verified", func(f *detectAgent) { f.execErr = status.Error(codes.FailedPrecondition, "not installed") }},
		{"timeout_unknown", "unknown", "include_verified", "verified", func(f *detectAgent) { f.execErr = context.DeadlineExceeded }},
		{"transport_unknown", "unknown", "include_verified", "verified", func(f *detectAgent) { f.execErr = status.Error(codes.Unavailable, "synthetic") }},
		{"no_exit_unknown", "unknown", "include_verified", "verified", func(f *detectAgent) { f.noExit = true }},
		{"config_missing_independent", "verified", "file_missing", "verified", func(f *detectAgent) { f.readErr = status.Error(codes.NotFound, "synthetic") }},
		{"include_missing", "verified", "include_missing", "verified", func(f *detectAgent) { f.conf = "# include /etc/nginx/conf.d/*.conf;" }},
		{"read_permission", "verified", "unknown", "verified", func(f *detectAgent) { f.readErr = status.Error(codes.PermissionDenied, "synthetic") }},
		{"partial_timeout", "verified", "unknown", "verified", func(f *detectAgent) { f.partial = true; f.readErr = context.DeadlineExceeded }},
		{"partial_notfound_unknown", "verified", "unknown", "verified", func(f *detectAgent) { f.partial = true; f.readErr = status.Error(codes.NotFound, "synthetic") }},
		{"docker_unavailable_unknown", "verified", "include_verified", "unknown", func(f *detectAgent) { f.dockerErr = status.Error(codes.Unavailable, "not installed") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &detectAgent{conf: "http {\ninclude /etc/nginx/conf.d/*.conf;\n}"}
			c.edit(f)
			d := new(Manager).Detect(context.Background(), f)
			if d.NativeStatus != c.native || d.ConfigStatus != c.config || d.DockerStatus != c.docker {
				t.Fatalf("states %+v", d)
			}
			if d.NativeNginx != (c.native == "verified") || d.ConfDIncluded != (c.config == "include_verified") || d.Docker != (c.docker == "verified") {
				t.Fatal("inconsistent compatibility booleans")
			}
			if d.NativeStatus != "verified" && d.NativeVersion != "" {
				t.Fatal("unverified version")
			}
			if len(f.calls) < 3 {
				t.Fatal("independent readonly probes missing")
			}
		})
	}
}
func TestDetectionCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := &detectAgent{}
	d := new(Manager).Detect(ctx, f)
	if !reflect.DeepEqual(d, UncheckedDetection()) || len(f.calls) != 0 {
		t.Fatal("canceled detection performed RPC")
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	f = &detectAgent{conf: "include /etc/nginx/conf.d/*.conf;", cancel: cancel}
	d = new(Manager).Detect(ctx, f)
	if d.ConfigStatus != "unknown" || d.ConfDIncluded {
		t.Fatal("canceled EOF accepted")
	}
}
