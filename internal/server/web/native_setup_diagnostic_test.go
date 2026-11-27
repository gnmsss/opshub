package web

import (
	"context"
	"errors"
	"google.golang.org/grpc"
	"io"
	agentv1 "opshub/gen/opshub/agent/v1"
	"reflect"
	"strings"
	"testing"
)

type diagnosticAgent struct {
	*setupAgent
	fail           string
	files          map[string]string
	writes         int
	versions       int
	external       bool
	validationMode string
}

func (f *diagnosticAgent) ReadFile(ctx context.Context, r *agentv1.ReadFileRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ReadFileResponse], error) {
	if data, exists := f.files[r.Path]; exists {
		f.calls = append(f.calls, "read "+r.Path)
		return &setupRead{data: []byte(data)}, nil
	}
	return f.setupAgent.ReadFile(ctx, r, opts...)
}

func (f *diagnosticAgent) Exec(ctx context.Context, r *agentv1.ExecRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	cmd := strings.Join(r.Argv, " ")
	if cmd == "nginx -v" {
		f.versions++
	}
	if cmd == "nginx -t" && f.validationMode != "" {
		f.calls = append(f.calls, cmd)
		msgs := []*agentv1.ExecResponse{{Payload: &agentv1.ExecResponse_Stdout{Stdout: []byte("PRIVATE_CONFIG_STDOUT")}}, {Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte("PRIVATE_CONFIG_STDERR")}}}
		if f.validationMode == "nonzero" {
			msgs = append(msgs, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: 1}})
		}
		return &setupExec{messages: msgs}, nil
	}
	bad := (f.fail == "mkdir" && strings.HasPrefix(cmd, "mkdir ")) || (f.fail == "version" && f.versions == 2 && cmd == "nginx -v") || (f.fail == "validation" && cmd == "nginx -t")
	if bad {
		f.calls = append(f.calls, cmd)
		return nil, errors.New("SYNTHETIC_PRIVATE_REMOTE_PAYLOAD")
	}
	if f.fail == "save_environment" && cmd == "nginx -t" {
		f.st.Close()
	}
	return f.setupAgent.Exec(ctx, r, opts...)
}

type diagnosticWrite struct {
	grpc.ClientStream
	f    *diagnosticAgent
	path string
	data []byte
}

func (s *diagnosticWrite) Send(r *agentv1.WriteFileRequest) error {
	if h := r.GetHeader(); h != nil {
		s.path = h.Path
		s.f.calls = append(s.f.calls, "write "+h.Path)
		s.f.writes++
	}
	s.data = append(s.data, r.GetData()...)
	return nil
}
func (s *diagnosticWrite) CloseAndRecv() (*agentv1.WriteFileResponse, error) {
	s.f.files[s.path] = string(s.data)
	if s.f.external {
		s.f.files[s.path] = "EXTERNAL_CONCURRENT_CHANGE"
	}
	if s.f.fail == "common_config" {
		return nil, errors.New("SYNTHETIC_PRIVATE_RECEIPT_LOSS")
	}
	return &agentv1.WriteFileResponse{}, nil
}
func (f *diagnosticAgent) WriteFile(context.Context, ...grpc.CallOption) (grpc.ClientStreamingClient[agentv1.WriteFileRequest, agentv1.WriteFileResponse], error) {
	return &diagnosticWrite{f: f}, nil
}
func TestNativeSetupDiagnosticStages(t *testing.T) {
	for _, stage := range []string{"mkdir", "common_config", "version", "validation", "save_environment"} {
		for _, existing := range []bool{false, true} {
			t.Run(stage+map[bool]string{false: "_absent", true: "_existing"}[existing], func(t *testing.T) {
				st, m, e := setupFixture(t)
				before, _ := st.GetWebEnv(context.Background(), e.ServerID)
				f := &diagnosticAgent{setupAgent: &setupAgent{t: t, st: st, id: e.ServerID, conf: "include /etc/nginx/conf.d/*.conf;"}, fail: stage, files: map[string]string{}}
				const common = "/etc/nginx/conf.d/opshub-00-common.conf"
				if existing {
					f.files[common] = CommonConf + "# earlier managed revision\n"
				}
				err := m.setupEnvWithControl(context.Background(), e, f, func(string) {})
				var d *NativeSetupDiagnostic
				if !errors.As(err, &d) || d.Stage != stage || d.Outcome != "needs_review" {
					t.Fatalf("diagnostic %T %v", err, err)
				}
				if strings.Contains(err.Error(), "SYNTHETIC_PRIVATE") || strings.Contains(err.Error(), "已恢复") {
					t.Fatal("unsafe diagnostic")
				}
				if d.EnvironmentSave != "not_attempted" && stage != "save_environment" {
					t.Fatal("unexpected save")
				}
				switch stage {
				case "mkdir":
					if d.Directories != "unknown" || d.CommonConfig != "not_attempted" || f.writes != 0 {
						t.Fatal(d)
					}
				case "common_config":
					if d.Directories != "acknowledged" || d.CommonConfig != "unknown" || d.Validation != "not_attempted" {
						t.Fatal(d)
					}
				case "version":
					if d.CommonConfig != "acknowledged" || d.Validation != "not_attempted" {
						t.Fatal(d)
					}
				case "validation":
					if d.CommonConfig != "acknowledged" || d.Validation != "unknown" {
						t.Fatal(d)
					}
				case "save_environment":
					if d.Validation != "passed" || d.EnvironmentSave != "unknown" {
						t.Fatal(d)
					}
				}
				if stage != "mkdir" && (f.writes != 1 || f.files[common] != CommonConf) {
					t.Fatal("write was restored or repeated")
				}
				for _, call := range f.calls {
					if strings.Contains(call, "reload") || strings.HasPrefix(call, "read ") && call != "read /etc/nginx/nginx.conf" && call != "read "+common {
						t.Fatal("unexpected recovery/read/reload", f.calls)
					}
				}
				if stage != "save_environment" {
					after, er := st.GetWebEnv(context.Background(), e.ServerID)
					if er != nil || !reflect.DeepEqual(before, after) {
						t.Fatal("environment changed")
					}
				}
			})
		}
	}
}
func TestNativeSetupReceiptLossLeavesExternalChange(t *testing.T) {
	st, m, e := setupFixture(t)
	f := &diagnosticAgent{setupAgent: &setupAgent{t: t, st: st, id: e.ServerID, conf: "include /etc/nginx/conf.d/*.conf;"}, fail: "common_config", external: true, files: map[string]string{}}
	err := m.setupEnvWithControl(context.Background(), e, f, func(string) {})
	var d *NativeSetupDiagnostic
	if !errors.As(err, &d) || d.CommonConfig != "unknown" || f.writes != 1 || f.files["/etc/nginx/conf.d/opshub-00-common.conf"] != "EXTERNAL_CONCURRENT_CHANGE" {
		t.Fatal("unsafe recovery", err)
	}
}
func TestNativeSetupPreflightDiagnostic(t *testing.T) {
	st, m, e := setupFixture(t)
	f := &setupAgent{t: t, st: st, id: e.ServerID, execErr: io.ErrUnexpectedEOF}
	err := m.setupEnvWithControl(context.Background(), e, f, func(string) {})
	var d *NativeSetupDiagnostic
	if !errors.As(err, &d) || d.Stage != "preflight" || d.Outcome != "not_started" || d.Directories != "not_attempted" || d.CommonConfig != "not_attempted" {
		t.Fatal(err)
	}
}

func TestNativeSetupValidationStreamFailures(t *testing.T) {
	for _, mode := range []string{"nonzero", "missing_exit"} {
		for _, existing := range []bool{false, true} {
			t.Run(mode+map[bool]string{true: "_existing", false: "_absent"}[existing], func(t *testing.T) {
				st, m, e := setupFixture(t)
				before, _ := st.GetWebEnv(context.Background(), e.ServerID)
				f := &diagnosticAgent{setupAgent: &setupAgent{t: t, st: st, id: e.ServerID, conf: "include /etc/nginx/conf.d/*.conf;"}, validationMode: mode, files: map[string]string{}}
				const common = "/etc/nginx/conf.d/opshub-00-common.conf"
				if existing {
					f.files[common] = CommonConf + "# earlier managed revision\n"
				}
				err := m.setupEnvWithControl(context.Background(), e, f, func(string) {})
				var got *NativeSetupDiagnostic
				want := NativeSetupDiagnostic{SchemaVersion: 1, Stage: "validation", Outcome: "needs_review", Directories: "acknowledged", CommonConfig: "acknowledged", Validation: "unknown", EnvironmentSave: "not_attempted"}
				if !errors.As(err, &got) || *got != want {
					t.Fatal("incomplete diagnostic", err)
				}
				if strings.Contains(err.Error(), "PRIVATE_CONFIG") || strings.Contains(err.Error(), "已恢复") {
					t.Fatal("raw or false recovery")
				}
				if f.writes != 1 || f.files[common] != CommonConf {
					t.Fatal("restored or repeated write")
				}
				for _, call := range f.calls {
					if strings.Contains(call, "reload") || strings.HasPrefix(call, "read ") && call != "read /etc/nginx/nginx.conf" && call != "read "+common {
						t.Fatal("recovery side effect")
					}
				}
				after, er := st.GetWebEnv(context.Background(), e.ServerID)
				if er != nil || !reflect.DeepEqual(before, after) {
					t.Fatal("environment changed")
				}
			})
		}
	}
}
