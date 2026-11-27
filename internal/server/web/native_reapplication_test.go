package web

import (
	"context"
	"errors"
	"fmt"
	"google.golang.org/grpc"
	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
	"strings"
	"testing"
)

type reapplyAgent struct {
	restoreFail bool
	afterReload context.CancelFunc
	*diagnosticAgent
	checks, reloads       int
	failCheck, failReload int
	timeout               bool
}

func (f *reapplyAgent) ReadFile(ctx context.Context, r *agentv1.ReadFileRequest, o ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ReadFileResponse], error) {
	if r.Path == "/etc/nginx/nginx.conf" || strings.HasSuffix(r.Path, "/opshub-00-common.conf") {
		return f.diagnosticAgent.ReadFile(ctx, r, o...)
	}
	f.calls = append(f.calls, "read "+r.Path)
	data := managedSiteConfig("# OLD_SITE\n")
	if candidate, exists := f.files[r.Path]; exists {
		data = candidate
	}
	return &setupRead{data: []byte(data)}, nil
}
func (f *reapplyAgent) Exec(ctx context.Context, r *agentv1.ExecRequest, o ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	cmd := strings.Join(r.Argv, " ")
	if cmd == "nginx -t" {
		f.checks++
		if f.checks == f.failCheck {
			f.calls = append(f.calls, cmd)
			if f.timeout {
				return nil, context.DeadlineExceeded
			}
			return &setupExec{messages: []*agentv1.ExecResponse{{Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte("PRIVATE_SITE")}}, {Payload: &agentv1.ExecResponse_ExitCode{ExitCode: 1}}}}, nil
		}
	}
	if cmd == "nginx -s reload" {
		f.reloads++
		if f.reloads == f.failReload {
			f.calls = append(f.calls, cmd)
			return nil, context.DeadlineExceeded
		}
	}
	stream, err := f.setupAgent.Exec(ctx, r, o...)
	if cmd == "nginx -s reload" && err == nil && f.afterReload != nil {
		return &cancelAfterExec{AgentControlService_ExecClient: stream, cancel: f.afterReload}, nil
	}
	return stream, err
}
func TestNativeSetupReapplication(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		check, reload            int
		timeout                  bool
		ack, attempt, wantReload int
		stage                    string
	}{
		{name: "all_success", ack: 3, attempt: 3, wantReload: 4},
		{name: "first_site_validation", check: 2, attempt: 1, stage: "reapply_site"},
		{name: "restore_receipt_failure", check: 2, attempt: 1, stage: "reapply_site"},
		{name: "second_site_validation", check: 3, ack: 1, attempt: 2, wantReload: 1, stage: "reapply_site"},
		{name: "second_site_timeout", check: 3, timeout: true, ack: 1, attempt: 2, wantReload: 1, stage: "reapply_site"},
		{name: "second_nested_reload", reload: 2, ack: 1, attempt: 2, wantReload: 2, stage: "reapply_site"},
		{name: "final_reload", reload: 4, ack: 3, attempt: 3, wantReload: 4, stage: "final_reload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, m, e := setupFixture(t)
			// Insert out of order, then use actual Store ordering for expectations.
			for _, n := range []string{"c.example", "a.example", "b.example"} {
				s := &store.Site{ServerID: e.ServerID, Name: n, Domains: []string{n}, Type: "proxy", Config: store.SiteConfig{Upstream: "http://127.0.0.1:8080"}}
				if err := st.SaveSite(context.Background(), s); err != nil {
					t.Fatal(err)
				}
			}
			sites, err := st.ListSites(context.Background(), e.ServerID)
			if err != nil {
				t.Fatal(err)
			}
			f := &reapplyAgent{diagnosticAgent: &diagnosticAgent{setupAgent: &setupAgent{t: t, st: st, id: e.ServerID, conf: "include /etc/nginx/conf.d/*.conf;"}, files: map[string]string{}}, failCheck: tc.check, failReload: tc.reload, timeout: tc.timeout, restoreFail: tc.name == "restore_receipt_failure"}
			var logs []string
			err = m.setupEnvWithControl(context.Background(), e, f, func(s string) { logs = append(logs, s) })
			if tc.stage == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				var d *NativeSetupDiagnostic
				if !errors.As(err, &d) {
					t.Fatal(err)
				}
				r := d.Reapplication
				if d.SchemaVersion != 1 || d.Stage != tc.stage || d.Outcome != "needs_review" || d.EnvironmentSave != "acknowledged" || d.CommonConfig != "acknowledged" || d.Directories != "acknowledged" || d.Validation != "passed" || r == nil || r.Total == nil || *r.Total != 3 || r.Attempted != tc.attempt || r.Acknowledged != tc.ack {
					t.Fatalf("bad diagnostic %#v", d)
				}
				if tc.stage == "reapply_site" {
					if r.FailedSiteID != fmt.Sprint(sites[tc.attempt-1].ID) || r.FinalReload != "not_attempted" {
						t.Fatal(r)
					}
				} else if r.FailedSiteID != "" || r.FinalReload != "unknown" {
					t.Fatal(r)
				}
				if strings.Contains(err.Error(), "PRIVATE_SITE") || strings.Contains(strings.Join(logs, "\n"), "PRIVATE_SITE") || strings.Contains(err.Error(), "已恢复") {
					t.Fatal("raw/false recovery")
				}
			}
			if f.reloads != tc.wantReload {
				t.Fatalf("reloads %d", f.reloads)
			}
			for i, s := range sites {
				_, written := f.files[ResolveEnv(e).ConfPath(s.Name)]
				if written != (i < tc.attempt) {
					t.Fatalf("unexpected site write %d %v", i, written)
				}
			}
			saved, err := st.GetWebEnv(context.Background(), e.ServerID)
			if err != nil || saved.NginxVersion != "1.28.0" {
				t.Fatal("saved state lost")
			}
		})
	}
}
func TestNativeSetupListFailure(t *testing.T) {
	st, m, e := setupFixture(t)
	st.Close()
	d := newNativeSetupDiagnostic("list_sites")
	d.Reapplication = &NativeSetupReapplication{FinalReload: "not_attempted"}
	f := &setupAgent{t: t}
	if err := m.reapplySetupSites(context.Background(), e.ServerID, ResolveEnv(e), f, d, func(string) {}); err == nil {
		t.Fatal("expected list failure")
	}
	if len(f.calls) != 0 || d.Reapplication.Total != nil || d.Reapplication.Attempted != 0 {
		t.Fatal("dispatched after list failure")
	}
}

func TestSetupReapplicationDockerKeepsContinueBehavior(t *testing.T) {
	st, m, e := setupFixture(t)
	for _, n := range []string{"c.example", "a.example", "b.example"} {
		if err := st.SaveSite(context.Background(), &store.Site{ServerID: e.ServerID, Name: n, Domains: []string{n}, Type: "proxy", Config: store.SiteConfig{Upstream: "http://127.0.0.1:8080"}}); err != nil {
			t.Fatal(err)
		}
	}
	e.NginxVersion = "1.28.0"
	if err := st.SaveWebEnv(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	// nil diagnostic is the unchanged Docker branch; native command fixture
	// isolates its loop semantics without starting Compose or sleeping.
	f := &reapplyAgent{diagnosticAgent: &diagnosticAgent{setupAgent: &setupAgent{t: t, st: st, id: e.ServerID}, files: map[string]string{}}, failCheck: 2}
	if err := m.reapplySetupSites(context.Background(), e.ServerID, ResolveEnv(e), f, nil, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if f.checks != 3 || f.reloads != 3 || len(f.files) != 3 {
		t.Fatal("legacy continuation changed", f.checks, f.reloads)
	}
}
func TestNativeReapplicationCanceledBeforeNextSite(t *testing.T) {
	st, m, e := setupFixture(t)
	for _, n := range []string{"a.example", "b.example"} {
		if err := st.SaveSite(context.Background(), &store.Site{ServerID: e.ServerID, Name: n, Domains: []string{n}, Type: "proxy", Config: store.SiteConfig{Upstream: "http://127.0.0.1:8080"}}); err != nil {
			t.Fatal(err)
		}
	}
	e.NginxVersion = "1.28.0"
	if err := st.SaveWebEnv(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &reapplyAgent{diagnosticAgent: &diagnosticAgent{setupAgent: &setupAgent{t: t, st: st, id: e.ServerID}, files: map[string]string{}}}
	d := newNativeSetupDiagnostic("list_sites")
	d.Reapplication = &NativeSetupReapplication{FinalReload: "not_attempted"}
	// Cancel as the nested reload's successful exit frame is acknowledged.
	f.afterReload = cancel
	err := m.reapplySetupSites(ctx, e.ServerID, ResolveEnv(e), f, d, func(string) {})
	if !errors.Is(err, context.Canceled) || f.reloads != 1 || len(f.files) != 1 || d.Reapplication.Acknowledged != 1 || d.Reapplication.Attempted != 1 || d.Stage != "reapply_interrupted" {
		t.Fatal("continued after cancel", err, d, f.calls)
	}
}

func TestNativeReapplicationCanceledBeforeFinalReload(t *testing.T) {
	st, m, e := setupFixture(t)
	for _, n := range []string{"a.example"} {
		if err := st.SaveSite(context.Background(), &store.Site{ServerID: e.ServerID, Name: n, Domains: []string{n}, Type: "proxy", Config: store.SiteConfig{Upstream: "http://127.0.0.1:8080"}}); err != nil {
			t.Fatal(err)
		}
	}
	e.NginxVersion = "1.28.0"
	if err := st.SaveWebEnv(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &reapplyAgent{diagnosticAgent: &diagnosticAgent{setupAgent: &setupAgent{t: t, st: st, id: e.ServerID}, files: map[string]string{}}}
	d := newNativeSetupDiagnostic("list_sites")
	d.Reapplication = &NativeSetupReapplication{FinalReload: "not_attempted"}
	// Cancel as the nested reload's successful exit frame is acknowledged.
	f.afterReload = cancel
	err := m.reapplySetupSites(ctx, e.ServerID, ResolveEnv(e), f, d, func(string) {})
	if !errors.Is(err, context.Canceled) || f.reloads != 1 || len(f.files) != 1 || d.Reapplication.Acknowledged != 1 || d.Reapplication.Attempted != 1 || d.Stage != "final_reload" || d.Reapplication.FinalReload != "not_attempted" {
		t.Fatal("continued after cancel", err, d, f.calls)
	}
}

type cancelAfterExec struct {
	agentv1.AgentControlService_ExecClient
	cancel context.CancelFunc
}

func (s *cancelAfterExec) Recv() (*agentv1.ExecResponse, error) {
	r, e := s.AgentControlService_ExecClient.Recv()
	if e != nil {
		s.cancel()
	} else if _, ok := r.Payload.(*agentv1.ExecResponse_ExitCode); ok {
		s.cancel()
	}
	return r, e
}

type reapplyWrite struct {
	*diagnosticWrite
	fail bool
}

func (s *reapplyWrite) CloseAndRecv() (*agentv1.WriteFileResponse, error) {
	r, e := s.diagnosticWrite.CloseAndRecv()
	if s.fail && string(s.data) == managedSiteConfig("# OLD_SITE\n") {
		return nil, errors.New("PRIVATE_RESTORE_RECEIPT")
	}
	return r, e
}
func (f *reapplyAgent) WriteFile(context.Context, ...grpc.CallOption) (grpc.ClientStreamingClient[agentv1.WriteFileRequest, agentv1.WriteFileResponse], error) {
	return &reapplyWrite{diagnosticWrite: &diagnosticWrite{f: f.diagnosticAgent}, fail: f.restoreFail}, nil
}
