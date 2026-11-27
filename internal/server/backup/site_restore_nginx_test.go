package backup

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/grpc"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

type restoreNginxAgent struct {
	agentv1.AgentControlServiceClient
	calls                        []*agentv1.ExecRequest
	failCheck, noConf, loseCheck bool
}

func (f *restoreNginxAgent) Exec(ctx context.Context, r *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	f.calls = append(f.calls, r)
	code := int32(0)
	if r.Argv[0] == "test" && f.noConf {
		code = 1
	}
	if r.Argv[len(r.Argv)-1] == "-t" {
		if f.loseCheck {
			return nil, context.DeadlineExceeded
		}
		if f.failCheck {
			code = 1
		}
	}
	return &fakeExecStream{exitCode: code}, nil
}
func TestRestoreSiteUsesNginxArgvAndRollsBackConfirmedFailure(t *testing.T) {
	for _, e := range []*store.WebEnv{{Mode: "native", NginxBin: "/www/server/nginx/sbin/nginx", NginxConfDir: "/www/server/panel/vhost/nginx"}, {Mode: "docker", BaseDir: "/opt/opshub@prod+blue"}} {
		env := web.ResolveEnv(e)
		for _, mode := range []string{"success", "rejected", "no_config", "lost_receipt"} {
			t.Run(e.Mode+"_"+mode, func(t *testing.T) {
				a := &restoreNginxAgent{failCheck: mode == "rejected", noConf: mode == "no_config", loseCheck: mode == "lost_receipt"}
				err := restoreSiteFilesAndReload(t.Context(), a, env, &store.Site{Name: "fixture.example"}, "/tmp/archive.tgz", "/tmp/fixture-stage")
				if (err != nil) != (mode == "rejected" || mode == "lost_receipt") {
					t.Fatal(err)
				}
				for _, r := range a.calls {
					if r.Argv[0] == "sh" && (strings.Contains(r.Argv[2], "nginx -t") || strings.Contains(r.Argv[2], "-s reload") || strings.Contains(r.Argv[2], e.NginxBin) && e.NginxBin != "") {
						t.Fatal("Nginx command entered shell", r.Argv)
					}
				}
				if mode == "no_config" {
					if len(a.calls) != 2 {
						t.Fatal(a.calls)
					}
					return
				}
				if !reflect.DeepEqual(a.calls[2].Argv, env.NginxCmd("-t")) {
					t.Fatal(a.calls[2])
				}
				switch mode {
				case "success":
					if len(a.calls) != 4 || !reflect.DeepEqual(a.calls[3].Argv, env.NginxCmd("-s", "reload")) {
						t.Fatal(a.calls)
					}
				case "rejected":
					if len(a.calls) != 4 || a.calls[3].Argv[0] != "sh" || !strings.Contains(a.calls[3].Argv[2], "prev.nginx.conf") {
						t.Fatal(a.calls)
					}
				case "lost_receipt":
					if len(a.calls) != 3 || !errors.Is(err, context.DeadlineExceeded) {
						t.Fatal(a.calls, err)
					}
				}
			})
		}
	}
}
func TestRestoreRejectsTamperedStoredPathsBeforeRPC(t *testing.T) {
	st, _, m, id := openWave2CTestManager(t)
	site := &store.Site{ID: 1, ServerID: id, Name: "fixture.example"}
	rec := &store.BackupRecord{Kind: "site", Status: "success", ServerID: id, SHA256: strings.Repeat("a", 64)}
	for _, e := range []*store.WebEnv{{Mode: "native", NginxBin: "/tmp/nginx;id"}, {Mode: "native", NginxConfDir: "/etc/../root"}, {Mode: "docker", BaseDir: "/opt/app$(id)"}} {
		e.ServerID = id
		e.HTTPPort = 80
		e.HTTPSPort = 443
		if err := st.SaveWebEnv(t.Context(), e); err != nil {
			t.Fatal(err)
		}
		if err := m.RestoreSite(t.Context(), site, rec); err == nil || !strings.Contains(err.Error(), "路径无效") {
			t.Fatal(err)
		}
	}
}
