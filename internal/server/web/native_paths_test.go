package web

import (
	"context"
	"google.golang.org/grpc"
	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
	"slices"
	"strings"
	"testing"
)

type customSetupAgent struct {
	*setupAgent
	bin, main, confDir string
	commands           []string
}

func (f *customSetupAgent) Exec(ctx context.Context, r *agentv1.ExecRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	f.commands = append(f.commands, strings.Join(r.Argv, " "))
	if r.Argv[0] == f.bin {
		if r.Argv[1] == "-V" {
			return &setupExec{messages: []*agentv1.ExecResponse{{Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte("nginx/1.28.0 --conf-path=" + f.main)}}, {Payload: &agentv1.ExecResponse_ExitCode{}}}}, nil
		}
		r = &agentv1.ExecRequest{Argv: append([]string{"nginx"}, r.Argv[1:]...), TimeoutSeconds: r.TimeoutSeconds}
	}
	return f.setupAgent.Exec(ctx, r, opts...)
}
func (f *customSetupAgent) ReadFile(ctx context.Context, r *agentv1.ReadFileRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ReadFileResponse], error) {
	if r.Path == f.confDir+"/opshub-00-common.conf" {
		return f.setupAgent.ReadFile(ctx, r, opts...)
	}
	if r.Path != f.main {
		f.t.Fatal("wrong main config", r.Path)
	}
	return &setupRead{data: []byte("http { include " + f.confDir + "/*.conf; }")}, nil
}

type customSiteAgent struct {
	*certificateAgent
	bin      string
	commands []string
}

type nativePathDialer struct {
	agentv1.AgentControlServiceClient
}

func (d nativePathDialer) DialControl(context.Context, string) (agentv1.AgentControlServiceClient, error) {
	return d.AgentControlServiceClient, nil
}
func (d nativePathDialer) DialVerifiedControl(ctx context.Context, _ string) (agentv1.AgentControlServiceClient, context.Context, error) {
	return d.AgentControlServiceClient, ctx, nil
}

func (f *customSiteAgent) Exec(ctx context.Context, r *agentv1.ExecRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	f.commands = append(f.commands, strings.Join(r.Argv, " "))
	if r.Argv[0] != f.bin {
		f.t.Fatal("wrong binary", r.Argv)
	}
	return f.certificateAgent.Exec(ctx, &agentv1.ExecRequest{Argv: append([]string{"nginx"}, r.Argv[1:]...)}, opts...)
}
func TestNativeCustomPathsSurviveSaveAndDriveSetupSiteWriteTestAndReload(t *testing.T) {
	st, m, e := setupFixture(t)
	e.NginxBin = "/www/server/nginx/sbin/nginx"
	e.NginxConfDir = "/www/server/panel/vhost/nginx"
	f := &customSetupAgent{setupAgent: &setupAgent{t: t, st: st, id: e.ServerID}, bin: e.NginxBin, main: "/www/server/nginx/conf/nginx.conf", confDir: e.NginxConfDir}
	if err := m.setupEnvWithControl(t.Context(), e, f, func(string) {}); err != nil {
		t.Fatal(err)
	}
	stored, err := st.GetWebEnv(t.Context(), e.ServerID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.NginxBin != e.NginxBin || stored.NginxConfDir != e.NginxConfDir {
		t.Fatal(stored)
	}
	for _, cmd := range []string{e.NginxBin + " -v", e.NginxBin + " -V", e.NginxBin + " -t", e.NginxBin + " -s reload"} {
		if !slices.Contains(f.commands, cmd) {
			t.Fatal("setup command missing", cmd, f.commands)
		}
	}
	if !slices.Contains(f.calls, "write "+e.NginxConfDir+"/opshub-00-common.conf") {
		t.Fatal(f.calls)
	}
	env := ResolveEnv(stored)
	site := &store.Site{Domains: []string{"custom.example"}, Type: "proxy", Config: store.SiteConfig{Upstream: "http://127.0.0.1:3000"}}
	sf := &customSiteAgent{certificateAgent: &certificateAgent{t: t, files: map[string]string{}, conf: env.ConfPath("custom.example"), certRoot: env.CertRoot}, bin: e.NginxBin}
	if err := m.applyLocked(t.Context(), env, sf, site, ""); err != nil {
		t.Fatal(err)
	}
	if sf.files[e.NginxConfDir+"/opshub-custom.example.conf"] == "" || sf.checks != 1 || sf.reloads != 1 {
		t.Fatal(sf.files, sf.commands)
	}
	if !slices.Equal(sf.commands, []string{e.NginxBin + " -t", e.NginxBin + " -s reload"}) {
		t.Fatal(sf.commands)
	}
	m.SetAgentDialer(nativePathDialer{sf})
	site.ServerID = e.ServerID
	if err := m.Remove(t.Context(), site, false); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(sf.removed, e.NginxConfDir+"/opshub-custom.example.conf") || sf.checks != 2 || sf.reloads != 2 {
		t.Fatal("delete ignored persisted paths", sf.calls, sf.commands)
	}
}
func TestNativeDefaultPathsRemainCompatible(t *testing.T) {
	env := ResolveEnv(&store.WebEnv{Mode: "native"})
	if env.ConfDir != "/etc/nginx/conf.d" || !slices.Equal(env.NginxCmd("-t"), []string{"nginx", "-t"}) {
		t.Fatal(env)
	}
	if ValidNativePaths("docker", "/usr/sbin/nginx", "") {
		t.Fatal("native fields accepted for docker")
	}
}
