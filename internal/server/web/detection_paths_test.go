package web

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/docker"
	"opshub/internal/server/store"
)

type pathDetectAgent struct {
	probeMu sync.Mutex
	*detectAgent
	bin, main, build, version, pathBin string
	denied                             map[string]bool
	commands                           []string
}

func (f *pathDetectAgent) Exec(ctx context.Context, r *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	f.probeMu.Lock()
	defer f.probeMu.Unlock()
	f.commands = append(f.commands, strings.Join(r.Argv, " "))
	if len(r.Argv) == 2 && r.Argv[0] == "__opshub_hostops_fileops__" {
		if f.pathBin == "" {
			return nil, status.Error(codes.NotFound, "PATH missing")
		}
		b, _ := json.Marshal(map[string]string{"path": f.pathBin})
		return &setupExec{messages: []*agentv1.ExecResponse{{Payload: &agentv1.ExecResponse_Stdout{Stdout: b}}, {Payload: &agentv1.ExecResponse_ExitCode{}}}}, nil
	}
	if len(r.Argv) != 2 || (r.Argv[1] != "-v" && r.Argv[1] != "-V") {
		panic("non-readonly probe")
	}
	if f.denied[r.Argv[0]] {
		return nil, status.Error(codes.PermissionDenied, "denied")
	}
	if r.Argv[0] != f.bin {
		return nil, status.Error(codes.NotFound, "absent")
	}
	out := f.version
	if r.Argv[1] == "-V" {
		out += "\nconfigure arguments: " + f.build
	}
	return &setupExec{messages: []*agentv1.ExecResponse{{Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte(out)}}, {Payload: &agentv1.ExecResponse_ExitCode{}}}}, nil
}
func (f *pathDetectAgent) ReadFile(ctx context.Context, r *agentv1.ReadFileRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ReadFileResponse], error) {
	f.probeMu.Lock()
	defer f.probeMu.Unlock()
	f.commands = append(f.commands, "read "+r.Path)
	if f.denied[r.Path] {
		return nil, status.Error(codes.PermissionDenied, "denied")
	}
	if r.Path != f.main {
		return nil, status.Error(codes.NotFound, "absent")
	}
	return &setupRead{data: []byte(f.conf)}, nil
}
func TestDetectNginxInstallationsAndActualPaths(t *testing.T) {
	for _, tc := range []struct{ bin, main, build, conf, dir, version string }{
		{"/usr/sbin/nginx", "/etc/nginx/nginx.conf", "--prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf", "include conf.d/*.conf;", "/etc/nginx/conf.d", "nginx/1.28.0"},
		{"/usr/local/nginx/sbin/nginx", "/usr/local/nginx/conf/nginx.conf", "--prefix=/usr/local/nginx", "include conf.d/*.conf;", "/usr/local/nginx/conf/conf.d", "nginx/1.28.0"},
		{"/usr/local/openresty/nginx/sbin/nginx", "/usr/local/openresty/nginx/conf/nginx.conf", "--prefix=/usr/local/openresty/nginx", "include sites-enabled/*;", "/usr/local/openresty/nginx/conf/sites-enabled", "openresty/1.27.1.2"},
		{"/www/server/nginx/sbin/nginx", "/www/server/nginx/conf/nginx.conf", "--prefix=/www/server/nginx", "include /www/server/panel/vhost/nginx/*.conf;", "/www/server/panel/vhost/nginx", "nginx/1.24.0"},
		{"/vendor/custom/nginx", "/vendor/custom/conf/nginx.conf", "--conf-path=/vendor/custom/conf/nginx.conf", "include vhosts/*.conf;", "/vendor/custom/conf/vhosts", "nginx/1.28.0"},
	} {
		t.Run(tc.bin, func(t *testing.T) {
			f := &pathDetectAgent{detectAgent: &detectAgent{conf: tc.conf}, bin: tc.bin, main: tc.main, build: tc.build, version: tc.version}
			if strings.HasPrefix(tc.bin, "/vendor/") {
				f.pathBin = tc.bin
			}
			got := new(Manager).Detect(t.Context(), f)
			if got.NativeStatus != "verified" || got.NativeNginxBin != tc.bin || got.NativeNginxConf != tc.main || got.NativeConfDir != tc.dir || !got.ConfDIncluded || got.NativeVersion == "" {
				t.Fatalf("%+v", got)
			}
			if !slices.Contains(f.commands, tc.bin+" -V") {
				t.Fatal("missing build probe")
			}
		})
	}
}
func TestDetectDeniedPathsAreNeverMissing(t *testing.T) {
	f := &pathDetectAgent{detectAgent: &detectAgent{}, denied: map[string]bool{"/usr/sbin/nginx": true, "/etc/nginx/nginx.conf": true}}
	d := new(Manager).Detect(t.Context(), f)
	if d.NativeStatus != "unknown" || d.ConfigStatus != "unknown" || d.NativeNginx {
		t.Fatal(d)
	}
	if !slices.Contains(d.NativeCandidates, NginxCandidate{"/usr/sbin/nginx", "permission_denied"}) || !slices.Contains(d.ConfigCandidates, NginxCandidate{"/etc/nginx/nginx.conf", "permission_denied"}) {
		t.Fatal(d)
	}
	f.denied = nil
	d = new(Manager).Detect(t.Context(), f)
	if d.NativeStatus != "path_missing" || d.ConfigStatus != "file_missing" {
		t.Fatal(d)
	}
}
func TestExternalContainersAreRunningReadonlyEvidence(t *testing.T) {
	input := []docker.Container{
		{Name: ContainerName, Image: "nginx", State: "running"},
		{Name: "old-nginx", Image: "nginx", State: "exited"},
		{Name: "db", Image: "postgres", State: "running"},
		{Name: "panel", Image: "openresty/openresty", State: "running", Ports: []docker.Port{{PublicPort: 80, PrivatePort: 80, Type: "tcp"}, {PublicPort: 443, PrivatePort: 443, Type: "tcp"}}},
		{Name: "Caddy-front", Image: "custom", State: "running", NetworkMode: "host"},
		{Name: "proxy", Image: "traefik:v3", State: "running", Ports: []docker.Port{{PublicPort: 8080, PrivatePort: 80, Type: "tcp"}}},
	}
	got := externalWebContainers(input)
	if len(got) != 3 || got[0].Name != "panel" || !got[0].UsesWebPorts || got[1].NetworkMode != "host" || !got[1].UsesWebPorts || got[2].UsesWebPorts {
		t.Fatal(got)
	}
	f := &detectAgent{conf: "include /etc/nginx/conf.d/*.conf;", containerJSON: `[{"Id":"third-party","Names":["/panel"],"Image":"openresty/openresty","State":"running","Ports":[{"PrivatePort":80,"PublicPort":80,"Type":"tcp"}],"HostConfig":{"NetworkMode":"bridge"}},{"Id":"managed","Names":["/opshub-nginx"],"Image":"nginx","State":"running"}]`}
	d := new(Manager).Detect(t.Context(), f)
	if d.ExternalContainersStatus != "verified" || len(d.ExternalWebContainers) != 1 || !d.ExternalWebContainers[0].UsesWebPorts || d.ExternalWebContainers[0].NetworkMode != "bridge" {
		t.Fatalf("Docker wire decoding: %+v", d)
	}
}
func TestCustomNativePreflightUsesBinaryConfigAndDirectory(t *testing.T) {
	f := &pathDetectAgent{detectAgent: &detectAgent{conf: "http { include /www/server/panel/vhost/nginx/*.conf; }"}, bin: "/www/server/nginx/sbin/nginx", version: "nginx/1.28.0", main: "/www/server/nginx/conf/nginx.conf", build: "--prefix=/www/server/nginx"}
	e := &store.WebEnv{Mode: "native", NginxBin: f.bin, NginxConfDir: "/www/server/panel/vhost/nginx"}
	if err := nativePreflight(t.Context(), f, e); err != nil {
		t.Fatal(err)
	}
	e.NginxConfDir = "/etc/nginx/conf.d"
	if err := nativePreflight(t.Context(), f, e); !errors.Is(err, nativePreflightError("include_missing")) {
		t.Fatal(err)
	}
	e.NginxBin = "/bin/nginx;id"
	f.commands = nil
	if err := nativePreflight(t.Context(), f, e); !errors.Is(err, nativePreflightError("invalid_path")) || len(f.commands) != 0 {
		t.Fatal(err, f.commands)
	}
}

func TestDeclaredMainConfigNeverFallsBackToOtherInstallation(t *testing.T) {
	f := &pathDetectAgent{detectAgent: &detectAgent{conf: "include /etc/nginx/conf.d/*.conf;"}, bin: "/www/server/nginx/sbin/nginx", version: "nginx/1.28.0", build: "--conf-path=/custom/missing.conf", main: "/etc/nginx/nginx.conf"}
	d := new(Manager).Detect(t.Context(), f)
	if d.ConfigStatus != "file_missing" || d.NativeConfDir != "" || slices.Contains(f.commands, "read /etc/nginx/nginx.conf") {
		t.Fatal(d, f.commands)
	}
	for _, tc := range []struct {
		denied string
		reason nativePreflightError
	}{{f.bin, "binary_permission_denied"}, {"/custom/missing.conf", "config_permission_denied"}} {
		f.denied = map[string]bool{tc.denied: true}
		if err := nativePreflight(t.Context(), f, &store.WebEnv{Mode: "native", NginxBin: f.bin}); !errors.Is(err, tc.reason) {
			t.Fatal(err, tc.reason)
		}
	}
}
