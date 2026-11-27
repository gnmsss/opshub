package web

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
)

const legacyMainConfig = "/etc/nginx/nginx.conf"
const legacyPublicCert = "/etc/ssl/certs/inventory-leaf.pem"
const legacyPrivateKey = "/etc/ssl/certs/inventory-key.pem"

type legacyDiscoveryFixture struct {
	agentv1.AgentControlServiceClient
	files    map[string]string
	links    map[string]string
	reads    []string
	argv     [][]string
	confPath string
	t        *testing.T
}

func (f *legacyDiscoveryFixture) DiscoverNginxSites(context.Context, *agentv1.DiscoverNginxSitesRequest, ...grpc.CallOption) (*agentv1.DiscoverNginxSitesResponse, error) {
	return nil, status.Error(codes.Unimplemented, "v2.1.1 fixture")
}

func (f *legacyDiscoveryFixture) ListDir(_ context.Context, r *agentv1.ListDirRequest, _ ...grpc.CallOption) (*agentv1.ListDirResponse, error) {
	f.t.Errorf("legacy discovery must not request a metadata-bearing ListDir of %s", r.GetPath())
	return nil, status.Error(codes.PermissionDenied, "fixture denies metadata-bearing listings")
}

func (f *legacyDiscoveryFixture) names(dir string) []string {
	var names []string
	for filename := range f.files {
		if relative, ok := strings.CutPrefix(filename, dir+"/"); ok && relative != "" {
			first, _, _ := strings.Cut(relative, "/")
			if !slices.Contains(names, first) {
				names = append(names, first)
			}
		}
	}
	for filename := range f.links {
		if relative, ok := strings.CutPrefix(filename, dir+"/"); ok && relative != "" {
			first, _, _ := strings.Cut(relative, "/")
			if !slices.Contains(names, first) {
				names = append(names, first)
			}
		}
	}
	return names
}

func (f *legacyDiscoveryFixture) ReadFile(_ context.Context, r *agentv1.ReadFileRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ReadFileResponse], error) {
	filename := r.GetPath()
	f.reads = append(f.reads, filename)
	if filename == legacyPrivateKey || filename == legacyPublicCert && r.GetMaxSize() != 256<<10 {
		f.t.Errorf("inadmissible certificate read: %+v", r)
		return nil, status.Error(codes.PermissionDenied, "fixture denied read")
	}
	body, ok := f.files[filename]
	if !ok {
		return nil, status.Error(codes.NotFound, "fixture path not found")
	}
	info := &agentv1.FileInfo{Name: path.Base(filename), Path: filename, Owner: "www-data", ModeString: "-rw-rw-r--", Mode: 0o664, Size: int64(len(body))}
	return &setupRead{data: []byte(body), info: info}, nil
}

func (f *legacyDiscoveryFixture) Exec(_ context.Context, r *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	f.argv = append(f.argv, slices.Clone(r.Argv))
	args := r.GetArgv()
	if r.Dir != "/" || r.TimeoutSeconds != 1 || len(args) < 2 {
		f.t.Errorf("unbounded or malformed read-only Exec: %+v", r)
		return nil, status.Error(codes.InvalidArgument, "fixture denied command")
	}
	file := args[len(args)-1]
	if file == legacyPrivateKey {
		f.t.Error("metadata probed on the configured mode-0000 key")
		return nil, status.Error(codes.PermissionDenied, "fixture denied key lookup")
	}
	var stdout, stderr string
	var exit int32
	switch path.Base(args[0]) {
	case "nginx":
		if len(args) != 2 || args[1] != "-V" {
			f.t.Errorf("unexpected Nginx invocation: %v", args)
		}
		conf := f.confPath
		if conf == "" {
			conf = legacyMainConfig
		}
		stderr = "configure arguments: --conf-path=" + conf
	case "stat":
		if !slices.Equal(args[1:len(args)-1], []string{"-c", "%f:%u:%s", "--"}) {
			f.t.Errorf("stat must not follow links: %v", args)
		}
		if _, ok := f.links[file]; ok {
			stdout = "a1ff:33:0"
		} else if body, ok := f.files[file]; ok {
			if file == "/usr/sbin/nginx" {
				stdout = "81ed:0:0"
			} else {
				stdout = fmt.Sprintf("81b4:33:%d", len(body))
			}
		} else if len(f.names(file)) > 0 {
			if file == "/usr" || file == "/usr/sbin" {
				stdout = "41ed:0:0"
			} else {
				stdout = "41fd:33:0"
			}
		} else {
			stderr, exit = "No such file or directory", 1
		}
	case "readlink":
		if target := f.links[file]; target != "" && len(args) == 3 && args[1] == "--" {
			stdout = target + "\n"
		} else {
			f.t.Errorf("unexpected link lookup: %v", args)
		}
	case "ls":
		if !slices.Equal(args[1:len(args)-1], []string{"-1AU", "--color=never", "--"}) {
			f.t.Errorf("listing requested metadata: %v", args)
		}
		stdout = strings.Join(f.names(file), "\n")
	default:
		f.t.Errorf("unapproved inventory command: %v", args)
		return nil, status.Error(codes.Unimplemented, "unexpected command")
	}
	var frames []*agentv1.ExecResponse
	if stdout != "" {
		frames = append(frames, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stdout{Stdout: []byte(stdout)}})
	}
	if stderr != "" {
		frames = append(frames, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte(stderr)}})
	}
	frames = append(frames, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: exit}})
	return &setupExec{messages: frames}, nil
}

func TestLegacyNginxDiscoveryNeverLooksUpPrivateKey(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(45 * 24 * time.Hour).Truncate(time.Second)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(20), Subject: pkix.Name{CommonName: "legacy.example.test"},
		DNSNames: []string{"legacy.example.test"}, NotAfter: expires,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	const alias = "/etc/ssl/certs/candidate.pem"
	f := &legacyDiscoveryFixture{t: t, links: map[string]string{alias: legacyPrivateKey}, files: map[string]string{
		legacyMainConfig: "events {}\nhttp { include conf.d/*.conf; }\n",
		"/etc/nginx/conf.d/site.conf": fmt.Sprintf("server { listen 443 ssl; server_name legacy.example.test; ssl_certificate %s; ssl_certificate_key %s; ssl_certificate %s; "+
			"location / { proxy_pass http://127.0.0.1:9000; proxy_set_header X-API-Key 'LEAK_FIXTURE'; } }", legacyPublicCert, legacyPrivateKey, alias),
		legacyPublicCert:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		legacyPrivateKey:  "UNREADABLE-PRIVATE-KEY-FIXTURE",
		"/usr/sbin/nginx": "",
	}}
	st, manager, env := setupFixture(t)
	manager.SetAgentDialer(nativePathDialer{f})
	server, err := st.GetServer(t.Context(), env.ServerID)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var view NginxDiscovery
	for time.Now().Before(deadline) {
		view, err = manager.NginxDiscovery(t.Context(), server, true, false)
		if err != nil {
			t.Fatal(err)
		}
		if view.Status == "ready" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if view.Status != "ready" || view.DiscoveryMode != "static_fallback" || len(view.Entries) != 1 || len(view.Warnings) != 0 {
		t.Fatalf("v2.1.1 discovery did not find writable config and public cert: %+v", view)
	}
	leaf := view.Entries[0].GetCertificates()[0]
	if leaf.GetFingerprintSha256() == "" || leaf.GetCommonName() != "legacy.example.test" || leaf.GetNotAfterUnix() != expires.Unix() {
		t.Fatalf("public leaf metadata missing: %v", leaf)
	}
	if !slices.Contains(f.reads, legacyPublicCert) || slices.Contains(f.reads, legacyPrivateKey) || slices.Contains(f.reads, alias) {
		t.Fatalf("unexpected legacy reads: %v", f.reads)
	}
	data, err := json.Marshal(view)
	if err != nil || strings.Contains(string(data), "LEAK_FIXTURE") || strings.Contains(string(data), "inventory-key.pem") {
		t.Fatalf("raw credentials escaped the parser: %s", data)
	}
}

func TestLegacyNginxDiscoveryBuildPathWithoutBwrap(t *testing.T) {
	const custom = "/etc/nginx-custom/instance.conf"
	f := &legacyDiscoveryFixture{t: t, confPath: custom, files: map[string]string{
		custom:            "events {}\nstream { server { listen 5432; proxy_pass 127.0.0.1:15432; } }\n",
		"/usr/sbin/nginx": "",
	}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	view := discoverLegacyNginx(ctx, f, discoveryTarget{bin: "/usr/sbin/nginx"})
	if view.GetDiscoveryMode() != "static_fallback" || view.GetStatus() != "ready" ||
		len(view.Entries) != 1 || view.Entries[0].Listeners[0].Port != 5432 {
		t.Fatalf("custom configuration was not discovered: %v", view)
	}
	if !slices.ContainsFunc(f.argv, func(args []string) bool { return slices.Equal(args, []string{"/usr/sbin/nginx", "-V"}) }) {
		t.Fatal("missing direct nginx build-info probe")
	}
	if _, _, err := legacyNginxExec(ctx, f, []string{"/usr/sbin/nginx", "-V"}, 0, 16); err == nil {
		t.Fatal("legacy Exec accepted oversized build info")
	}
}
