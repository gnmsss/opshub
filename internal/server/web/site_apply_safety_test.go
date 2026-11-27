package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
)

type certificateAgent struct {
	agentv1.AgentControlServiceClient
	files                       map[string]string
	attrs                       map[string]certFixtureAttrs
	calls                       []string
	fail, conf, certRoot, prior string
	generation                  []string
	removed                     []string
	newWrites, checks, reloads  int
	t                           *testing.T
}

type certFixtureAttrs struct {
	mode         uint32
	owner, group string
}

func (f *certificateAgent) Exec(_ context.Context, r *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	args := r.GetArgv()
	first := args[0]
	switch {
	case first == "/bin/sh" && len(args) == 6 && args[3] == "opshub-tls-generation":
		f.calls = append(f.calls, "reserve")
		if args[4] != f.certRoot || !strings.Contains(args[2], `mkdir -m 0700 "$2"`) ||
			strings.Contains(args[2], "mkdir -p") || !strings.HasPrefix(args[5], ".opshub-tls-") || len(args[5]) != len(".opshub-tls-")+32 {
			f.t.Fatal("unexpected generation reservation")
		}
		f.generation = append(f.generation, path.Join(args[4], args[5]))
		if f.fail == "reserve" {
			return certExit(1), nil
		}
	case first == "/bin/sh" && len(args) == 6 && args[3] == "opshub-site-remove-root":
		f.calls = append(f.calls, "root check")
		if f.fail == "root-alias" {
			return certExit(1), nil
		}
	case strings.Join(args, " ") == "nginx -t":
		f.checks++
		f.calls = append(f.calls, "test")
		switch f.fail {
		case "test-rejected", "rollback-failed":
			return certExit(1), nil
		case "test-external":
			f.files[f.conf] = "different bytes from operator"
			return certExit(1), nil
		case "test-lost":
			return nil, context.DeadlineExceeded
		case "test-signaled":
			return certExit(-1), nil
		case "test-trailer":
			return &uncleanCertExec{setupExec: certExit(1)}, nil
		}
	case strings.Join(args, " ") == "nginx -s reload":
		f.reloads++
		f.calls = append(f.calls, "reload")
		if f.fail == "reload" {
			return nil, context.DeadlineExceeded
		}
	default:
		f.t.Fatal("unexpected command", first)
	}
	return certExit(0), nil
}

func certExit(code int32) *setupExec {
	return &setupExec{messages: []*agentv1.ExecResponse{
		{Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte("PRIVATE_FIXTURE_DIAGNOSTIC")}},
		{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: code}},
	}}
}

type uncleanCertExec struct{ *setupExec }

func (s *uncleanCertExec) Recv() (*agentv1.ExecResponse, error) {
	r, err := s.setupExec.Recv()
	if err == io.EOF {
		return nil, context.DeadlineExceeded
	}
	return r, err
}

func (f *certificateAgent) ListDir(_ context.Context, req *agentv1.ListDirRequest, _ ...grpc.CallOption) (*agentv1.ListDirResponse, error) {
	f.calls = append(f.calls, "list "+req.Path)
	r := &agentv1.ListDirResponse{Path: req.Path}
	if f.fail == "read-dangling" {
		r.Entries = []*agentv1.FileInfo{{Name: path.Base(f.conf), Path: f.conf, IsSymlink: true}}
	}
	return r, nil
}
func (f *certificateAgent) ReadFile(_ context.Context, r *agentv1.ReadFileRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ReadFileResponse], error) {
	p := r.Path
	f.calls = append(f.calls, "read "+p)
	if (f.fail == "read" && p == f.conf) || (f.fail == "old-read" && p != f.conf) {
		return nil, context.DeadlineExceeded
	}
	if f.fail == "read-late-notfound" && p == f.conf {
		return &setupRead{data: []byte("partial prior"), err: status.Error(codes.NotFound, "late")}, nil
	}
	if f.fail == "read-dangling" && p == f.conf {
		return nil, status.Error(codes.NotFound, "dangling fixture")
	}
	if f.fail == "read-symlink" && p == f.conf {
		return &symlinkConfigRead{}, nil
	}
	v, ok := f.files[p]
	if !ok {
		return nil, status.Error(codes.NotFound, "missing fixture")
	}
	attr := f.attrs[p]
	return &setupRead{data: []byte(v), info: &agentv1.FileInfo{
		Size: int64(len(v)), Mode: attr.mode, Owner: attr.owner, Group: attr.group,
	}}, nil
}

type symlinkConfigRead struct{ grpc.ClientStream }

func (*symlinkConfigRead) Recv() (*agentv1.ReadFileResponse, error) {
	return &agentv1.ReadFileResponse{Info: &agentv1.FileInfo{IsSymlink: true}}, nil
}

type certWrite struct {
	grpc.ClientStream
	f    *certificateAgent
	h    *agentv1.WriteFileHeader
	data []byte
}

func (w *certWrite) Send(r *agentv1.WriteFileRequest) error {
	if h := r.GetHeader(); h != nil {
		w.h = h
		w.f.calls = append(w.f.calls, "write "+h.Path)
	}
	w.data = append(w.data, r.GetData()...)
	return nil
}

func (w *certWrite) CloseAndRecv() (*agentv1.WriteFileResponse, error) {
	f, h := w.f, w.h
	value := string(w.data)
	if strings.HasPrefix(h.Path, f.certRoot+"/") {
		base := path.Base(h.Path)
		if h.Overwrite || (base == "privkey.pem" && h.Mode != 0600) ||
			(base == "fullchain.pem" && h.Mode != 0644) || len(f.generation) == 0 ||
			path.Dir(h.Path) != f.generation[len(f.generation)-1] {
			f.t.Fatal("unexpected certificate overwrite, path or mode")
		}
		if f.fail == "drift-stage" && base == "privkey.pem" {
			f.files[f.conf] = "external edit before config dispatch"
		}
		if (f.fail == "key" && base == "privkey.pem") || (f.fail == "cert" && base == "fullchain.pem") {
			return nil, context.DeadlineExceeded
		}
	}
	if h.Path == f.conf && value != f.prior && strings.Contains(value, "# Managed by OpsHub") {
		f.newWrites++
		f.files[h.Path] = value
		if f.fail == "config-lost" {
			return nil, context.DeadlineExceeded
		}
		return &agentv1.WriteFileResponse{}, nil
	}
	if h.Path == f.conf && f.fail == "rollback-failed" {
		return nil, context.DeadlineExceeded
	}
	f.files[h.Path] = value
	return &agentv1.WriteFileResponse{Info: &agentv1.FileInfo{Path: h.Path, Size: int64(len(value)), Mode: h.Mode}}, nil
}

func (f *certificateAgent) WriteFile(context.Context, ...grpc.CallOption) (grpc.ClientStreamingClient[agentv1.WriteFileRequest, agentv1.WriteFileResponse], error) {
	return &certWrite{f: f}, nil
}

func (f *certificateAgent) Remove(_ context.Context, r *agentv1.RemoveRequest, _ ...grpc.CallOption) (*agentv1.RemoveResponse, error) {
	for _, p := range r.Paths {
		if overlapsCertTree(p, f.certRoot) {
			f.t.Fatal("attempted to remove a certificate tree")
		}
		f.calls = append(f.calls, "remove "+p)
		f.removed = append(f.removed, p)
		delete(f.files, p)
	}
	return &agentv1.RemoveResponse{}, nil
}

func (f *certificateAgent) Rename(_ context.Context, req *agentv1.RenameRequest, _ ...grpc.CallOption) (*agentv1.RenameResponse, error) {
	f.calls = append(f.calls, "rename "+req.From+" "+req.To)
	data, exists := f.files[req.From]
	if !exists {
		return nil, status.Error(codes.NotFound, "missing fake prior")
	}
	if _, exists := f.files[req.To]; exists {
		return nil, status.Error(codes.AlreadyExists, "no-clobber")
	}
	f.files[req.To] = data
	attr := f.attrs[req.From]
	if f.attrs != nil {
		f.attrs[req.To] = attr
		delete(f.attrs, req.From)
	}
	delete(f.files, req.From)
	if f.fail == "rename-lost" {
		return nil, context.DeadlineExceeded
	}
	return &agentv1.RenameResponse{}, nil
}

func TestManagedSiteTLSGenerationRetainsPriorPair(t *testing.T) {
	for _, tc := range []struct {
		name              string
		want              error
		changed, rollback bool
		checks, reloads   int
	}{
		{"read", errSiteConfigRead, false, false, 0, 0},
		{"read-late-notfound", errSiteConfigRead, false, false, 0, 0},
		{"read-symlink", errSiteConfigRead, false, false, 0, 0},
		{"read-dangling", errSiteConfigRead, false, false, 0, 0},
		{"reserve", errSiteGeneration, false, false, 0, 0},
		{"cert", errSiteGeneration, false, false, 0, 0},
		{"key", errSiteGeneration, false, false, 0, 0},
		{"drift-stage", errSiteConfigRead, true, false, 0, 0},
		{"config-lost", errSiteConfigWrite, false, false, 0, 0},
		{"test-rejected", nil, false, true, 1, 0},
		{"rollback-failed", nil, true, false, 1, 0},
		{"test-external", nil, true, false, 1, 0},
		{"test-lost", errSiteConfigTest, true, false, 1, 0},
		{"test-trailer", errSiteConfigTest, true, false, 1, 0},
		{"test-signaled", errSiteConfigTest, true, false, 1, 0},
		{"reload", errSiteReloadUncertain, true, false, 1, 1},
		{"success", nil, true, false, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := ResolveEnv(&store.WebEnv{Mode: "native", HTTPPort: 80, HTTPSPort: 443})
			const host = "synthetic.example"
			conf := env.ConfPath(host)
			oldCert := path.Join(env.CertDir(host), "fullchain.pem")
			oldKey := path.Join(env.CertDir(host), "privkey.pem")
			prior := managedSiteConfig("# prior known config includes " + oldCert)
			leaf, key := selfSigned(t, []string{host}, time.Now().Add(time.Hour))
			s := &store.Site{Domains: []string{host}, Type: "proxy", Config: store.SiteConfig{Upstream: "http://127.0.0.1:3000"}, CertPEM: leaf, KeyPEM: key}
			files := map[string]string{conf: prior, oldCert: "old cert fixture", oldKey: "old key fixture"}
			f := &certificateAgent{t: t, files: files, fail: tc.name, conf: conf, certRoot: env.CertRoot, prior: prior}
			m := &Manager{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
			calls, saves := 0, 0
			observed, _, err := completeCertificateApply(t.Context(), func() error { return m.applyLocked(t.Context(), env, f, s, "") }, func() error { saves++; return nil }, func(context.Context) TLSObservation {
				calls++
				if f.reloads != 1 || saves != 1 {
					t.Fatal("TLS observation before confirmed reload and inventory save")
				}
				return TLSObservationUnknown
			})
			if tc.name == "success" {
				if calls != 1 || saves != 1 || observed != TLSObservationUnknown {
					t.Fatal("unknown observation changed successful reload semantics")
				}
			} else if calls != 0 || saves != 0 || observed != TLSNotObserved {
				t.Fatal("probe sent after unconfirmed apply")
			}
			if strings.HasPrefix(tc.name, "test-rejected") || tc.name == "rollback-failed" || tc.name == "test-external" {
				var failure *NginxError
				if !errors.As(err, &failure) || failure.DiskRestored != tc.rollback ||
					strings.Contains(err.Error(), "PRIVATE_FIXTURE_DIAGNOSTIC") {
					t.Fatal("wrong confirmed rejection diagnosis", err)
				}
			} else if !errors.Is(err, tc.want) {
				t.Fatal("unexpected apply result", err)
			}
			if (files[conf] != prior) != tc.changed || files[oldCert] != "old cert fixture" || files[oldKey] != "old key fixture" ||
				f.checks != tc.checks || f.reloads != tc.reloads || len(f.removed) != 0 {
				t.Fatalf("unsafe state transition; calls=%v", f.calls)
			}
			if tc.name == "success" {
				if !strings.Contains(files[conf], "ssl_certificate "+f.generation[0]+"/fullchain.pem;") ||
					!strings.Contains(files[conf], "ssl_certificate_key "+f.generation[0]+"/privkey.pem;") ||
					files[f.generation[0]+"/fullchain.pem"] != leaf || files[f.generation[0]+"/privkey.pem"] != key ||
					bytes.Contains([]byte(files[conf]), []byte("BEGIN")) {
					t.Fatal("config doesn't reference precisely the new cert pair")
				}
				first := f.generation[0]
				if err = m.applyLocked(t.Context(), env, f, s, ""); err != nil ||
					f.generation[1] == first || files[first+"/fullchain.pem"] != leaf || files[first+"/privkey.pem"] != key {
					t.Fatal("a reapply reused or changed an already published pair")
				}
			}
		})
	}
}

func TestManagedSiteTLSRenameChecksPriorAndRejectsInvalidPair(t *testing.T) {
	env := ResolveEnv(&store.WebEnv{Mode: "native", HTTPPort: 80, HTTPSPort: 443})
	leaf, key := selfSigned(t, []string{"new.example"}, time.Now().Add(time.Hour))
	_, different := selfSigned(t, []string{"new.example"}, time.Now().Add(time.Hour))
	s := &store.Site{Domains: []string{"new.example"}, Type: "proxy", Config: store.SiteConfig{Upstream: "http://127.0.0.1:3000"}, CertPEM: leaf, KeyPEM: different}
	newConf, oldConf := env.ConfPath("new.example"), env.ConfPath("old.example")
	secure := certFixtureAttrs{0600, "fixture-user", "fixture-group"}
	prior := managedSiteConfig("# old fixture config\n")
	f := &certificateAgent{t: t, conf: newConf, certRoot: env.CertRoot, files: map[string]string{oldConf: prior},
		attrs: map[string]certFixtureAttrs{oldConf: secure}}
	m := &Manager{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := m.applyLocked(t.Context(), env, f, s, "old.example"); !errors.Is(err, errSitePair) || len(f.calls) != 0 {
		t.Fatal("invalid pair was staged")
	}
	s.KeyPEM = key
	f.fail = "old-read"
	if err := m.applyLocked(t.Context(), env, f, s, "old.example"); !errors.Is(err, errSiteConfigRead) || len(f.generation) != 0 {
		t.Fatal("unconfirmed old name was changed")
	}
	f.fail = "test-rejected"
	var rejected *NginxError
	if err := m.applyLocked(t.Context(), env, f, s, "old.example"); !errors.As(err, &rejected) || !rejected.DiskRestored ||
		f.files[oldConf] != prior || f.attrs[oldConf] != secure || f.files[newConf] != "" || len(f.removed) != 1 || f.reloads != 0 {
		t.Fatal("rename did not restore old config or safe absence")
	}
	f.fail = "rename-lost"
	if err := m.applyLocked(t.Context(), env, f, s, "old.example"); !errors.Is(err, errSiteConfigWrite) ||
		f.files[newConf] != "" || f.files[oldConf] != "" || f.reloads != 0 {
		t.Fatal("ambiguous rename should not reconstruct or reload")
	}
	havePrivateParked := false
	for p, contents := range f.files {
		if strings.HasPrefix(path.Base(p), ".opshub-site-prior-") &&
			contents == prior && f.attrs[p] == secure {
			havePrivateParked = true
		}
	}
	if !havePrivateParked {
		t.Fatal("ambiguous rename lost protected complete prior")
	}
	for root, want := range map[string]bool{"/etc/nginx": true, env.CertRoot + "/site": true, "/": true, "/var/www/example": false} {
		if got := overlapsCertTree(root, env.CertRoot); got != want {
			t.Fatal(fmt.Sprintf("certificate root overlap mismatch %q", root))
		}
	}
}

func TestManagedSiteTLSRefusesRootAliasCleanup(t *testing.T) {
	f := &certificateAgent{fail: "root-alias", t: t}
	if allowSiteRootRemoval(t.Context(), f, "/var/www/alias", "/etc/opshub/certs") || len(f.calls) != 1 {
		t.Fatal("failed physical root check authorized recursive removal")
	}
	if allowSiteRootRemoval(t.Context(), f, "/etc/opshub", "/etc/opshub/certs") || len(f.calls) != 1 {
		t.Fatal("lexical certificate overlap was not denied locally")
	}
}
