package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
)

const (
	fixtureSiteA = "nginx-a.example.test"
	fixtureSiteB = "nginx-b.example.test"
	badDirective = "opshub_fixture_unknown_directive;"
)

var (
	fixtureGeneration = regexp.MustCompile(`^\.opshub-tls-[a-f0-9]{32}$`)
	fixtureFailure    = status.Error(codes.FailedPrecondition, "managed fixture rejected operation")
)

type managedFixtureControl struct {
	agentv1.AgentControlServiceClient // Deliberately no fallback to an actual Agent.
	env                               *Env
	root                              *os.Root
	testConfig                        func(context.Context) (int32, error)
	reload                            func() error
	checks, reloads                   int
}

func (a *managedFixtureControl) rel(p string) (string, bool) {
	base := a.root.Name()
	if path.Clean(p) != p || !strings.HasPrefix(p, base+"/") {
		return "", false
	}
	return strings.TrimPrefix(p, base+"/"), true
}

func (a *managedFixtureControl) isConf(p string) bool {
	return p == a.env.ConfPath(fixtureSiteA) || p == a.env.ConfPath(fixtureSiteB)
}

func (a *managedFixtureControl) isPEM(p string) bool {
	return path.Clean(p) == p && path.Dir(path.Dir(p)) == a.env.CertRoot && fixtureGeneration.MatchString(path.Base(path.Dir(p))) &&
		(path.Base(p) == "fullchain.pem" || path.Base(p) == "privkey.pem")
}

func (a *managedFixtureControl) Exec(ctx context.Context, r *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	args := r.GetArgv()
	if r.GetDir() != "/" || r.GetTimeoutSeconds() != 30 || len(r.GetEnv()) != 0 || len(r.GetStdin()) != 0 {
		return nil, fixtureFailure
	}
	var code int32
	var err error
	switch {
	case slices.Equal(args, []string{"nginx", "-t"}):
		a.checks++
		code, err = a.testConfig(ctx)
	case slices.Equal(args, []string{"nginx", "-s", "reload"}):
		a.reloads++
		err = a.reload()
	case len(args) == 6 && slices.Equal(args[:4], []string{"/bin/sh", "-c", fixtureReserveScript, "opshub-tls-generation"}) &&
		args[4] == a.env.CertRoot && fixtureGeneration.MatchString(args[5]):
		// Execute only the equivalent exclusive fixture mkdir; never spawn a shell.
		rel, ok := a.rel(path.Join(a.env.CertRoot, args[5]))
		if !ok {
			return nil, fixtureFailure
		}
		if err := a.root.Mkdir(rel, 0700); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return nil, fixtureFailure
			}
			code = 1
		}
	default:
		return nil, fixtureFailure
	}
	if err != nil {
		return nil, fixtureFailure // Adapter failure is never a confirmed Nginx exit.
	}
	return &setupExec{messages: []*agentv1.ExecResponse{{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: code}}}}, nil
}

const fixtureReserveScript = `set -eu
PATH=/usr/bin:/bin
export PATH
cd -P "$1"
[ "$(pwd -P)" = "$1" ]
mkdir -m 0700 "$2"
`

func (a *managedFixtureControl) ListDir(_ context.Context, r *agentv1.ListDirRequest, _ ...grpc.CallOption) (*agentv1.ListDirResponse, error) {
	p := r.GetPath()
	if p != a.env.ConfDir && p != path.Join(a.env.WebRoot, fixtureSiteA) && p != path.Join(a.env.WebRoot, fixtureSiteB) {
		return nil, fixtureFailure
	}
	rel, ok := a.rel(p)
	if !ok {
		return nil, fixtureFailure
	}
	f, err := a.root.Open(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil, status.Error(codes.NotFound, "fixture directory not found")
	}
	if err != nil {
		return nil, fixtureFailure
	}
	defer f.Close()
	items, err := f.ReadDir(16)
	if len(items) == 16 || (err != nil && err != io.EOF) {
		return nil, fixtureFailure
	}
	out := &agentv1.ListDirResponse{Path: p}
	for _, item := range items {
		out.Entries = append(out.Entries, &agentv1.FileInfo{Name: item.Name(), Path: path.Join(p, item.Name())})
	}
	return out, nil
}

func (a *managedFixtureControl) ReadFile(_ context.Context, r *agentv1.ReadFileRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ReadFileResponse], error) {
	p := r.GetPath()
	rel, ok := a.rel(p)
	if !ok || !a.isConf(p) {
		return nil, fixtureFailure
	}
	fi, err := a.root.Lstat(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil, status.Error(codes.NotFound, "fixture config not found")
	}
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < 1 || fi.Size() > 16<<10 {
		return nil, fixtureFailure
	}
	data, err := a.root.ReadFile(rel)
	if err != nil || int64(len(data)) != fi.Size() {
		return nil, fixtureFailure
	}
	return &setupRead{data: data, info: &agentv1.FileInfo{Path: p, Size: fi.Size(), Mode: uint32(fi.Mode().Perm()),
		Owner: "synthetic-owner", Group: "synthetic-group"}}, nil
}

func (a *managedFixtureControl) WriteFile(context.Context, ...grpc.CallOption) (grpc.ClientStreamingClient[agentv1.WriteFileRequest, agentv1.WriteFileResponse], error) {
	return &fixtureWrite{agent: a}, nil
}

type fixtureWrite struct {
	grpc.ClientStream
	agent  *managedFixtureControl
	header *agentv1.WriteFileHeader
	data   []byte
}

func (s *fixtureWrite) Send(req *agentv1.WriteFileRequest) error {
	switch r := req.GetPayload().(type) {
	case *agentv1.WriteFileRequest_Header:
		if r.Header == nil || s.header != nil {
			return fixtureFailure
		}
		s.header = r.Header
	case *agentv1.WriteFileRequest_Data:
		if s.header == nil || len(r.Data) > (16<<10)-len(s.data) {
			return fixtureFailure
		}
		s.data = append(s.data, r.Data...)
	default:
		return fixtureFailure
	}
	return nil
}

func (s *fixtureWrite) CloseAndRecv() (*agentv1.WriteFileResponse, error) {
	p := s.header.GetPath()
	name, ok := s.agent.rel(p)
	if !ok || len(s.data) == 0 {
		return nil, fixtureFailure
	}
	flags, mode := os.O_WRONLY|os.O_CREATE|os.O_EXCL, os.FileMode(0644)
	switch {
	case s.agent.isConf(p) && s.header.GetOverwrite():
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
		if fi, err := s.agent.root.Lstat(name); (err == nil && !fi.Mode().IsRegular()) || (err != nil && !errors.Is(err, os.ErrNotExist)) {
			return nil, fixtureFailure
		}
	case s.agent.isConf(p):
		// New managed config paths are published without clobbering.
	case s.agent.isPEM(p) && !s.header.GetOverwrite():
		if path.Base(p) == "privkey.pem" {
			mode = 0600
		}
	default:
		return nil, fixtureFailure
	}
	if s.header.GetMode() != uint32(mode) {
		return nil, fixtureFailure
	}
	f, err := s.agent.root.OpenFile(name, flags, mode)
	if err != nil {
		return nil, fixtureFailure
	}
	err = f.Chmod(mode)
	if err == nil {
		_, err = f.Write(s.data)
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return nil, fixtureFailure
	}
	return &agentv1.WriteFileResponse{Info: &agentv1.FileInfo{Path: p, Size: int64(len(s.data)), Mode: uint32(mode)}}, nil
}

func (a *managedFixtureControl) Remove(_ context.Context, r *agentv1.RemoveRequest, _ ...grpc.CallOption) (*agentv1.RemoveResponse, error) {
	if len(r.GetPaths()) != 1 || !a.isConf(r.Paths[0]) {
		return nil, fixtureFailure
	}
	p, ok := a.rel(r.Paths[0])
	if !ok || a.root.Remove(p) != nil {
		return nil, fixtureFailure
	}
	return &agentv1.RemoveResponse{}, nil
}

// Permit only the lines emitted for the two synthetic static fixtures. Reject
// any unexpected directive before invoking Nginx. The production candidate is
// untouched. The separate execution copy restricts v4 and omits wildcard v6.
func (a *managedFixtureControl) project(source []byte, host string, allowBad bool) ([]byte, error) {
	if (host != fixtureSiteA && host != fixtureSiteB) || len(source) > 16<<10 || len(source) == 0 {
		return nil, fixtureFailure
	}
	httpPort, tlsPort := a.env.HTTPPort, a.env.HTTPSPort
	if httpPort <= 1024 || tlsPort <= 1024 || httpPort > 65535 || tlsPort > 65535 || httpPort == tlsPort {
		return nil, fixtureFailure
	}
	fixed := map[string]bool{"": true, "}": true, "server {": true,
		"# Managed by OpsHub — do not edit by hand; changes will be overwritten.": true,
		"# Site: " + host + " (static)":                                           true,
		"server_name " + host + ";":                                               true, "location ^~ /.well-known/acme-challenge/ {": true,
		"root " + a.env.AcmeRoot + ";": true, "default_type text/plain;": true,
		"http2 on;": true, "ssl_protocols TLSv1.2 TLSv1.3;": true, "ssl_session_cache shared:OPSHUB_SSL:10m;": true,
		"ssl_session_timeout 1d;": true, "client_max_body_size 50m;": true,
		"access_log " + path.Join(a.env.LogDir, host+".access.log") + ";": true,
		"error_log " + path.Join(a.env.LogDir, host+".error.log") + ";":   true,
		"root " + path.Join(a.env.WebRoot, host) + ";":                    true,
		"index index.html index.htm;":                                     true, "location / {": true, "try_files $uri $uri/ =404;": true,
		"# Custom directives": allowBad, badDirective: allowBad,
	}
	http, https := strconv.Itoa(httpPort), strconv.Itoa(tlsPort)
	listens := map[string]string{
		"listen " + http + ";":           "    listen 127.0.0.1:" + http + ";",
		"listen [::]:" + http + ";":      "",
		"listen " + https + " ssl;":      "    listen 127.0.0.1:" + https + " ssl;",
		"listen [::]:" + https + " ssl;": "",
	}
	var out bytes.Buffer
	var leafDir, keyDir string
	var bad int
	for _, line := range strings.Split(strings.TrimSuffix(string(source), "\n"), "\n") {
		item := strings.TrimLeft(line, " ")
		if replacement, ok := listens[item]; ok {
			delete(listens, item)
			if replacement != "" {
				fmt.Fprintln(&out, replacement)
			}
			continue
		}
		if item == badDirective {
			bad++
		}
		switch {
		case strings.HasPrefix(item, "ssl_certificate "):
			p := strings.TrimSuffix(strings.TrimPrefix(item, "ssl_certificate "), ";")
			if leafDir != "" || path.Base(p) != "fullchain.pem" || !a.isPEM(p) || item != "ssl_certificate "+p+";" {
				return nil, fixtureFailure
			}
			leafDir = path.Dir(p)
		case strings.HasPrefix(item, "ssl_certificate_key "):
			p := strings.TrimSuffix(strings.TrimPrefix(item, "ssl_certificate_key "), ";")
			if keyDir != "" || path.Base(p) != "privkey.pem" || !a.isPEM(p) || item != "ssl_certificate_key "+p+";" {
				return nil, fixtureFailure
			}
			keyDir = path.Dir(p)
		case !fixed[item]:
			return nil, fixtureFailure
		}
		fmt.Fprintln(&out, line)
	}
	wantBad := 0
	if allowBad {
		wantBad = 2 // one fixed negative line in each synthetic server block
	}
	if len(listens) != 0 || leafDir == "" || leafDir != keyDir || bad != wantBad {
		return nil, fixtureFailure
	}
	return out.Bytes(), nil
}
