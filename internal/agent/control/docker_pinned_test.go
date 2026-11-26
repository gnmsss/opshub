package control

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/common/dockerpolicy"
)

func TestPinnedDockerRejectsAmbiguousEnvironment(t *testing.T) {
	const sock = "/run/docker.sock"
	for _, tc := range []struct {
		path string
		env  map[string]string
		ok   bool
	}{
		{sock, nil, true}, {sock, map[string]string{"DOCKER_HOST": ""}, true},
		{sock, map[string]string{"DOCKER_HOST": "unix://" + sock}, true},
		{"", nil, false}, {"relative.sock", nil, false}, {"/run/../run/docker.sock", nil, false},
		{sock, map[string]string{"DOCKER_HOST": "tcp://other.invalid:2375"}, false},
		{sock, map[string]string{"DOCKER_HOST": "unix:///run/alternate.sock"}, false},
		{sock, map[string]string{"DOCKER_CONTEXT": "somewhere"}, false},
		{sock, map[string]string{"DOCKER_TLS_VERIFY": "1"}, false},
		{sock, map[string]string{"DOCKER_TLS": "1"}, false},
		{sock, map[string]string{"DOCKER_CERT_PATH": "/fixture/cert"}, false},
		{sock, map[string]string{"DOCKER_CONFIG": "/fixture/config"}, false},
	} {
		path, err := dockerPinnedEndpoint(tc.path, func(k string) (string, bool) { v, ok := tc.env[k]; return v, ok })
		if (err == nil) != tc.ok || tc.ok && path != tc.path {
			t.Fatal("endpoint policy mismatch")
		}
	}
}

func TestPinnedDockerTransportCannotReuseOrDialChangedSocketIdentity(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte{0}, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var current = a
	stat := func(_ string) (os.FileInfo, error) { return os.Stat(current) }
	dials := 0
	synthetic := errors.New("inert synthetic; no socket dial")
	dial := func(_ context.Context, network, address string) (net.Conn, error) {
		dials++
		if network != "unix" || address != "/run/docker.sock" {
			t.Fatal("endpoint switched")
		}
		return nil, synthetic
	}
	first, err := pinnedDockerHTTPClient("/run/docker.sock", stat, dial)
	if err != nil {
		t.Fatal(err)
	}
	second, err := pinnedDockerHTTPClient("/run/docker.sock", stat, dial)
	if err != nil {
		t.Fatal(err)
	}
	tr := first.Transport.(*http.Transport)
	if first.Transport == second.Transport || !tr.DisableKeepAlives || tr.Proxy != nil {
		t.Fatal("pinned transport can pool or use a proxy")
	}
	if _, err = tr.DialContext(t.Context(), "tcp", "ambient.example.invalid"); !errors.Is(err, synthetic) || dials != 1 {
		t.Fatal("pinned identity not used exactly once")
	}
	current = b
	if _, err = tr.DialContext(t.Context(), "tcp", "ambient.example.invalid"); !errors.Is(err, errPinnedDockerSocket) || dials != 1 {
		t.Fatal("changed identity was dialed")
	}

	current = a
	fakeA, fakeB := net.Pipe()
	defer fakeA.Close()
	defer fakeB.Close()
	during, err := pinnedDockerHTTPClient("/run/docker.sock", stat, func(context.Context, string, string) (net.Conn, error) {
		current = b
		return fakeA, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := during.Transport.(*http.Transport).DialContext(t.Context(), "tcp", "untrusted"); conn != nil || !errors.Is(err, errPinnedDockerSocket) {
		t.Fatal("changed socket allowed HTTP traffic")
	}
	if _, err := fakeB.Read(make([]byte, 1)); err == nil {
		t.Fatal("rejected connection left open")
	}
}

func TestPinnedDockerRejectsComposeBeforeStreamOrExecutor(t *testing.T) {
	t.Setenv(pinnedDockerSocketEnv, "") // invalid opt-in still fails closed
	s := &Service{}
	for _, argv := range [][]string{{"docker", "compose", "version"}, {"docker", "compose", "up"}, {"docker-compose", "version"}, {"/fixture/docker-compose", "up"}} {
		err := s.Exec(&agentv1.ExecRequest{Argv: argv}, nil)
		if status.Code(err) != codes.FailedPrecondition || status.Convert(err).Message() != dockerpolicy.ReadPinOnly {
			t.Fatal("unqualified Compose got as far as stream/executor")
		}
	}
	for _, req := range []*agentv1.DockerRequest{
		{Method: http.MethodPost, Path: "/fixture"},
		{Method: http.MethodGet, Path: "/fixture", Body: []byte("inert")},
	} {
		if err := s.Docker(req, nil); status.Convert(err).Message() != dockerpolicy.ReadPinOnly {
			t.Fatal("read-only API attempted to use stream for mutation")
		}
	}
	if isComposeCLI([]string{"docker", "info"}) || isComposeCLI([]string{"other", "up"}) {
		t.Fatal("unrelated generic Exec scope changed")
	}
}
