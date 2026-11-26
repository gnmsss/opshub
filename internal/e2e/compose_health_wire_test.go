package e2e

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/agent/control"
	"opshub/internal/common/tunnel"
	"opshub/internal/server"
	"opshub/internal/server/api"
	"opshub/internal/server/docker"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
)

const healthWireProject = "compose_health_fixture"
const healthWirePassword = "synthetic-health-wire-only"

func TestComposeHealthProductWire(t *testing.T) {
	if os.Getenv("OPSHUB_COMPOSE_HEALTH_TLS_QA") != "1" {
		t.Skip("explicit isolated loopback/synthetic Unix Engine opt-in")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := store.Open(filepath.Join(t.TempDir(), "fixture.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h := hub.New(db, log)
	hash, err := bcrypt.GenerateFromPassword([]byte(healthWirePassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	user, err := db.CreateUser(ctx, "health_fixture_operator", string(hash))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateUser(ctx, "health_fixture_other", string(hash)); err != nil {
		t.Fatal(err)
	}
	code, _, err := db.CreateEnrollToken(ctx, user.ID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	target, secret, err := db.RegisterServer(ctx, code, store.HostInfo{Hostname: "isolated-health-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	enabled := api.New(api.Config{ComposeHealth: api.ComposeHealthPolicy{UserID: user.ID, ServerID: target.ID, Project: healthWireProject}}, db, h, nil, nil, nil, log).Handler()

	engine := startHealthWireEngine(t)
	cert, roots := healthWireCertificates(t)
	tlsAddr := startHealthWireServer(t, h, enabled, &cert)
	plainAddr := startHealthWireServer(t, h, http.NotFoundHandler(), nil)

	client := healthWireBrowser(t, roots)
	loginHealthWireBrowser(t, ctx, client, tlsAddr, "health_fixture_operator")
	other := healthWireBrowser(t, roots)
	loginHealthWireBrowser(t, ctx, other, tlsAddr, "health_fixture_other")
	path := "https://" + tlsAddr + "/api/servers/" + target.ID + "/docker/compose-health/" + healthWireProject

	startHealthWireAgent(t, ctx, tlsAddr, credentials.NewTLS(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}), target.ID, secret, log)
	life0 := waitHealthWireControl(t, ctx, h, target.ID, true, nil)
	checkGood := func() {
		t.Helper()
		s, body, cache, e := healthWireGET(ctx, client, path)
		var got docker.ComposeHealthObservation
		want := docker.ComposeHealthObservation{Observed: 2, Healthy: 1, ProbeDisabled: 1}
		if e != nil || s != http.StatusOK || cache != "no-store" || json.Unmarshal(body, &got) != nil || got != want ||
			strings.Contains(string(body), "never-return-health-fixture") {
			t.Fatalf("trusted health route returned unexpected status=%d counts=%+v", s, got)
		}
	}
	checkGood()
	t.Log("trusted HTTPS login and direct-TLS Agent -> synthetic Unix Engine: healthy=1, probe_disabled=1")
	before := engine.calls.Load()
	if s, _, _, e := healthWireGET(ctx, other, path); e != nil || s != http.StatusNotFound || engine.calls.Load() != before {
		t.Fatal("non-designated account reached the Engine")
	}
	if s, _, _, e := healthWireGET(ctx, client, path+"-wrong"); e != nil || s != http.StatusNotFound || engine.calls.Load() != before {
		t.Fatal("wrong project reached the Engine")
	}
	untrusted := healthWireBrowser(t, x509.NewCertPool())
	if _, _, _, e := healthWireGET(ctx, untrusted, path); e == nil || engine.calls.Load() != before {
		t.Fatal("untrusted frontend TLS reached the Engine")
	}
	t.Log("wrong account and project rejected without Engine reads; untrusted HTTPS rejected")

	type report struct {
		status int
		body   []byte
		err    error
	}
	result := make(chan report, 1)
	engine.hold.Store(true)
	go func() { s, b, _, e := healthWireGET(ctx, client, path); result <- report{s, b, e} }()
	select {
	case <-engine.inspectEntered:
	case <-ctx.Done():
		t.Fatal("old generation never reached the owned synthetic inspect")
	}
	replacementStart := time.Now()
	startHealthWireAgent(t, ctx, tlsAddr, credentials.NewTLS(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}), target.ID, secret, log)
	life1 := waitHealthWireControl(t, ctx, h, target.ID, true, life0)
	if life0.Err() == nil || life1.Err() != nil {
		t.Fatal("control lifetime replacement not observed")
	}
	select {
	case got := <-result:
		if got.err != nil || got.status != http.StatusServiceUnavailable || strings.Contains(string(got.body), "healthy") {
			t.Fatalf("old generation did not fail closed: status=%d", got.status)
		}
	case <-ctx.Done():
		t.Fatal("old generation health request stalled")
	}
	select {
	case <-engine.inspectCanceled:
	case <-ctx.Done():
		t.Fatal("old generation Engine request was not canceled")
	}
	// The route's total deadline is 5 s. Require cancellation well before
	// that deadline so an unrelated timeout cannot satisfy the regression.
	if time.Since(replacementStart) >= 3*time.Second {
		t.Fatal("controlled replacement did not promptly cancel the old read")
	}
	if engine.calls.Load() != before+2 {
		t.Fatal("old generation continued or retried against Engine")
	}
	t.Log("replacement canceled active Engine inspect and returned 503 with no stale counts")
	checkGood()

	startHealthWireAgent(t, ctx, plainAddr, insecure.NewCredentials(), target.ID, secret, log)
	waitHealthWireControl(t, ctx, h, target.ID, false, life1)
	before = engine.calls.Load()
	if s, _, _, e := healthWireGET(ctx, client, path); e != nil || s != http.StatusServiceUnavailable || engine.calls.Load() != before {
		t.Fatal("connected plaintext Agent permitted a protected read")
	}
	if engine.unexpected.Load() != 0 {
		t.Fatal("unexpected request reached synthetic Engine")
	}
	t.Log("connected plaintext Agent denied by production route without Engine reads")
}

type healthWireEngine struct {
	calls, unexpected               atomic.Int32
	hold                            atomic.Bool
	inspectEntered, inspectCanceled chan struct{}
}

func startHealthWireEngine(t *testing.T) *healthWireEngine {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "oh-health-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "engine.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	// This explicitly gated test is run on its own; never inherit an Engine
	// endpoint, and never use the Agent's root-owned production socket.
	prior, had := os.LookupEnv("OPSHUB_DOCKER_LOCAL_SOCKET")
	if err := os.Unsetenv("OPSHUB_DOCKER_LOCAL_SOCKET"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv("OPSHUB_DOCKER_LOCAL_SOCKET", prior)
		}
	})
	t.Setenv("DOCKER_HOST", "unix://"+socket)
	// The legacy resolver can fall back if its environment is missing;
	// keep our exact fixture-owned path set until all fixture Agents stop.
	state := &healthWireEngine{inspectEntered: make(chan struct{}), inspectCanceled: make(chan struct{})}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	labels := map[string]string{
		"com.docker.compose.project":              healthWireProject,
		"com.docker.compose.project.working_dir":  "/synthetic/compose",
		"com.docker.compose.project.config_files": "/synthetic/compose/compose.yaml",
		"com.docker.compose.config-hash":          strings.Repeat("c", 64),
		"com.docker.compose.service":              "sample",
	}
	engine := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fail := func() { state.unexpected.Add(1); w.WriteHeader(http.StatusBadRequest) }
		if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fail()
			return
		}
		switch r.URL.Path {
		case "/containers/json":
			q := r.URL.Query()
			if len(q) != 2 || q.Get("all") != "1" || q.Get("filters") != "{\"label\":[\"com.docker.compose.project="+healthWireProject+"\"]}" {
				fail()
				return
			}
			_ = json.NewEncoder(w).Encode([]any{map[string]any{"Id": a, "Labels": labels}, map[string]any{"Id": b, "Labels": labels}})
		case "/containers/" + a + "/json", "/containers/" + b + "/json":
			if r.URL.RawQuery != "" {
				fail()
				return
			}
			id := strings.Split(r.URL.Path, "/")[2]
			if state.hold.CompareAndSwap(true, false) {
				close(state.inspectEntered)
				<-r.Context().Done()
				close(state.inspectCanceled)
				return
			}
			containerState := map[string]any{"Status": "running", "Running": true}
			cfg := map[string]any{"Labels": labels, "Env": []string{"never-return-health-fixture"}}
			if id == a {
				containerState["Health"] = map[string]any{"Status": "healthy"}
			} else {
				cfg["Healthcheck"] = map[string]any{"Test": []string{"NONE"}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Id": id, "Config": cfg, "State": containerState})
		default:
			fail()
		}
	})}
	go func() { _ = engine.Serve(ln) }()
	t.Cleanup(func() { _ = engine.Close() })
	return state
}

func startHealthWireServer(t *testing.T, h *hub.Hub, web http.Handler, cert *tls.Certificate) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := grpc.NewServer()
	agentv1.RegisterAgentServiceServer(g, h)
	s := &http.Server{Handler: server.Handler(g, web), Protocols: server.Protocols(), ReadHeaderTimeout: time.Second}
	done := make(chan error, 1)
	if cert != nil {
		s.TLSConfig = &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}
		go func() { done <- s.ServeTLS(ln, "", "") }()
	} else {
		go func() { done <- s.Serve(ln) }()
	}
	t.Cleanup(func() {
		g.Stop()
		_ = s.Close()
		_ = ln.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error("isolated HTTP listener shutdown was unexpected")
		}
	})
	return ln.Addr().String()
}

func startHealthWireAgent(t *testing.T, parent context.Context, addr string, creds credentials.TransportCredentials, id, secret string, log *slog.Logger) {
	t.Helper()
	ctx, cancel := context.WithCancel(parent)
	cc, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(creds), grpc.WithNoProxy())
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cc.Close() })
	ctx = metadata.AppendToOutgoingContext(ctx, "x-agent-id", id, "x-agent-secret", secret)
	agent := agentv1.NewAgentServiceClient(cc)
	conn, err := agent.Connect(ctx)
	if err != nil {
		t.Fatal("fixture connect failed")
	}
	// The wire protocol is real; the Hello is deliberately synthetic so no
	// host metrics or inventory are read from the machine running the test.
	if err := conn.Send(&agentv1.ConnectRequest{Payload: &agentv1.ConnectRequest_Hello{
		Hello: &agentv1.Hello{Host: &agentv1.HostInfo{Hostname: "isolated-health-fixture"}},
	}}); err != nil {
		t.Fatal("fixture Hello failed")
	}
	welcome, err := conn.Recv()
	if err != nil || welcome.GetWelcome().GetServerId() != id {
		t.Fatal("fixture received no authenticated welcome")
	}
	// Match the production Agent session: a terminal Connect status
	// tears down its sibling tunnel, rather than leaving that synthetic
	// server alive until the HTTP endpoint's ordinary timeout.
	go func() {
		for {
			if _, err := conn.Recv(); err != nil {
				cancel()
				return
			}
		}
	}()
	stream, err := agent.Tunnel(ctx)
	if err != nil {
		t.Fatal("fixture tunnel failed")
	}
	reverse := tunnel.New(tunnel.FromClient(stream), cancel)
	rpc := grpc.NewServer()
	agentv1.RegisterAgentControlServiceServer(rpc, control.New(log))
	go func() { _ = rpc.Serve(tunnel.NewListener(reverse)) }()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
		case <-reverse.Done():
		}
		rpc.Stop()
		_ = reverse.Close()
	}()
	t.Cleanup(func() { cancel(); <-stopped })
}

func waitHealthWireControl(t *testing.T, ctx context.Context, h *hub.Hub, id string, secure bool, old context.Context) context.Context {
	t.Helper()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		_, life, err := h.VerifiedDirectControl(ctx, id)
		if secure && err == nil && life != nil && life.Err() == nil && life != old {
			return life
		}
		if !secure && err != nil {
			if c, normalErr := h.Control(id); normalErr == nil && c != nil && h.Status(id).ControlTunnelAttached && old.Err() != nil {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("expected control generation did not connect")
		case <-tick.C:
		}
	}
}

func healthWireCertificates(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	generate := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	now := time.Now()
	caKey, leafKey := generate(), generate()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Disposable Health Fixture Root"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Disposable Health Fixture Leaf"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, pool
}

func healthWireBrowser(t *testing.T, pool *x509.CertPool) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 8 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func loginHealthWireBrowser(t *testing.T, ctx context.Context, c *http.Client, addr, name string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+"/api/auth/login",
		strings.NewReader(fmt.Sprintf("{\"username\":%q,\"password\":%q}", name, healthWirePassword)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal("trusted fixture login failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(resp.Cookies()) != 1 || !resp.Cookies()[0].Secure {
		t.Fatal("fixture login did not issue a protected session")
	}
}

func healthWireGET(ctx context.Context, c *http.Client, path string) (int, []byte, string, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	if err != nil {
		return 0, nil, "", err
	}
	resp, err := c.Do(r)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	return resp.StatusCode, data, resp.Header.Get("Cache-Control"), err
}
