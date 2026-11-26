package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/common/tunnel"
	"opshub/internal/platform/httpkit"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

// ---- TrustedProxies & ClientIP ----

func TestClientIPAndTrustedProxies(t *testing.T) {
	reqWith := func(remoteAddr string, xff ...string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
		r.RemoteAddr = remoteAddr
		for _, v := range xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		return r
	}

	// Default empty trusted proxies: NEVER trust X-Forwarded-For.
	if got := ClientIP(reqWith("203.0.113.9:54321", "1.2.3.4"), nil); got != "203.0.113.9" {
		t.Fatalf("empty trustedProxies trusted XFF: got %q", got)
	}

	trusted, err := ParseTrustedProxies("127.0.0.1, 10.0.0.0/8, ::1/128")
	if err != nil {
		t.Fatal(err)
	}

	// Direct untrusted peer sending spoofed XFF: ignored.
	if got := ClientIP(reqWith("198.51.100.22:1234", "1.2.3.4"), trusted); got != "198.51.100.22" {
		t.Fatalf("untrusted remote trusted XFF: got %q", got)
	}

	// Trusted proxy chain: walks right-to-left, stops at first untrusted IP (ignores spoofed leftmost IP).
	if got := ClientIP(reqWith("10.0.0.1:443", "1.1.1.1, 198.51.100.77, 10.0.0.2"), trusted); got != "198.51.100.77" {
		t.Fatalf("right-to-left XFF extraction failed: got %q", got)
	}

	// Multiple XFF headers from trusted proxies.
	if got := ClientIP(reqWith("127.0.0.1:8080", "5.5.5.5", "198.51.100.88, 10.1.2.3"), trusted); got != "198.51.100.88" {
		t.Fatalf("multi-header XFF extraction failed: got %q", got)
	}

	// Invalid CIDR fails fast.
	if _, err := ParseTrustedProxies("not-a-cidr"); err == nil {
		t.Fatal("expected ParseTrustedProxies error on invalid CIDR")
	}
}

func TestLoginRateLimiterUsesTrustedProxies(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(filepath.Join(t.TempDir(), "login-rl.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct-password"), bcrypt.MinCost)
	if _, err := st.CreateUser(ctx, "admin", string(hash)); err != nil {
		t.Fatal(err)
	}

	trusted, _ := ParseTrustedProxies("10.0.0.0/8")
	a := New(Config{TrustedProxies: trusted}, st, nil, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h := a.Handler()

	attempt := func(remoteAddr, xff string) int {
		r := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"wrong"}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = remoteAddr
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}

	// 1. Direct attacker rotating XFF cannot evade rate limit.
	for i := 0; i < loginMaxFails; i++ {
		if code := attempt("203.0.113.50:1111", "192.0.2."+string(rune('1'+i))); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d", i, code)
		}
	}
	if code := attempt("203.0.113.50:2222", "192.0.2.99"); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for spoofed XFF from untrusted remote, got %d", code)
	}

	// 2. Behind trusted proxy: attacker IP 198.51.100.10 gets rate limited, while 198.51.100.11 is unaffected.
	for i := 0; i < loginMaxFails; i++ {
		if code := attempt("10.0.0.5:443", "8.8.8.8, 198.51.100.10"); code != http.StatusUnauthorized {
			t.Fatalf("proxied attempt %d: got %d", i, code)
		}
	}
	if code := attempt("10.0.0.5:443", "9.9.9.9, 198.51.100.10"); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for proxied client, got %d", code)
	}
	if code := attempt("10.0.0.5:443", "198.51.100.11"); code != http.StatusUnauthorized {
		t.Fatalf("distinct proxied client should not be blocked, got %d", code)
	}
}

// ---- Wave 1C API Integration Harness (Agent Control + Hub) ----

type wave1CFakeControl struct {
	agentv1.AgentControlServiceServer
	files       map[string][]byte
	nginxStderr string
	nginxExit   int32
	dockerResp  []byte
	dockerFn    func(*agentv1.DockerRequest, agentv1.AgentControlService_DockerServer) error
	writeCalls  int
}

func (f *wave1CFakeControl) ReadFile(req *agentv1.ReadFileRequest, stream agentv1.AgentControlService_ReadFileServer) error {
	data, ok := f.files[req.GetPath()]
	if !ok {
		return status.Error(codes.NotFound, "not found")
	}
	return stream.Send(&agentv1.ReadFileResponse{
		Info: &agentv1.FileInfo{Name: filepath.Base(req.GetPath()), Path: req.GetPath(), Size: int64(len(data)), Mode: 0o644},
		Data: data,
	})
}

func (f *wave1CFakeControl) ListDir(_ context.Context, req *agentv1.ListDirRequest) (*agentv1.ListDirResponse, error) {
	return &agentv1.ListDirResponse{Path: req.GetPath()}, nil
}

func (f *wave1CFakeControl) WriteFile(stream agentv1.AgentControlService_WriteFileServer) error {
	f.writeCalls++
	var hdr *agentv1.WriteFileHeader
	var buf bytes.Buffer
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if h := msg.GetHeader(); h != nil {
			hdr = h
		}
		buf.Write(msg.GetData())
	}
	if hdr == nil {
		return status.Error(codes.InvalidArgument, "missing header")
	}
	f.files[hdr.GetPath()] = append([]byte(nil), buf.Bytes()...)
	return stream.SendAndClose(&agentv1.WriteFileResponse{
		Info: &agentv1.FileInfo{Name: filepath.Base(hdr.GetPath()), Path: hdr.GetPath(), Size: int64(buf.Len()), Mode: 0o644},
	})
}

func (f *wave1CFakeControl) Remove(_ context.Context, req *agentv1.RemoveRequest) (*agentv1.RemoveResponse, error) {
	for _, p := range req.GetPaths() {
		delete(f.files, p)
	}
	return &agentv1.RemoveResponse{}, nil
}

func (f *wave1CFakeControl) Exec(req *agentv1.ExecRequest, stream agentv1.AgentControlService_ExecServer) error {
	if strings.Join(req.GetArgv(), " ") == "nginx -t" && f.nginxExit != 0 {
		if f.nginxStderr != "" {
			_ = stream.Send(&agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte(f.nginxStderr)}})
		}
		return stream.Send(&agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: f.nginxExit}})
	}
	return stream.Send(&agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: 0}})
}

func (f *wave1CFakeControl) Docker(req *agentv1.DockerRequest, stream agentv1.AgentControlService_DockerServer) error {
	if f.dockerFn != nil {
		return f.dockerFn(req, stream)
	}
	return stream.Send(&agentv1.DockerResponse{
		Status:      200,
		ContentType: "application/json",
		Data:        f.dockerResp,
	})
}

func newWave1CFixture(t *testing.T, cfg Config, ctrl *wave1CFakeControl) (*API, string, string) {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "opshub.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	box, err := secret.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.SetSecretBox(box)

	u, err := st.CreateUser(ctx, "admin", "synthetic-hash")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := st.CreateSession(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateEnrollToken(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv, secretToken, err := st.RegisterServer(ctx, tok, store.HostInfo{Hostname: "node-1"})
	if err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	grpcSrv := grpc.NewServer()
	agentv1.RegisterAgentServiceServer(grpcSrv, h)

	// Wire an in-process agent session + yamux reverse control server via pipe/loopback.
	lis, err := netListenLoopback()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { grpcSrv.Stop(); _ = lis.Close() })
	go func() { _ = grpcSrv.Serve(lis) }()

	// Connect fake agent control tunnel into hub.
	stopAgent := attachFakeAgent(t, h, lis.Addr().String(), srv.ID, secretToken, ctrl)
	t.Cleanup(stopAgent)

	issuer, err := web.NewACMEWithStore(web.LetsEncrypt, "", dir, st, box)
	if err != nil {
		t.Fatal(err)
	}
	wm := web.NewManager(st, h, issuer, log)
	a := New(cfg, st, h, wm, nil, box, log)
	return a, sess, srv.ID
}

func netListenLoopback() (net.Listener, error) {
	return net.Listen("tcp", "127.0.0.1:0")
}

func jsonNumber(v int64) string { return strconv.FormatInt(v, 10) }

func attachFakeAgent(t *testing.T, h *hub.Hub, addr, serverID, secretToken string, ctrl agentv1.AgentControlServiceServer) func() {
	t.Helper()
	cc, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	client := agentv1.NewAgentServiceClient(cc)
	ctx, cancel := context.WithCancel(metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		"x-agent-id", serverID,
		"x-agent-secret", secretToken,
	)))

	connStream, err := client.Connect(ctx)
	if err != nil {
		cancel()
		_ = cc.Close()
		t.Fatal(err)
	}
	if err := connStream.Send(&agentv1.ConnectRequest{Payload: &agentv1.ConnectRequest_Hello{
		Hello: &agentv1.Hello{Host: &agentv1.HostInfo{Hostname: "node-1"}},
	}}); err != nil {
		cancel()
		_ = cc.Close()
		t.Fatal(err)
	}
	if _, err := connStream.Recv(); err != nil {
		cancel()
		_ = cc.Close()
		t.Fatal(err)
	}
	// Wait until hub registers the Connect session.
	deadline := time.Now().Add(5 * time.Second)
	for !h.Status(serverID).Online && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !h.Status(serverID).Online {
		cancel()
		_ = cc.Close()
		t.Fatal("fake agent did not come online")
	}

	tunStream, err := client.Tunnel(ctx)
	if err != nil {
		cancel()
		_ = cc.Close()
		t.Fatal(err)
	}
	tc := tunnel.New(tunnel.FromClient(tunStream), cancel)
	controlSrv := grpc.NewServer()
	agentv1.RegisterAgentControlServiceServer(controlSrv, ctrl)
	lis := tunnel.NewListener(tc)
	go func() { _ = controlSrv.Serve(lis) }()

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := h.Control(serverID); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := h.Control(serverID); err != nil {
		cancel()
		_ = tc.Close()
		_ = lis.Close()
		controlSrv.Stop()
		_ = cc.Close()
		t.Fatalf("fake agent control tunnel did not attach: %v", err)
	}
	return func() {
		cancel()
		_ = tc.Close()
		_ = lis.Close()
		controlSrv.Stop()
		_ = cc.Close()
	}
}

func TestSiteNginxHardeningAndLiveConfigAndDomainConflict(t *testing.T) {
	ctrl := &wave1CFakeControl{files: map[string][]byte{}}
	a, sess, srvID := newWave1CFixture(t, Config{}, ctrl)
	ctx := t.Context()

	if err := a.store.SaveWebEnv(ctx, &store.WebEnv{
		ServerID: srvID, Mode: "native", BaseDir: "/opt/opshub", HTTPPort: 80, HTTPSPort: 443, NginxVersion: "1.26.0",
	}); err != nil {
		t.Fatal(err)
	}
	h := a.Handler()

	doReq := func(method, target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// 1. Dangerous Extra directive -> 422 VALIDATION_ERROR.
	w := doReq(http.MethodPost, "/api/sites", `{"server_id":"`+srvID+`","domains":["bad.example.com"],"type":"proxy","config":{"upstream":"http://127.0.0.1:8080","extra":"content_by_lua_block { ngx.say(1) }"}}`)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for lua Extra, got %d body=%s", w.Code, w.Body.String())
	}
	var env httpkit.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil || env.Error.Code != httpkit.CodeValidationError {
		t.Fatalf("expected VALIDATION_ERROR envelope, got %s", w.Body.String())
	}

	// 2. nginx -t failure -> 422 VALIDATION_ERROR with details.line & details.output.
	ctrl.nginxExit = 1
	ctrl.nginxStderr = "nginx: [emerg] unknown directive \"foo_bar\" in /etc/nginx/conf.d/opshub-err.example.com.conf:19\nnginx: configuration file /etc/nginx/nginx.conf test failed\n"
	w = doReq(http.MethodPost, "/api/sites", `{"server_id":"`+srvID+`","domains":["err.example.com"],"type":"proxy","config":{"upstream":"http://127.0.0.1:8080","extra":"foo_bar on;"}}`)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for nginx -t failure, got %d body=%s", w.Code, w.Body.String())
	}
	env = httpkit.ErrorEnvelope{}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil || env.Error.Code != httpkit.CodeValidationError {
		t.Fatalf("expected VALIDATION_ERROR envelope, got %s", w.Body.String())
	}
	if line, _ := env.Error.Details["line"].(float64); int(line) != 19 {
		t.Fatalf("expected details.line=19, got %+v", env.Error.Details)
	}
	if out, _ := env.Error.Details["output"].(string); !strings.Contains(out, "foo_bar") {
		t.Fatalf("expected details.output to contain error, got %+v", env.Error.Details)
	}
	// Transactional rollback: failed nginx -t MUST delete the provisionally saved site record!
	if leaked, err := a.store.ListSites(ctx, srvID); err != nil || len(leaked) != 0 {
		t.Fatalf("expected 0 persisted sites after failed nginx -t rollback, got %d err=%v", len(leaked), err)
	}

	// 3. Valid site creation succeeds and writes WAF include with the persisted site ID on initial apply.
	ctrl.nginxExit = 0
	ctrl.nginxStderr = ""
	w = doReq(http.MethodPost, "/api/sites", `{"server_id":"`+srvID+`","domains":["app.example.com","www.app.example.com"],"type":"proxy","config":{"upstream":"http://127.0.0.1:3000"}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 creating site, got %d body=%s", w.Code, w.Body.String())
	}
	var created store.Site
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.ID == 0 {
		t.Fatalf("decode created site: %v body=%s", err, w.Body.String())
	}
	livePath := "/etc/nginx/conf.d/opshub-app.example.com.conf"
	wantInclude := "include /etc/nginx/opshub-waf/site-" + jsonNumber(created.ID) + "*.conf;"
	if initConf := string(ctrl.files[livePath]); !strings.Contains(initConf, wantInclude) {
		t.Fatalf("expected initial site nginx config to include %q (QA71-P1-3), got:\n%s", wantInclude, initConf)
	}

	// Simulate manual drift on live disk file and verify GET /api/sites/{sid}/config/live reads live truth.
	ctrl.files[livePath] = []byte("# LIVE DRIFTED CONFIG\nserver { listen 80; }\n")
	w = doReq(http.MethodGet, "/api/sites/"+jsonNumber(created.ID)+"/config/live", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET live config: status=%d body=%s", w.Code, w.Body.String())
	}
	var liveResp struct {
		Path           string `json:"path"`
		Exists         bool   `json:"exists"`
		LiveConfig     string `json:"live_config"`
		RenderedConfig string `json:"rendered_config"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &liveResp); err != nil {
		t.Fatal(err)
	}
	if !liveResp.Exists || liveResp.Path != livePath || !strings.Contains(liveResp.LiveConfig, "LIVE DRIFTED CONFIG") || !strings.Contains(liveResp.RenderedConfig, "proxy_pass http://127.0.0.1:3000;") {
		t.Fatalf("unexpected live config response: %+v", liveResp)
	}

	// 4. Duplicate domain collision across different sites on same server -> 409 CONFLICT.
	w = doReq(http.MethodPost, "/api/sites", `{"server_id":"`+srvID+`","domains":["other.example.com","www.app.example.com"],"type":"proxy","config":{"upstream":"http://127.0.0.1:4000"}}`)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 on domain collision, got %d body=%s", w.Code, w.Body.String())
	}
	env = httpkit.ErrorEnvelope{}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil || env.Error.Code != httpkit.CodeConflict {
		t.Fatalf("expected CONFLICT envelope, got %s", w.Body.String())
	}
}

func TestUploadFileEnforcesMaxUploadBytes413(t *testing.T) {
	ctrl := &wave1CFakeControl{files: map[string][]byte{}}
	a, sess, srvID := newWave1CFixture(t, Config{MaxUploadBytes: 64}, ctrl)
	h := a.Handler()

	// 1. Oversized with known Content-Length -> rejected immediately with 413 before opening WriteFile.
	req := httptest.NewRequest(http.MethodPost, "/api/servers/"+srvID+"/files/upload?path=/tmp/big.bin&overwrite=1", bytes.NewReader(bytes.Repeat([]byte("A"), 100)))
	req.Header.Set("X-OpsHub-Upload", "1")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized Content-Length, got %d body=%s", w.Code, w.Body.String())
	}
	if ctrl.writeCalls != 0 {
		t.Fatalf("oversized Content-Length should not call agent WriteFile, got %d calls", ctrl.writeCalls)
	}

	// 2. Oversized chunked stream (ContentLength = -1) -> rejected with 413.
	req2 := httptest.NewRequest(http.MethodPost, "/api/servers/"+srvID+"/files/upload?path=/tmp/chunked.bin&overwrite=1", io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("B"), 100))))
	req2.ContentLength = -1
	req2.Header.Set("X-OpsHub-Upload", "1")
	req2.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, req2)
	if w2.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized chunked upload, got %d body=%s", w2.Code, w2.Body.String())
	}

	// 3. Within cap -> 200 OK.
	req3 := httptest.NewRequest(http.MethodPost, "/api/servers/"+srvID+"/files/upload?path=/tmp/ok.bin&overwrite=1", bytes.NewReader(bytes.Repeat([]byte("C"), 32)))
	req3.Header.Set("X-OpsHub-Upload", "1")
	req3.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, req3)
	if w3.Code != http.StatusOK {
		t.Fatalf("expected 200 for upload within cap, got %d body=%s", w3.Code, w3.Body.String())
	}
}

func TestDockerInspectMasksSecretsByDefaultAndAuditsOptIn(t *testing.T) {
	inspectPayload := []byte(`{"Id":"cid123","Config":{"Env":["PATH=/usr/bin","POSTGRES_PASSWORD=top-secret-pw","API_KEY=sk-12345"]}}`)
	ctrl := &wave1CFakeControl{files: map[string][]byte{}, dockerResp: inspectPayload}

	// Default config: AllowDockerInspectSecrets = false.
	a, sess, srvID := newWave1CFixture(t, Config{}, ctrl)
	h := a.Handler()

	get := func(handler http.Handler, query string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/api/servers/"+srvID+"/docker/containers/cid123"+query, nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	// 1. Default masks secrets.
	w := get(h, "")
	if w.Code != http.StatusOK {
		t.Fatalf("default inspect status=%d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "top-secret-pw") || strings.Contains(w.Body.String(), "sk-12345") {
		t.Fatalf("default inspect leaked secret: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "POSTGRES_PASSWORD=***REDACTED***") {
		t.Fatalf("expected redacted placeholder: %s", w.Body.String())
	}

	// 2. Opt-in without explicit authorization -> 403 FORBIDDEN.
	w = get(h, "?include_secrets=1")
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized include_secrets, got %d body=%s", w.Code, w.Body.String())
	}

	// 3. Opt-in with explicit authorization -> 200 OK unmasked AND audit-logged.
	a.cfg.AllowDockerInspectSecrets = true
	w = get(h, "?include_secrets=1")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for authorized include_secrets, got %d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "top-secret-pw") {
		t.Fatalf("expected unmasked secret when explicitly authorized: %s", w.Body.String())
	}
	entries, err := a.store.ListAuditEntries(t.Context(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	foundAudit := false
	for _, e := range entries {
		if strings.Contains(e.Action, "include_secrets=1") && e.HTTPStatus == http.StatusOK {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("expected durable audit entry for unmasked docker inspect, got %+v", entries)
	}

	// 4. Even when AllowDockerInspectSecrets=true, a read-only viewer MUST get
	// 403 FORBIDDEN on ?include_secrets=1 (requires docker:write), while default
	// masked inspect still succeeds (docker:read).
	ownerCookie := &http.Cookie{Name: sessionCookie, Value: sess}
	createViewer := doAuthedJSON(t, h, ownerCookie, http.MethodPost, "/api/users",
		`{"username":"inspect-viewer","password":"ViewerPass123!","role":"viewer"}`)
	if createViewer.Code != http.StatusCreated {
		t.Fatalf("create viewer status=%d body=%s", createViewer.Code, createViewer.Body.String())
	}
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"inspect-viewer","password":"ViewerPass123!"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("viewer login status=%d body=%s", loginRec.Code, loginRec.Body.String())
	}
	var viewerCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == sessionCookie {
			viewerCookie = c
			break
		}
	}
	if viewerCookie == nil {
		t.Fatalf("missing session cookie on viewer login")
	}

	reqViewerMasked := httptest.NewRequest(http.MethodGet, "/api/servers/"+srvID+"/docker/containers/cid123", nil)
	reqViewerMasked.AddCookie(viewerCookie)
	recViewerMasked := httptest.NewRecorder()
	h.ServeHTTP(recViewerMasked, reqViewerMasked)
	if recViewerMasked.Code != http.StatusOK {
		t.Fatalf("expected 200 for viewer masked inspect, got %d body=%s", recViewerMasked.Code, recViewerMasked.Body.String())
	}
	if strings.Contains(recViewerMasked.Body.String(), "top-secret-pw") {
		t.Fatalf("viewer masked inspect leaked secret: %s", recViewerMasked.Body.String())
	}

	reqViewerSecrets := httptest.NewRequest(http.MethodGet, "/api/servers/"+srvID+"/docker/containers/cid123?include_secrets=1", nil)
	reqViewerSecrets.AddCookie(viewerCookie)
	recViewerSecrets := httptest.NewRecorder()
	h.ServeHTTP(recViewerSecrets, reqViewerSecrets)
	if recViewerSecrets.Code != http.StatusForbidden {
		t.Fatalf("expected 403 FORBIDDEN for viewer include_secrets=1, got %d body=%s", recViewerSecrets.Code, recViewerSecrets.Body.String())
	}
	if strings.Contains(recViewerSecrets.Body.String(), "top-secret-pw") {
		t.Fatalf("viewer forbidden response leaked secret: %s", recViewerSecrets.Body.String())
	}
}
