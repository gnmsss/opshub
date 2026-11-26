package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	agentv1 "opshub/gen/opshub/agent/v1"
	auditdomain "opshub/internal/modules/audit/domain"
	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	identitydomain "opshub/internal/modules/identity/domain"
	"opshub/internal/platform/extension"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

type approvalChangeGate struct{}

func (approvalChangeGate) Evaluate(_ context.Context, p auditdomain.ChangeProposal) (auditdomain.GateDecision, error) {
	return auditdomain.GateDecision{
		Action:            auditdomain.GateRequireApproval,
		ProposalID:        "prop_ee_99",
		Reason:            "requires dual-control approval for " + p.Action,
		ApproversRequired: 2,
	}, nil
}

type denyHostsAuthorizer struct {
	next identitydomain.Authorizer
}

func (a denyHostsAuthorizer) Authorize(ctx context.Context, actor identitydomain.Actor, perm identitydomain.Permission) error {
	if perm.Resource == "hosts" && perm.Action == "read" && actor.Username == "blocked_viewer" {
		return errors.New("denied by EE org/resource-group policy")
	}
	return a.next.Authorize(ctx, actor, perm)
}

func (a denyHostsAuthorizer) PermissionsForRole(role string) []string {
	return a.next.PermissionsForRole(role)
}

type recordingAuditSink struct {
	next      auditdomain.AuditSink
	mu        *sync.Mutex
	started   *[]string
	completed *[]string
}

func (s recordingAuditSink) Start(ctx context.Context, ev auditdomain.AuditEvent) (string, error) {
	id, err := s.next.Start(ctx, ev)
	if err == nil {
		s.mu.Lock()
		*s.started = append(*s.started, ev.Action)
		s.mu.Unlock()
	}
	return id, err
}

func (s recordingAuditSink) Complete(ctx context.Context, id string, httpStatus int, outcome string) error {
	err := s.next.Complete(ctx, id, httpStatus, outcome)
	if err == nil {
		s.mu.Lock()
		*s.completed = append(*s.completed, id)
		s.mu.Unlock()
	}
	return err
}

func (s recordingAuditSink) Record(ctx context.Context, ev auditdomain.AuditEvent) error {
	return s.next.Record(ctx, ev)
}

type fakeWhiteLabelProvider struct{}

func (fakeWhiteLabelProvider) GetWhiteLabel(_ context.Context) (*extension.WhiteLabelConfig, error) {
	return &extension.WhiteLabelConfig{
		BrandName:   "Acme CloudOps",
		LogoSVG:     "<svg>acme</svg>",
		LoginFooter: "Powered by Acme Internal",
		FaviconURL:  "/acme/favicon.ico",
	}, nil
}

// Fake PTY gRPC stream & AgentRouter to verify TerminalRecorder, CommandInterceptor & AgentRouter decorator.
type fakeTerminalStream struct {
	grpc.ClientStream
	ctx    context.Context
	inCh   chan *agentv1.TerminalRequest
	outCh  chan *agentv1.TerminalResponse
	mu     sync.Mutex
	inputs [][]byte
}

func newFakeTerminalStream(ctx context.Context) *fakeTerminalStream {
	return &fakeTerminalStream{
		ctx:   ctx,
		inCh:  make(chan *agentv1.TerminalRequest, 16),
		outCh: make(chan *agentv1.TerminalResponse, 16),
	}
}

func (f *fakeTerminalStream) Context() context.Context { return f.ctx }
func (f *fakeTerminalStream) Header() (metadata.MD, error) { return nil, nil }
func (f *fakeTerminalStream) Trailer() metadata.MD { return nil }
func (f *fakeTerminalStream) CloseSend() error { close(f.outCh); return nil }
func (f *fakeTerminalStream) SendMsg(any) error { return nil }
func (f *fakeTerminalStream) RecvMsg(any) error { return nil }

func (f *fakeTerminalStream) Send(req *agentv1.TerminalRequest) error {
	if inp := req.GetInput(); len(inp) > 0 {
		f.mu.Lock()
		f.inputs = append(f.inputs, append([]byte(nil), inp...))
		f.mu.Unlock()
		// Echo back normal input (ignore synthetic Ctrl+C clear byte)
		if len(inp) != 1 || inp[0] != 0x03 {
			f.outCh <- &agentv1.TerminalResponse{Payload: &agentv1.TerminalResponse_Output{Output: append([]byte("echo:"), inp...)}}
		}
	}
	return nil
}

func (f *fakeTerminalStream) Recv() (*agentv1.TerminalResponse, error) {
	select {
	case <-f.ctx.Done():
		return nil, io.EOF
	case msg, ok := <-f.outCh:
		if !ok {
			return nil, io.EOF
		}
		return msg, nil
	}
}

type fakeControlClient struct {
	agentv1.AgentControlServiceClient
	stream *fakeTerminalStream
}

func (c fakeControlClient) Terminal(ctx context.Context, _ ...grpc.CallOption) (agentv1.AgentControlService_TerminalClient, error) {
	return c.stream, nil
}

type fakeAgentRouter struct {
	ctrl agentv1.AgentControlServiceClient
}

func (r fakeAgentRouter) DialControl(_ context.Context, _ string) (agentv1.AgentControlServiceClient, error) {
	return r.ctrl, nil
}
func (r fakeAgentRouter) DialVerifiedControl(ctx context.Context, _ string) (agentv1.AgentControlServiceClient, context.Context, error) {
	return r.ctrl, ctx, nil
}
func (r fakeAgentRouter) HostStatus(string) hub.Status { return hub.Status{Online: true} }
func (r fakeAgentRouter) Disconnect(string)            {}

type spyAgentRouter struct {
	next  extension.AgentControlDialer
	calls *atomic.Int32
}

func (s spyAgentRouter) DialControl(ctx context.Context, hostID string) (agentv1.AgentControlServiceClient, error) {
	s.calls.Add(1)
	return s.next.DialControl(ctx, hostID)
}
func (s spyAgentRouter) DialVerifiedControl(ctx context.Context, hostID string) (agentv1.AgentControlServiceClient, context.Context, error) {
	s.calls.Add(1)
	return s.next.DialVerifiedControl(ctx, hostID)
}

type spyTermSink struct {
	mu      sync.Mutex
	inputs  []string
	outputs []string
	resizes int
	closed  bool
}

func (s *spyTermSink) OnOutput(_ time.Time, data []byte) {
	s.mu.Lock()
	s.outputs = append(s.outputs, string(data))
	s.mu.Unlock()
}
func (s *spyTermSink) OnInput(_ time.Time, data []byte) {
	s.mu.Lock()
	s.inputs = append(s.inputs, string(data))
	s.mu.Unlock()
}
func (s *spyTermSink) OnResize(_ time.Time, _, _ uint32) {
	s.mu.Lock()
	s.resizes++
	s.mu.Unlock()
}
func (s *spyTermSink) Close(_ int32) error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return nil
}

type spyTermRecorder struct {
	sink *spyTermSink
}

func (r spyTermRecorder) StartSession(_ context.Context, _ extension.TerminalSessionMeta) (extension.TerminalRecordingSink, error) {
	return r.sink, nil
}

type blockRmInterceptor struct{}

func (blockRmInterceptor) NewSession(_ context.Context, _ extension.TerminalSessionMeta) extension.CommandSessionInterceptor {
	return blockRmSession{}
}

type blockRmSession struct{}

func (blockRmSession) InspectInput(_ context.Context, data []byte) extension.CommandDecision {
	if strings.Contains(string(data), "rm -rf /") {
		return extension.CommandDecision{
			Blocked:     true,
			Reason:      "destructive rm -rf / prohibited",
			MatchedRule: "rule_no_rm_rf",
		}
	}
	return extension.CommandDecision{}
}
func (blockRmSession) Close() error { return nil }

type allHooksTestExt struct {
	auditMu     *sync.Mutex
	auditStart  *[]string
	auditFinish *[]string
	routerCalls *atomic.Int32
	termSink    *spyTermSink
}

func (allHooksTestExt) Name() string { return "test-all-6-hooks" }
func (e allHooksTestExt) Register(_ context.Context, reg *extension.Registry) error {
	reg.SetChangeGate(approvalChangeGate{})
	reg.AddAuthorizerDecorator(func(next identitydomain.Authorizer) identitydomain.Authorizer {
		return denyHostsAuthorizer{next: next}
	})
	reg.AddAuditSinkDecorator(func(next auditdomain.AuditSink) auditdomain.AuditSink {
		return recordingAuditSink{next: next, mu: e.auditMu, started: e.auditStart, completed: e.auditFinish}
	})
	reg.AddAgentRouterDecorator(func(next extension.AgentControlDialer) extension.AgentControlDialer {
		return spyAgentRouter{next: next, calls: e.routerCalls}
	})
	reg.SetTerminalRecorder(spyTermRecorder{sink: e.termSink})
	reg.SetCommandInterceptor(blockRmInterceptor{})
	reg.SetWhiteLabelProvider(fakeWhiteLabelProvider{})
	reg.AddNavItem(extension.NavItem{
		ID:              "ee-approvals",
		Label:           "审批中心",
		Path:            "/ee/approvals",
		RequiredFeature: "approval_gate",
	})
	reg.AddEERoute(extension.EERoute{
		Pattern:         "GET /api/ee/approvals/ping",
		RequiredFeature: "approval_gate",
		RequireAuth:     true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor, _ := extension.ActorFromContext(r.Context())
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": actor.Username})
		}),
	})
	return nil
}

func TestAllSixCoreExtensionDecoratorHooks(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "hooks.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	box, err := secret.Open(dir)
	if err != nil {
		t.Fatalf("secret.Open: %v", err)
	}
	st.SetSecretBox(box)

	admin, err := st.CreateUser(ctx, "admin", "hash")
	if err != nil {
		t.Fatalf("CreateUser admin: %v", err)
	}
	adminSess, err := st.CreateSession(ctx, admin.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession admin: %v", err)
	}
	blocked, err := st.CreateUser(ctx, "blocked_viewer", "hash")
	if err != nil {
		t.Fatalf("CreateUser blocked: %v", err)
	}
	blockedSess, err := st.CreateSession(ctx, blocked.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession blocked: %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	entAdapter := entitlementinfra.NewStoreAdapter(st)
	entSvc := entitlementapp.NewService(
		entitlementapp.Config{Version: "2.0.0-test"},
		entitlementdomain.NewEd25519LicenseVerifier(pub),
		entAdapter,
		entAdapter,
	)

	var auditMu sync.Mutex
	var auditStarted, auditCompleted []string
	var routerCalls atomic.Int32
	termSink := &spyTermSink{}

	reg := extension.NewRegistry()
	if err := reg.Register(ctx, allHooksTestExt{
		auditMu:     &auditMu,
		auditStart:  &auditStarted,
		auditFinish: &auditCompleted,
		routerCalls: &routerCalls,
		termSink:    termSink,
	}); err != nil {
		t.Fatalf("Register ext: %v", err)
	}

	fakeStream := newFakeTerminalStream(ctx)
	a := New(Config{
		Entitlement: entSvc,
		Extensions:  reg,
		AgentRouter: fakeAgentRouter{ctrl: fakeControlClient{stream: fakeStream}},
	}, st, nil, nil, nil, box, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h := a.Handler()

	// Hook 1: ChangeGate -> 202 APPROVAL_REQUIRED with proposal_id & status: pending_approval
	{
		body := bytes.NewBufferString(`{"ip_allowlist":["10.0.0.0/8","192.0.2.0/24"]}`)
		req := httptest.NewRequest(http.MethodPut, "/api/system/security", body)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: adminSess})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("ChangeGate status=%d want 202 body=%s", rec.Code, rec.Body.String())
		}
		var env struct {
			Error struct {
				Code    string         `json:"code"`
				Details map[string]any `json:"details"`
			} `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &env)
		if env.Error.Code != "APPROVAL_REQUIRED" || env.Error.Details["proposal_id"] != "prop_ee_99" || env.Error.Details["status"] != "pending_approval" {
			t.Fatalf("unexpected ChangeGate envelope: %+v", env)
		}
	}

	// Hook 4: AuditSink decorator observed the PUT /api/system/security mutation!
	auditMu.Lock()
	gotStarts := len(auditStarted)
	gotCompletes := len(auditCompleted)
	auditMu.Unlock()
	if gotStarts == 0 || gotCompletes == 0 {
		t.Fatalf("expected AuditSink decorator to receive mutation start/complete, got start=%d complete=%d", gotStarts, gotCompletes)
	}

	// Hook 2: Authorizer decorator denies blocked_viewer even though default role is owner
	{
		req := httptest.NewRequest(http.MethodGet, "/api/servers", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: blockedSess})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Authorizer decorator status=%d want 403 body=%s", rec.Code, rec.Body.String())
		}
	}

	// Hook 6: WhiteLabelProvider hidden in CE, active once white_label license installed
	{
		recCE := httptest.NewRecorder()
		h.ServeHTTP(recCE, httptest.NewRequest(http.MethodGet, "/api/public/bootstrap", nil))
		var bootCE entitlementdomain.PublicBootstrap
		_ = json.Unmarshal(recCE.Body.Bytes(), &bootCE)
		if bootCE.BrandName != "OpsHub" || bootCE.LogoSVG != "" {
			t.Fatalf("CE bootstrap should not apply white-label, got %+v", bootCE)
		}

		// Feature-gated EE route returns 403 FEATURE_REQUIRES_EE before license
		reqEE := httptest.NewRequest(http.MethodGet, "/api/ee/approvals/ping", nil)
		reqEE.AddCookie(&http.Cookie{Name: sessionCookie, Value: adminSess})
		recDeny := httptest.NewRecorder()
		h.ServeHTTP(recDeny, reqEE)
		if recDeny.Code != http.StatusForbidden {
			t.Fatalf("expected 403 before EE license, got %d", recDeny.Code)
		}

		// Install signed EE license with approval_gate + white_label
		now := time.Now().UTC()
		tok, err := entitlementdomain.SignLicense(entitlementdomain.LicensePayload{
			Version:    1,
			Edition:    entitlementdomain.EditionEE,
			LicensedTo: "Acme Corp",
			MaxHosts:   -1,
			MaxSeats:   -1,
			Features:   []string{"approval_gate", "white_label"},
			IssuedAt:   now.Add(-time.Hour).Format(time.RFC3339),
			ExpiresAt:  now.Add(24 * time.Hour).Format(time.RFC3339),
		}, priv)
		if err != nil {
			t.Fatalf("SignLicense: %v", err)
		}
		if _, err := entSvc.InstallLicense(ctx, tok, entitlementdomain.ActorSnapshot{Role: "owner", Permissions: []string{"*"}}); err != nil {
			t.Fatalf("InstallLicense: %v", err)
		}

		// Now bootstrap & capabilities reflect WhiteLabelProvider + NavItem!
		recEE := httptest.NewRecorder()
		h.ServeHTTP(recEE, httptest.NewRequest(http.MethodGet, "/api/public/bootstrap", nil))
		var bootEE entitlementdomain.PublicBootstrap
		_ = json.Unmarshal(recEE.Body.Bytes(), &bootEE)
		if bootEE.BrandName != "Acme CloudOps" || bootEE.LogoSVG != "<svg>acme</svg>" || bootEE.LoginFooter != "Powered by Acme Internal" || bootEE.FaviconURL != "/acme/favicon.ico" {
			t.Fatalf("EE bootstrap white-label mismatch: %+v", bootEE)
		}

		reqAllow := httptest.NewRequest(http.MethodGet, "/api/ee/approvals/ping", nil)
		reqAllow.AddCookie(&http.Cookie{Name: sessionCookie, Value: adminSess})
		recAllow := httptest.NewRecorder()
		h.ServeHTTP(recAllow, reqAllow)
		if recAllow.Code != http.StatusOK || !strings.Contains(recAllow.Body.String(), `"admin"`) {
			t.Fatalf("expected 200 after EE license, got %d body=%s", recAllow.Code, recAllow.Body.String())
		}
	}

	// Hooks 3 & 5: AgentRouter decorator + TerminalRecorder + CommandInterceptor over live WebSocket
	{
		ts := httptest.NewServer(h)
		defer ts.Close()

		wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/servers/srv-ha-1/terminal?cols=120&rows=40"
		wsHdr := http.Header{}
		wsHdr.Add("Cookie", sessionCookie+"="+adminSess)
		conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: wsHdr})
		if err != nil {
			t.Fatalf("websocket.Dial: %v", err)
		}

		// 1. Send resize frame -> recorded
		if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","cols":100,"rows":30}`)); err != nil {
			t.Fatalf("ws write resize: %v", err)
		}
		// 2. Send safe command -> forwarded to agent and echoed back
		if err := conn.Write(ctx, websocket.MessageBinary, []byte("ls -la\n")); err != nil {
			t.Fatalf("ws write safe cmd: %v", err)
		}
		typ, msg, err := conn.Read(ctx)
		if err != nil || typ != websocket.MessageBinary || string(msg) != "echo:ls -la\n" {
			t.Fatalf("ws read safe echo: typ=%v msg=%q err=%v", typ, string(msg), err)
		}
		// 3. Send dangerous command -> intercepted, NOT forwarded to agent!
		if err := conn.Write(ctx, websocket.MessageBinary, []byte("rm -rf /\n")); err != nil {
			t.Fatalf("ws write blocked cmd: %v", err)
		}
		typ1, banner, err := conn.Read(ctx)
		if err != nil || typ1 != websocket.MessageBinary || !strings.Contains(string(banner), "Command blocked") {
			t.Fatalf("expected ANSI blocked banner, got typ=%v msg=%q err=%v", typ1, string(banner), err)
		}
		typ2, notice, err := conn.Read(ctx)
		if err != nil || typ2 != websocket.MessageText || !strings.Contains(string(notice), "rule_no_rm_rf") {
			t.Fatalf("expected JSON command_blocked notice, got typ=%v msg=%q err=%v", typ2, string(notice), err)
		}

		_ = conn.Close(websocket.StatusNormalClosure, "done")
		time.Sleep(100 * time.Millisecond)

		if routerCalls.Load() < 1 {
			t.Fatalf("expected AgentRouter decorator to be called, got %d", routerCalls.Load())
		}
		fakeStream.mu.Lock()
		gotInputs := append([][]byte(nil), fakeStream.inputs...)
		fakeStream.mu.Unlock()
		sawCtrlC := false
		for _, inp := range gotInputs {
			if strings.Contains(string(inp), "rm -rf") {
				t.Fatalf("blocked command leaked to agent PTY: %q", string(inp))
			}
			if len(inp) == 1 && inp[0] == 0x03 {
				sawCtrlC = true
			}
		}
		if !sawCtrlC {
			t.Fatalf("expected Ctrl+C (0x03) to be injected on blocked command, got inputs=%v", gotInputs)
		}
		termSink.mu.Lock()
		recIn := len(termSink.inputs)
		recOut := len(termSink.outputs)
		recResizes := termSink.resizes
		recClosed := termSink.closed
		termSink.mu.Unlock()
		if recIn != 1 || recOut < 2 || recResizes != 1 || !recClosed {
			t.Fatalf("unexpected TerminalRecorder state: in=%d out=%d resizes=%d closed=%v", recIn, recOut, recResizes, recClosed)
		}
	}
}
