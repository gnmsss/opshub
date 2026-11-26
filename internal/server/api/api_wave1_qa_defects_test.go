package api

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/bcrypt"

	agentv1 "opshub/gen/opshub/agent/v1"
	auditdomain "opshub/internal/modules/audit/domain"
	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	identitydomain "opshub/internal/modules/identity/domain"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func newQADefectFixture(t *testing.T, trustedProxiesRaw string) (*API, http.Handler, *store.Store, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "qa-defects.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	pwHash, err := bcrypt.GenerateFromPassword([]byte("AdminPass123!"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := st.CreateUser(context.Background(), "admin", string(pwHash))
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	sess, err := st.CreateSession(context.Background(), owner.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	proxies, err := ParseTrustedProxies(trustedProxiesRaw)
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}
	adapter := entitlementinfra.NewStoreAdapter(st)
	entSvc := entitlementapp.NewService(entitlementapp.Config{Version: "1.0.0-qa"}, nil, adapter, adapter)
	box, err := secret.New(bytes.Repeat([]byte{0x55}, 32))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	a := New(Config{
		Entitlement:    entSvc,
		TrustedProxies: proxies,
	}, st, h, nil, nil, box, log)
	return a, a.Handler(), st, sess
}

func qaDoReq(h http.Handler, method, path, sess, remoteAddr, xff string, body any) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.RemoteAddr = remoteAddr
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestDEF01_TrustedProxiesIPAllowlistAndAntiSelfLock(t *testing.T) {
	_, h, _, sess := newQADefectFixture(t, "127.0.0.1/32")

	// (a) Admin behind trusted proxy 127.0.0.1 with XFF=203.0.113.20 sets allowlist to 203.0.113.20/32 -> 200 OK (NOT 422).
	rec := qaDoReq(h, http.MethodPut, "/api/system/security", sess, "127.0.0.1:43210", "203.0.113.20", map[string]any{
		"ip_allowlist": []string{"203.0.113.20/32"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 saving own XFF IP behind trusted proxy, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Legitimate client through trusted proxy passes allowlist.
	rec = qaDoReq(h, http.MethodGet, "/api/servers", sess, "127.0.0.1:43211", "203.0.113.20", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for allowlisted XFF IP, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Different external client through trusted proxy is rejected with 403.
	rec = qaDoReq(h, http.MethodGet, "/api/servers", sess, "127.0.0.1:43212", "198.51.100.99", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-allowlisted XFF IP, got %d body=%s", rec.Code, rec.Body.String())
	}

	// (c) Untrusted proxy spoofing XFF=203.0.113.20 must ignore XFF and be rejected with 403.
	rec = qaDoReq(h, http.MethodGet, "/api/servers", sess, "10.0.0.50:12345", "203.0.113.20", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted proxy spoofing allowlisted XFF, got %d body=%s", rec.Code, rec.Body.String())
	}

	// (b) Allowlist containing ONLY the proxy IP (127.0.0.1/32): direct 127.0.0.1 request (no XFF) can save it,
	// and subsequently a spoofed external XFF=198.51.100.99 arriving via 127.0.0.1 MUST be blocked (403)!
	rec = qaDoReq(h, http.MethodPut, "/api/system/security", sess, "127.0.0.1:43213", "203.0.113.20", map[string]any{
		"ip_allowlist": []string{"127.0.0.1/32", "203.0.113.20/32"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expand allowlist status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = qaDoReq(h, http.MethodPut, "/api/system/security", sess, "127.0.0.1:43214", "", map[string]any{
		"ip_allowlist": []string{"127.0.0.1/32"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("set proxy-only allowlist from direct loopback status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = qaDoReq(h, http.MethodGet, "/api/servers", sess, "127.0.0.1:43215", "198.51.100.99", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when external XFF arrives through allowlisted proxy IP, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Untrusted proxy cannot pass anti-self-lock by spoofing XFF.
	rec = qaDoReq(h, http.MethodPut, "/api/system/security", sess, "127.0.0.1:43216", "", map[string]any{
		"ip_allowlist": []string{},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("clear allowlist status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = qaDoReq(h, http.MethodPut, "/api/system/security", sess, "10.0.0.50:12346", "203.0.113.20", map[string]any{
		"ip_allowlist": []string{"203.0.113.20/32"},
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 anti-self-lock when untrusted proxy spoofs XFF, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestDEF02_FailedLoginRateLimitAndMFAAuditPersistence(t *testing.T) {
	_, h, _, sess := newQADefectFixture(t, "127.0.0.1/32")

	const badPass = "WrongSecretPassword#999"
	const attackerIP = "203.0.113.77"

	// 1. Trigger 5 bad password attempts (401) + 6th rate-limited attempt (429).
	for i := 0; i < 5; i++ {
		rec := qaDoReq(h, http.MethodPost, "/api/auth/login", "", "127.0.0.1:50001", attackerIP, map[string]string{
			"username": "admin",
			"password": badPass,
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := qaDoReq(h, http.MethodPost, "/api/auth/login", "", "127.0.0.1:50002", attackerIP, map[string]string{
		"username": "admin",
		"password": badPass,
	})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt 6: expected 429 lockout, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Enable TOTP MFA for admin and trigger a failed MFA login from a separate IP.
	setupRec := qaDoReq(h, http.MethodPost, "/api/auth/mfa/setup", sess, "127.0.0.1:50003", "203.0.113.88", map[string]any{})
	if setupRec.Code != http.StatusOK {
		t.Fatalf("mfa setup status=%d body=%s", setupRec.Code, setupRec.Body.String())
	}
	var setupResp struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(setupRec.Body.Bytes(), &setupResp); err != nil || setupResp.Secret == "" {
		t.Fatalf("decode mfa setup: %v body=%s", err, setupRec.Body.String())
	}
	validCode, err := identitydomain.GenerateTOTPCode(setupResp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	verRec := qaDoReq(h, http.MethodPost, "/api/auth/mfa/verify", sess, "127.0.0.1:50004", "203.0.113.88", map[string]string{
		"code": validCode,
	})
	if verRec.Code != http.StatusOK {
		t.Fatalf("mfa verify status=%d body=%s", verRec.Code, verRec.Body.String())
	}

	const mfaFailIP = "203.0.113.89"
	const wrongCode = "000000"
	mfaRec := qaDoReq(h, http.MethodPost, "/api/auth/login", "", "127.0.0.1:50005", mfaFailIP, map[string]string{
		"username":  "admin",
		"password":  "AdminPass123!",
		"totp_code": wrongCode,
	})
	if mfaRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong MFA code, got %d body=%s", mfaRec.Code, mfaRec.Body.String())
	}

	// 3. Query GET /api/audit?module=auth&status=failed and assert all 3 failure types are recorded.
	qRec := qaDoReq(h, http.MethodGet, "/api/audit?module=auth&status=failed&limit=50", sess, "127.0.0.1:50006", "203.0.113.88", nil)
	if qRec.Code != http.StatusOK {
		t.Fatalf("audit query status=%d body=%s", qRec.Code, qRec.Body.String())
	}
	var page auditdomain.AuditPage
	if err := json.Unmarshal(qRec.Body.Bytes(), &page); err != nil {
		t.Fatalf("unmarshal audit page: %v", err)
	}

	var sawLoginFailed, sawRateLimited, sawMFAFailed bool
	for _, ev := range page.Entries {
		switch ev.Action {
		case "login_failed":
			if ev.HTTPStatus == http.StatusUnauthorized && ev.ClientIP == attackerIP && ev.Module == "auth" {
				sawLoginFailed = true
			}
		case "login_rate_limited":
			if ev.HTTPStatus == http.StatusTooManyRequests && ev.ClientIP == attackerIP && ev.Module == "auth" {
				sawRateLimited = true
			}
		case "mfa_failed":
			if ev.HTTPStatus == http.StatusUnauthorized && ev.ClientIP == mfaFailIP && ev.Module == "auth" {
				sawMFAFailed = true
			}
		}
	}
	if !sawLoginFailed || !sawRateLimited || !sawMFAFailed {
		t.Fatalf("missing auth failure audit entries: login_failed=%v rate_limited=%v mfa_failed=%v entries=%+v",
			sawLoginFailed, sawRateLimited, sawMFAFailed, page.Entries)
	}

	// 4. Verify GET /api/audit/export?format=json contains them and NEVER leaks password or TOTP secret.
	expRec := qaDoReq(h, http.MethodGet, "/api/audit/export?format=json&module=auth&status=failed", sess, "127.0.0.1:50007", "203.0.113.88", nil)
	if expRec.Code != http.StatusOK {
		t.Fatalf("audit json export status=%d body=%s", expRec.Code, expRec.Body.String())
	}
	expBody := expRec.Body.String()
	for _, want := range []string{"login_failed", "login_rate_limited", "mfa_failed", attackerIP, mfaFailIP} {
		if !strings.Contains(expBody, want) {
			t.Errorf("JSON export missing %q: %s", want, expBody)
		}
	}
	for _, secretStr := range []string{badPass, "AdminPass123!", setupResp.Secret, wrongCode} {
		if strings.Contains(expBody, secretStr) {
			t.Errorf("JSON export leaked secret %q!", secretStr)
		}
	}

	// Also confirm DEF-05: HTTP CSV export starts with UTF-8 BOM.
	csvRec := qaDoReq(h, http.MethodGet, "/api/audit/export?format=csv&module=auth", sess, "127.0.0.1:50008", "203.0.113.88", nil)
	if csvRec.Code != http.StatusOK {
		t.Fatalf("audit csv export status=%d", csvRec.Code)
	}
	if !bytes.HasPrefix(csvRec.Body.Bytes(), []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("HTTP CSV export missing UTF-8 BOM prefix")
	}
}

func TestDEF04_AuditMutationUsesTrustedProxyClientIP(t *testing.T) {
	_, h, _, sess := newQADefectFixture(t, "127.0.0.1/32")

	const realClient = "203.0.113.42"
	rec := qaDoReq(h, http.MethodPost, "/api/server-groups", sess, "127.0.0.1:51001", realClient, map[string]any{
		"name": "TrustedProxyAuditGroup",
	})
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("create server group status=%d body=%s", rec.Code, rec.Body.String())
	}

	qRec := qaDoReq(h, http.MethodGet, "/api/audit?limit=10", sess, "127.0.0.1:51002", realClient, nil)
	if qRec.Code != http.StatusOK {
		t.Fatalf("audit query status=%d body=%s", qRec.Code, qRec.Body.String())
	}
	var page auditdomain.AuditPage
	if err := json.Unmarshal(qRec.Body.Bytes(), &page); err != nil {
		t.Fatalf("unmarshal audit page: %v", err)
	}
	found := false
	for _, ev := range page.Entries {
		if strings.Contains(ev.Action, "/api/server-groups") {
			if ev.ClientIP != realClient {
				t.Fatalf("auditMutation recorded client_ip=%q, want %q", ev.ClientIP, realClient)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("expected audit entry for POST /api/server-groups, got %+v", page.Entries)
	}
}

func makeDockerMuxFrame(stream byte, payload string) []byte {
	b := make([]byte, 8+len(payload))
	b[0] = stream
	binary.BigEndian.PutUint32(b[4:8], uint32(len(payload)))
	copy(b[8:], payload)
	return b
}

func TestDEF06_DockerLogsWebSocketRedactsSecrets(t *testing.T) {
	frames := [][]byte{
		makeDockerMuxFrame(1, "INFO app boot OK port=8080\n"),
		makeDockerMuxFrame(1, "ENV DB_PASSWORD=super-secret-pw API_KEY=sk-live-secret-999\n"),
		makeDockerMuxFrame(2, "WARN Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig\n"),
		makeDockerMuxFrame(1, "INFO connecting postgres://admin:pg-pw-42@10.0.0.8:5432/app redis://:redis-pw-99@127.0.0.1:6379/0\n"),
		makeDockerMuxFrame(1, "INFO DSN=mysql://root:mysql-pw-77@10.0.0.9:3306/db\n"),
	}
	ctrl := &wave1CFakeControl{
		files: map[string][]byte{},
		dockerFn: func(req *agentv1.DockerRequest, stream agentv1.AgentControlService_DockerServer) error {
			if strings.HasSuffix(req.GetPath(), "/json") {
				return stream.Send(&agentv1.DockerResponse{
					Status:      200,
					ContentType: "application/json",
					Data:        []byte(`{"Config":{"Tty":false}}`),
				})
			}
			if err := stream.Send(&agentv1.DockerResponse{Status: 200}); err != nil {
				return err
			}
			for _, f := range frames {
				if err := stream.Send(&agentv1.DockerResponse{Data: f}); err != nil {
					return err
				}
			}
			return nil
		},
	}

	a, sess, srvID := newWave1CFixture(t, Config{}, ctrl)
	ts := httptest.NewServer(a.Handler())
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/servers/" + srvID + "/docker/containers/cid123/logs?tail=100"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{sessionCookie + "=" + sess}},
	})
	if err != nil {
		t.Fatalf("websocket.Dial: %v", err)
	}
	defer conn.CloseNow()

	var received strings.Builder
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			break
		}
		if typ == websocket.MessageBinary {
			received.Write(data)
		} else if typ == websocket.MessageText {
			break // final {"type":"end"}
		}
	}

	out := received.String()
	for _, leaked := range []string{
		"super-secret-pw",
		"sk-live-secret-999",
		"eyJhbGciOiJIUzI1NiJ9.secret.sig",
		"pg-pw-42",
		"redis-pw-99",
		"mysql-pw-77",
	} {
		if strings.Contains(out, leaked) {
			t.Fatalf("dockerLogs WebSocket leaked secret %q in output:\n%s", leaked, out)
		}
	}
	for _, want := range []string{
		"INFO app boot OK port=8080",
		"DB_PASSWORD=***REDACTED***",
		"API_KEY=***REDACTED***",
		"Authorization: Bearer ***REDACTED***",
		"postgres://admin:***REDACTED***@10.0.0.8:5432/app",
		"redis://:***REDACTED***@127.0.0.1:6379/0",
		"DSN=***REDACTED***",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dockerLogs WebSocket output missing %q:\n%s", want, out)
		}
	}
}
