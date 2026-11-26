package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"opshub/internal/agent/control"
	auditdomain "opshub/internal/modules/audit/domain"
	hostopsapp "opshub/internal/modules/hostops/app"
	hostopsdomain "opshub/internal/modules/hostops/domain"
	hostopsinfra "opshub/internal/modules/hostops/infra"
	platformdb "opshub/internal/platform/db"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
)

// fakeHostOpsExecutor routes Exec/ReadFile to scripted host responses and routes
// FileOp directly to a real *control.Service operating on an isolated temp dir.
type fakeHostOpsExecutor struct {
	mu           sync.Mutex
	ctrl         *control.Service
	recordedArgv [][]string
	sshdConfig   string
	ufwOutput    string
	onExec       func(argv []string) (*hostopsdomain.ExecOutput, error)
}

func (f *fakeHostOpsExecutor) Exec(_ context.Context, _ string, argv []string, _ []byte, _ uint32) (*hostopsdomain.ExecOutput, error) {
	f.mu.Lock()
	f.recordedArgv = append(f.recordedArgv, append([]string(nil), argv...))
	cb := f.onExec
	ufw := f.ufwOutput
	f.mu.Unlock()

	if cb != nil {
		if out, err := cb(argv); out != nil || err != nil {
			return out, err
		}
	}
	if len(argv) >= 2 && argv[0] == "ufw" && argv[1] == "status" {
		return &hostopsdomain.ExecOutput{Stdout: []byte(ufw), ExitCode: 0}, nil
	}
	return &hostopsdomain.ExecOutput{ExitCode: 0}, nil
}

func (f *fakeHostOpsExecutor) ReadFile(_ context.Context, _ string, path string, _ int64) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if path == "/etc/ssh/sshd_config" {
		return []byte(f.sshdConfig), nil
	}
	return nil, hostopsdomain.ErrNotFound
}

func (f *fakeHostOpsExecutor) FileOp(ctx context.Context, _ string, op string, req any, resp any, _ uint32) error {
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	var out any
	switch op {
	case "compress":
		var r control.CompressRequest
		_ = json.Unmarshal(raw, &r)
		out, err = f.ctrl.CompressFiles(ctx, r)
	case "extract":
		var r control.ExtractRequest
		_ = json.Unmarshal(raw, &r)
		out, err = f.ctrl.ExtractArchive(ctx, r)
	case "copy":
		var r control.CopyMoveRequest
		_ = json.Unmarshal(raw, &r)
		out, err = f.ctrl.CopyPath(ctx, r)
	case "move":
		var r control.CopyMoveRequest
		_ = json.Unmarshal(raw, &r)
		out, err = f.ctrl.MovePath(ctx, r)
	case "search":
		var r control.SearchRequest
		_ = json.Unmarshal(raw, &r)
		out, err = f.ctrl.SearchFiles(ctx, r)
	case "download_url":
		var r control.DownloadURLRequest
		_ = json.Unmarshal(raw, &r)
		out, err = f.ctrl.DownloadURL(ctx, r)
	case "trash":
		var r control.TrashFilesRequest
		_ = json.Unmarshal(raw, &r)
		out, err = f.ctrl.TrashFiles(ctx, r)
	case "restore_trash":
		var r control.RestoreTrashRequest
		_ = json.Unmarshal(raw, &r)
		out, err = f.ctrl.RestoreTrash(ctx, r)
	case "delete_trash":
		var r control.DeleteTrashRequest
		_ = json.Unmarshal(raw, &r)
		out, err = f.ctrl.DeleteTrash(ctx, r)
	default:
		return hostopsdomain.ErrInvalidInput
	}
	if err != nil {
		st, ok := status.FromError(err)
		if ok {
			switch st.Code() {
			case codes.InvalidArgument:
				return &hostopsdomain.ValidationError{Message: st.Message()}
			case codes.PermissionDenied:
				return fmt.Errorf("%w: %s", hostopsdomain.ErrForbidden, st.Message())
			case codes.NotFound:
				return fmt.Errorf("%w: %s", hostopsdomain.ErrNotFound, st.Message())
			case codes.AlreadyExists:
				return &hostopsdomain.ConflictError{Message: st.Message()}
			case codes.ResourceExhausted:
				return fmt.Errorf("%w: %s", hostopsdomain.ErrResourceExhausted, st.Message())
			}
		}
		return err
	}
	if resp != nil {
		b, _ := json.Marshal(out)
		return json.Unmarshal(b, resp)
	}
	return nil
}

type spyChangeGate struct {
	mu        sync.Mutex
	proposals []auditdomain.ChangeProposal
	decision  auditdomain.GateDecision
}

func (g *spyChangeGate) Evaluate(_ context.Context, p auditdomain.ChangeProposal) (auditdomain.GateDecision, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.proposals = append(g.proposals, p)
	if g.decision.Action != "" {
		return g.decision, nil
	}
	return auditdomain.GateDecision{Action: auditdomain.GateAllow}, nil
}

type spyAuditSink struct {
	mu     sync.Mutex
	events []auditdomain.AuditEvent
}

func (s *spyAuditSink) Start(_ context.Context, _ auditdomain.AuditEvent) (string, error) {
	return "", nil
}
func (s *spyAuditSink) Complete(_ context.Context, _ string, _ int, _ string) error { return nil }
func (s *spyAuditSink) Record(_ context.Context, ev auditdomain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
	return nil
}

type wave2HostOpsFixture struct {
	api      *API
	handler  http.Handler
	serverID string
	sess     string
	sess2    string
	exec     *fakeHostOpsExecutor
	gate     *spyChangeGate
	audit    *spyAuditSink
	workDir  string
}

func newWave2HostOpsFixture(t *testing.T) *wave2HostOpsFixture {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "wave2b.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	u1, err := st.CreateUser(ctx, "admin", "hash")
	if err != nil {
		t.Fatal(err)
	}
	sess1, err := st.CreateSession(ctx, u1.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	u2, err := st.CreateUser(ctx, "ops2", "hash")
	if err != nil {
		t.Fatal(err)
	}
	sess2, err := st.CreateSession(ctx, u2.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := registerTestHost(t, st, u1.ID, "node-hostops-1", []string{"mtls", "systemd", "firewall"})

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctrl := control.New(log)
	ctrl.SetTrashDir(filepath.Join(t.TempDir(), "trash"))

	fakeExec := &fakeHostOpsExecutor{
		ctrl:       ctrl,
		sshdConfig: "Port 22\n",
		ufwOutput: `Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
80/tcp                     ALLOW IN    Anywhere
`,
	}
	gate := &spyChangeGate{}
	aud := &spyAuditSink{}
	pdb := platformdb.Wrap(st.DB(), platformdb.DialectSQLite)
	repo := hostopsinfra.NewRepository(pdb)

	svc := hostopsapp.NewService(hostopsapp.Config{
		LockoutTokenSecret: []byte("wave2b-test-secret-key-32-bytes!"),
		LockoutTokenTTL:    2 * time.Minute,
		PanelPorts:         []uint32{8080},
		ChangeGate:         gate,
		AuditSink:          aud,
	}, fakeExec, repo, repo)

	h := hub.New(st, log)
	a := New(Config{PublicURL: "https://panel.example.com:8080", ChangeGate: gate}, st, h, nil, nil, nil, log)
	a.SetHostOpsService(svc)

	return &wave2HostOpsFixture{
		api:      a,
		handler:  a.Handler(),
		serverID: srv.ID,
		sess:     sess1,
		sess2:    sess2,
		exec:     fakeExec,
		gate:     gate,
		audit:    aud,
		workDir:  t.TempDir(),
	}
}

func doReq(handler http.Handler, method, urlPath, sess, body string) *httptest.ResponseRecorder {
	var rBody io.Reader
	if body != "" {
		rBody = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, urlPath, rBody)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestWave2BSystemdSecurityAndProcessesHTTP(t *testing.T) {
	f := newWave2HostOpsFixture(t)
	f.exec.onExec = func(argv []string) (*hostopsdomain.ExecOutput, error) {
		switch argv[0] {
		case "systemctl":
			if argv[1] == "list-units" {
				return &hostopsdomain.ExecOutput{Stdout: []byte("nginx.service loaded active running Nginx web server\nsshd.service loaded active running OpenSSH\n")}, nil
			}
			if argv[1] == "list-unit-files" {
				return &hostopsdomain.ExecOutput{Stdout: []byte("nginx.service enabled\nsshd.service enabled\n")}, nil
			}
			if argv[1] == "show" {
				return &hostopsdomain.ExecOutput{Stdout: []byte("Id=nginx.service\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=1234\n")}, nil
			}
			return &hostopsdomain.ExecOutput{ExitCode: 0}, nil
		case "journalctl":
			return &hostopsdomain.ExecOutput{Stdout: []byte("2026-11-25T10:00:00+0000 host nginx[1234]: started\n")}, nil
		case "ps":
			if len(argv) >= 3 && argv[1] == "-p" {
				if argv[2] == "422" {
					return &hostopsdomain.ExecOutput{Stdout: []byte("opshub-agent /usr/local/bin/opshub-agent run\n")}, nil
				}
				return &hostopsdomain.ExecOutput{Stdout: []byte("python3 /usr/bin/python3 app.py\n")}, nil
			}
			return &hostopsdomain.ExecOutput{Stdout: []byte("1 0 root 0.1 0.2 1000 Ss /sbin/init\n422 1 root 1.0 0.5 2000 Ssl /usr/local/bin/opshub-agent run\n900 1 app 5.0 1.0 4000 S /usr/bin/python3 app.py\n")}, nil
		case "ss":
			return &hostopsdomain.ExecOutput{Stdout: []byte("tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=1234,fd=6))\n")}, nil
		case "kill":
			return &hostopsdomain.ExecOutput{ExitCode: 0}, nil
		}
		return nil, nil
	}

	// 1. List services with filter
	rec := doReq(f.handler, http.MethodGet, "/api/servers/"+f.serverID+"/services?status=running&q=nginx", f.sess, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "nginx.service") || strings.Contains(rec.Body.String(), "sshd.service") {
		t.Fatalf("GET services unexpected: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Leading '-' flag injection rejected with 422 VALIDATION_ERROR!
	badRec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/services/--root=evil.service/restart", f.sess, "")
	if badRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for CLI flag injection unit name, got %d %s", badRec.Code, badRec.Body.String())
	}

	// 3. Protected units sshd.service and opshub-agent.service reject stop/disable with 403 FORBIDDEN!
	for _, u := range []string{"opshub-agent.service", "sshd.service", "ssh.service"} {
		for _, act := range []string{"stop", "disable"} {
			r := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/services/"+u+"/"+act, f.sess, "")
			if r.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for %s %s, got %d %s", act, u, r.Code, r.Body.String())
			}
		}
	}

	// 4. Valid systemctl restart passes `--` before unit name!
	okRec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/services/nginx.service/restart", f.sess, "")
	if okRec.Code != http.StatusOK {
		t.Fatalf("restart nginx.service failed: %d %s", okRec.Code, okRec.Body.String())
	}
	foundSeparator := false
	for _, argv := range f.exec.recordedArgv {
		if len(argv) == 4 && argv[0] == "systemctl" && argv[1] == "restart" && argv[2] == "--" && argv[3] == "nginx.service" {
			foundSeparator = true
		}
	}
	if !foundSeparator {
		t.Fatalf("expected systemctl restart -- nginx.service in argv, got %+v", f.exec.recordedArgv)
	}

	// 5. Journal logs pass `--` before unit argument and return bounded entries.
	logRec := doReq(f.handler, http.MethodGet, "/api/servers/"+f.serverID+"/services/nginx.service/logs?lines=50", f.sess, "")
	if logRec.Code != http.StatusOK || !strings.Contains(logRec.Body.String(), "started") {
		t.Fatalf("GET service logs failed: %d %s", logRec.Code, logRec.Body.String())
	}
	foundJournalSep := false
	for _, argv := range f.exec.recordedArgv {
		if len(argv) >= 2 && argv[0] == "journalctl" {
			for i := 0; i < len(argv)-1; i++ {
				if argv[i] == "--" && argv[i+1] == "_SYSTEMD_UNIT=nginx.service" {
					foundJournalSep = true
				}
			}
		}
	}
	if !foundJournalSep {
		t.Fatalf("expected `--` before unit arg in journalctl argv, got %+v", f.exec.recordedArgv)
	}

	// 6. Processes + ports + PID 1 & opshub-agent kill protection!
	procRec := doReq(f.handler, http.MethodGet, "/api/servers/"+f.serverID+"/processes?ports=true", f.sess, "")
	if procRec.Code != http.StatusOK || !strings.Contains(procRec.Body.String(), `"port":80`) {
		t.Fatalf("GET processes?ports=true failed: %d %s", procRec.Code, procRec.Body.String())
	}
	portsRec := doReq(f.handler, http.MethodGet, "/api/servers/"+f.serverID+"/ports", f.sess, "")
	if portsRec.Code != http.StatusOK || !strings.Contains(portsRec.Body.String(), `"process":"nginx"`) {
		t.Fatalf("GET ports failed: %d %s", portsRec.Code, portsRec.Body.String())
	}
	if r := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/processes/1/kill", f.sess, `{}`); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 killing PID 1, got %d %s", r.Code, r.Body.String())
	}
	if r := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/processes/422/kill", f.sess, `{}`); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 killing opshub-agent, got %d %s", r.Code, r.Body.String())
	}
	if r := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/processes/900/kill", f.sess, `{"signal":"TERM"}`); r.Code != http.StatusOK {
		t.Fatalf("expected 200 killing normal PID 900, got %d %s", r.Code, r.Body.String())
	}
}

func TestWave2BFirewallCASAndL2AntiLockoutFlow(t *testing.T) {
	f := newWave2HostOpsFixture(t)

	// 1. GET firewall status & ruleset_hash
	getRec := doReq(f.handler, http.MethodGet, "/api/servers/"+f.serverID+"/firewall", f.sess, "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET firewall failed: %d %s", getRec.Code, getRec.Body.String())
	}
	var fw hostopsdomain.FirewallStatus
	if err := json.Unmarshal(getRec.Body.Bytes(), &fw); err != nil {
		t.Fatal(err)
	}
	if fw.Backend != "ufw" || !fw.Enabled || fw.RulesetHash == "" || len(fw.Rules) != 2 {
		t.Fatalf("unexpected firewall status: %+v", fw)
	}
	var sshRuleID string
	for _, r := range fw.Rules {
		if r.PortSpec == "22" && r.ProtectsSSH {
			sshRuleID = r.ID
		}
	}
	if sshRuleID == "" {
		t.Fatalf("expected SSH rule to have protects_ssh=true: %+v", fw.Rules)
	}

	// 2. Stale expected_ruleset_hash -> 409 CONFLICT
	staleRec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/firewall/rules", f.sess,
		`{"action":"allow","protocol":"tcp","port_spec":"443","expected_ruleset_hash":"deadbeef"}`)
	if staleRec.Code != http.StatusConflict || !strings.Contains(staleRec.Body.String(), `"CONFLICT"`) {
		t.Fatalf("expected 409 CONFLICT for stale ruleset hash, got %d %s", staleRec.Code, staleRec.Body.String())
	}

	// 3. HARD RULE: One-step force_override_lockout_guard: true MUST BE REJECTED on add, delete, and toggle!
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/servers/" + f.serverID + "/firewall/rules", `{"action":"deny","protocol":"tcp","port_spec":"22","force_override_lockout_guard":true}`},
		{http.MethodDelete, "/api/servers/" + f.serverID + "/firewall/rules/" + sshRuleID, `{"force_override_lockout_guard":true}`},
		{http.MethodPost, "/api/servers/" + f.serverID + "/firewall/toggle", `{"enabled":true,"force_override_lockout_guard":true}`},
	} {
		r := doReq(f.handler, tc.method, tc.path, f.sess, tc.body)
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.Body.String(), "force_override_lockout_guard") {
			t.Fatalf("%s %s with force_override_lockout_guard: expected 422, got %d %s", tc.method, tc.path, r.Code, r.Body.String())
		}
	}

	// 4. L2 Two-Step Anti-Lockout Flow: Step 1 denying SSH port 22 returns 409 LOCKOUT_CONFIRM_REQUIRED + token!
	step1Body := fmt.Sprintf(`{"action":"deny","protocol":"tcp","port_spec":"22","expected_ruleset_hash":%q}`, fw.RulesetHash)
	step1Rec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/firewall/rules", f.sess, step1Body)
	if step1Rec.Code != http.StatusConflict {
		t.Fatalf("Step 1 expected 409 LOCKOUT_CONFIRM_REQUIRED, got %d %s", step1Rec.Code, step1Rec.Body.String())
	}
	var env struct {
		Error struct {
			Code    string         `json:"code"`
			Details map[string]any `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(step1Rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != "LOCKOUT_CONFIRM_REQUIRED" {
		t.Fatalf("expected code LOCKOUT_CONFIRM_REQUIRED, got %q", env.Error.Code)
	}
	confirmToken, _ := env.Error.Details["confirm_token"].(string)
	if !strings.HasPrefix(confirmToken, "l2_") {
		t.Fatalf("expected l2_ confirm_token, got %+v", env.Error.Details)
	}

	// Different actor cannot use admin's confirm_token!
	step2WrongActor := fmt.Sprintf(`{"action":"deny","protocol":"tcp","port_spec":"22","expected_ruleset_hash":%q,"confirm_token":%q}`, fw.RulesetHash, confirmToken)
	wrongActorRec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/firewall/rules", f.sess2, step2WrongActor)
	if wrongActorRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for wrong actor confirm_token, got %d %s", wrongActorRec.Code, wrongActorRec.Body.String())
	}

	// Step 2: Same actor re-submits with valid confirm_token + confirm_target -> passes ChangeGate, writes high-risk audit, succeeds!
	step2Body := fmt.Sprintf(`{"action":"deny","protocol":"tcp","port_spec":"22","expected_ruleset_hash":%q,"confirm_token":%q,"confirm_target":%q}`, fw.RulesetHash, confirmToken, f.serverID)
	step2Rec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/firewall/rules", f.sess, step2Body)
	if step2Rec.Code != http.StatusOK {
		t.Fatalf("Step 2 expected 200 OK, got %d %s", step2Rec.Code, step2Rec.Body.String())
	}

	// Verify ChangeGate was invoked with l2_lockout_override=true AND high-risk audit record was emitted!
	if len(f.gate.proposals) == 0 || f.gate.proposals[len(f.gate.proposals)-1].Metadata["l2_lockout_override"] != true {
		t.Fatalf("expected ChangeGate proposal with l2_lockout_override=true, got %+v", f.gate.proposals)
	}
	if len(f.audit.events) == 0 || f.audit.events[len(f.audit.events)-1].Metadata["risk"] != "high" {
		t.Fatalf("expected high-risk audit record, got %+v", f.audit.events)
	}

	// Replay of the same single-use confirm_token MUST fail with 422!
	replayRec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/firewall/rules", f.sess, step2Body)
	if replayRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on confirm_token replay, got %d %s", replayRec.Code, replayRec.Body.String())
	}

	// 5. Deleting the last SSH allow rule also triggers LOCKOUT_CONFIRM_REQUIRED (Step 1 -> Step 2)!
	delStep1 := doReq(f.handler, http.MethodDelete, "/api/servers/"+f.serverID+"/firewall/rules/"+sshRuleID+"?expected_ruleset_hash="+fw.RulesetHash, f.sess, "")
	if delStep1.Code != http.StatusConflict || !strings.Contains(delStep1.Body.String(), "LOCKOUT_CONFIRM_REQUIRED") {
		t.Fatalf("DELETE SSH rule Step 1 expected 409 LOCKOUT_CONFIRM_REQUIRED, got %d %s", delStep1.Code, delStep1.Body.String())
	}
}

func TestWave2BFileToolsSSRFAndRecycleBinLifecycleHTTP(t *testing.T) {
	f := newWave2HostOpsFixture(t)

	// Prepare test files in f.workDir
	sampleFile := filepath.Join(f.workDir, "config.yaml")
	if err := os.WriteFile(sampleFile, []byte("service: opshub\nport: 8080\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Compress -> Extract round-trip
	zipPath := filepath.Join(f.workDir, "backup.zip")
	compRec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/files/compress", f.sess,
		fmt.Sprintf(`{"source_paths":[%q],"destination_path":%q,"format":"zip"}`, sampleFile, zipPath))
	if compRec.Code != http.StatusOK {
		t.Fatalf("POST compress failed: %d %s", compRec.Code, compRec.Body.String())
	}

	extractDir := filepath.Join(f.workDir, "extracted")
	extRec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/files/extract", f.sess,
		fmt.Sprintf(`{"archive_path":%q,"destination_dir":%q,"max_entries":100}`, zipPath, extractDir))
	if extRec.Code != http.StatusOK {
		t.Fatalf("POST extract failed: %d %s", extRec.Code, extRec.Body.String())
	}

	// 2. Copy & Move + protected path block
	copiedPath := filepath.Join(f.workDir, "config-copy.yaml")
	if r := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/files/copy", f.sess,
		fmt.Sprintf(`{"from":%q,"to":%q}`, sampleFile, copiedPath)); r.Code != http.StatusOK {
		t.Fatalf("POST copy failed: %d %s", r.Code, r.Body.String())
	}
	if r := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/files/move", f.sess,
		fmt.Sprintf(`{"from":%q,"to":"/etc","overwrite":true}`, copiedPath)); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 moving over /etc, got %d %s", r.Code, r.Body.String())
	}

	// 3. Search
	searchRec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/files/search", f.sess,
		fmt.Sprintf(`{"root_dir":%q,"name_pattern":"*.yaml","content_query":"opshub","follow_symlinks":false}`, f.workDir))
	if searchRec.Code != http.StatusOK || !strings.Contains(searchRec.Body.String(), "config.yaml") {
		t.Fatalf("POST search failed: %d %s", searchRec.Code, searchRec.Body.String())
	}

	// 4. Download-URL SSRF blocks private/metadata/loopback IPs AND rejects allow_private_net:true!
	for _, url := range []string{"http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8080/", "http://10.0.0.1/secret"} {
		r := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/files/download-url", f.sess,
			fmt.Sprintf(`{"url":%q,"destination_path":%q}`, url, filepath.Join(f.workDir, "dl.bin")))
		if r.Code != http.StatusForbidden {
			t.Fatalf("download-url(%q) expected 403 SSRF block, got %d %s", url, r.Code, r.Body.String())
		}
	}
	bypassRec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/files/download-url", f.sess,
		fmt.Sprintf(`{"url":"http://127.0.0.1/x","destination_path":%q,"allow_private_net":true}`, filepath.Join(f.workDir, "dl.bin")))
	if bypassRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for allow_private_net:true, got %d %s", bypassRec.Code, bypassRec.Body.String())
	}

	// 5. Safe Recycle Bin full lifecycle: block /etc -> trash -> list -> restore -> trash -> empty!
	if r := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/files/trash", f.sess, `{"paths":["/etc"]}`); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 trashing /etc, got %d %s", r.Code, r.Body.String())
	}

	trashRec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/files/trash", f.sess,
		fmt.Sprintf(`{"paths":[%q],"ttl_days":30}`, copiedPath))
	if trashRec.Code != http.StatusOK {
		t.Fatalf("POST trash failed: %d %s", trashRec.Code, trashRec.Body.String())
	}
	var trashResp struct {
		Items []hostopsdomain.FileTrashRecord `json:"items"`
	}
	if err := json.Unmarshal(trashRec.Body.Bytes(), &trashResp); err != nil || len(trashResp.Items) != 1 {
		t.Fatalf("unexpected trash response: %s", trashRec.Body.String())
	}
	tid := trashResp.Items[0].ID

	// GET trash lists the item
	listTrashRec := doReq(f.handler, http.MethodGet, "/api/servers/"+f.serverID+"/files/trash", f.sess, "")
	if listTrashRec.Code != http.StatusOK || !strings.Contains(listTrashRec.Body.String(), tid) {
		t.Fatalf("GET trash failed: %d %s", listTrashRec.Code, listTrashRec.Body.String())
	}

	// Restore item
	restoreRec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/files/trash/"+tid+"/restore", f.sess, `{}`)
	if restoreRec.Code != http.StatusOK {
		t.Fatalf("POST restore failed: %d %s", restoreRec.Code, restoreRec.Body.String())
	}
	if _, err := os.Stat(copiedPath); err != nil {
		t.Fatalf("expected restored file at %s: %v", copiedPath, err)
	}

	// Trash again and empty recycle bin
	trashRec2 := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/files/trash", f.sess,
		fmt.Sprintf(`{"paths":[%q,%q]}`, copiedPath, sampleFile))
	if trashRec2.Code != http.StatusOK {
		t.Fatalf("POST trash 2 items failed: %d %s", trashRec2.Code, trashRec2.Body.String())
	}
	emptyRec := doReq(f.handler, http.MethodPost, "/api/servers/"+f.serverID+"/files/trash/empty", f.sess, `{}`)
	if emptyRec.Code != http.StatusOK || !strings.Contains(emptyRec.Body.String(), `"removed_count":2`) {
		t.Fatalf("POST empty trash failed: %d %s", emptyRec.Code, emptyRec.Body.String())
	}

	// List trash is now empty
	listAfterEmpty := doReq(f.handler, http.MethodGet, "/api/servers/"+f.serverID+"/files/trash", f.sess, "")
	if listAfterEmpty.Code != http.StatusOK || !strings.Contains(listAfterEmpty.Body.String(), `"items":[]`) {
		t.Fatalf("expected empty trash list, got %d %s", listAfterEmpty.Code, listAfterEmpty.Body.String())
	}
}
