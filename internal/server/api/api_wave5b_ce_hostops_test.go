package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	"golang.org/x/crypto/ssh"

	hostopsapp "opshub/internal/modules/hostops/app"
	hostopsdomain "opshub/internal/modules/hostops/domain"
	hostopsinfra "opshub/internal/modules/hostops/infra"
	identitydomain "opshub/internal/modules/identity/domain"
	nodedomain "opshub/internal/modules/node/domain"
	"opshub/internal/platform/extension"
	"opshub/internal/server/backup"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

type wave5bFakeNodeExec struct {
	mu           sync.Mutex
	files        map[string]map[string][]byte // hostID -> path -> content
	execLog      [][]string
	onExec       func(hostID string, req nodedomain.ExecRequest) (*nodedomain.ExecResult, error)
}

func newWave5bFakeNodeExec() *wave5bFakeNodeExec {
	return &wave5bFakeNodeExec{files: map[string]map[string][]byte{}}
}

func (f *wave5bFakeNodeExec) Exec(_ context.Context, hostID string, req nodedomain.ExecRequest) (*nodedomain.ExecResult, error) {
	f.mu.Lock()
	argv := append([]string{req.Command}, req.Args...)
	f.execLog = append(f.execLog, argv)
	cb := f.onExec
	f.mu.Unlock()
	if cb != nil {
		if res, err := cb(hostID, req); res != nil || err != nil {
			return res, err
		}
	}
	return &nodedomain.ExecResult{ExitCode: 0}, nil
}

func (f *wave5bFakeNodeExec) ReadFile(_ context.Context, hostID, p string, _ int64) ([]byte, *nodedomain.FileMeta, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if m, ok := f.files[hostID]; ok {
		if b, exists := m[p]; exists {
			return append([]byte(nil), b...), &nodedomain.FileMeta{Path: p, Size: int64(len(b))}, nil
		}
	}
	return nil, nil, nodedomain.ErrNotFound
}

func (f *wave5bFakeNodeExec) WriteFile(_ context.Context, hostID, p string, data []byte, mode uint32, _ bool) (*nodedomain.FileMeta, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.files[hostID] == nil {
		f.files[hostID] = map[string][]byte{}
	}
	f.files[hostID][p] = append([]byte(nil), data...)
	return &nodedomain.FileMeta{Path: p, Size: int64(len(data)), Mode: mode}, nil
}

func (f *wave5bFakeNodeExec) ListDir(context.Context, string, string) ([]nodedomain.FileMeta, error) {
	return nil, nil
}
func (f *wave5bFakeNodeExec) MakeDir(context.Context, string, string) error        { return nil }
func (f *wave5bFakeNodeExec) Rename(context.Context, string, string, string) error { return nil }
func (f *wave5bFakeNodeExec) Remove(context.Context, string, []string) error       { return nil }
func (f *wave5bFakeNodeExec) Chmod(context.Context, string, string, uint32) error  { return nil }

type wave5bFakeHostOpsExec struct {
	mu             sync.Mutex
	sshdConfig     string
	authorizedKeys string
	sshdTFail      bool
	fail2banBanned []string
	recordedArgv   [][]string
}

func (f *wave5bFakeHostOpsExec) Exec(_ context.Context, _ string, argv []string, stdin []byte, _ uint32) (*hostopsdomain.ExecOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordedArgv = append(f.recordedArgv, append([]string(nil), argv...))
	joined := strings.Join(argv, " ")

	switch {
	case strings.Contains(joined, "for m in apt-get"):
		return &hostopsdomain.ExecOutput{Stdout: []byte("apt-get\n"), ExitCode: 0}, nil
	case len(argv) >= 2 && argv[0] == "apt-get" && argv[1] == "-s":
		return &hostopsdomain.ExecOutput{
			Stdout: []byte("Inst openssl [3.0.13-1] (3.0.13-4 Ubuntu:24.04/noble-security [amd64])\nInst curl [8.5.0-1] (8.5.0-2 Ubuntu:24.04/noble-updates [amd64])\n"),
		}, nil
	case len(argv) >= 3 && argv[0] == "env" && argv[2] == "apt-get":
		return &hostopsdomain.ExecOutput{Stdout: []byte("Unpacking openssl...\nSetting up openssl...\n"), ExitCode: 0}, nil
	case strings.Contains(joined, "authorized_keys") && strings.Contains(joined, "printf"):
		return &hostopsdomain.ExecOutput{Stdout: []byte("/root/.ssh/authorized_keys"), ExitCode: 0}, nil
	case len(argv) >= 2 && argv[0] == "cat" && argv[1] == "/root/.ssh/authorized_keys":
		return &hostopsdomain.ExecOutput{Stdout: []byte(f.authorizedKeys), ExitCode: 0}, nil
	case strings.Contains(joined, "journalctl -u sshd"):
		return &hostopsdomain.ExecOutput{
			Stdout: []byte("2026-11-26T00:10:00+0800 node sshd[99]: Accepted publickey for root from 203.0.113.5 port 50000 ssh2\n"),
			ExitCode: 0,
		}, nil
	case len(argv) >= 3 && argv[0] == "sh" && strings.Contains(argv[2], "umask 077 && cat"):
		return &hostopsdomain.ExecOutput{ExitCode: 0}, nil
	case len(argv) >= 3 && argv[0] == "sshd" && argv[1] == "-t":
		if f.sshdTFail {
			return &hostopsdomain.ExecOutput{Stderr: []byte("/tmp/staged line 9: Bad configuration option: InvalidDirective\n"), ExitCode: 255}, nil
		}
		return &hostopsdomain.ExecOutput{ExitCode: 0}, nil
	case len(argv) >= 3 && argv[0] == "sh" && strings.Contains(argv[2], "mv -f \"$1\" /etc/ssh/sshd_config"):
		return &hostopsdomain.ExecOutput{ExitCode: 0}, nil
	case len(argv) >= 3 && argv[0] == "sh" && strings.Contains(argv[2], "tmp=\"${1}.opshub.tmp"):
		f.authorizedKeys = string(stdin)
		return &hostopsdomain.ExecOutput{ExitCode: 0}, nil
	case strings.Contains(joined, "command -v fail2ban-client"):
		return &hostopsdomain.ExecOutput{Stdout: []byte("/usr/bin/fail2ban-client\n"), ExitCode: 0}, nil
	case len(argv) == 2 && argv[0] == "fail2ban-client" && argv[1] == "status":
		return &hostopsdomain.ExecOutput{Stdout: []byte("Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n"), ExitCode: 0}, nil
	case len(argv) == 3 && argv[0] == "fail2ban-client" && argv[1] == "status" && argv[2] == "sshd":
		return &hostopsdomain.ExecOutput{
			Stdout: []byte("Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t1\n|  |- Total failed:\t4\n`- Actions\n   |- Currently banned:\t" +
				string(rune('0'+len(f.fail2banBanned))) + "\n   |- Total banned:\t2\n   `- Banned IP list:\t" + strings.Join(f.fail2banBanned, " ") + "\n"),
			ExitCode: 0,
		}, nil
	case len(argv) == 4 && argv[0] == "fail2ban-client" && argv[1] == "get":
		switch argv[3] {
		case "maxretry":
			return &hostopsdomain.ExecOutput{Stdout: []byte("5\n")}, nil
		case "bantime":
			return &hostopsdomain.ExecOutput{Stdout: []byte("600\n")}, nil
		case "findtime":
			return &hostopsdomain.ExecOutput{Stdout: []byte("600\n")}, nil
		case "ignoreip":
			return &hostopsdomain.ExecOutput{Stdout: []byte("These IP addresses/networks are ignored:\n`- 127.0.0.1/8\n")}, nil
		}
	case len(argv) == 5 && argv[0] == "fail2ban-client" && argv[1] == "set" && argv[3] == "banip":
		f.fail2banBanned = append(f.fail2banBanned, argv[4])
		return &hostopsdomain.ExecOutput{Stdout: []byte("1\n")}, nil
	case len(argv) == 5 && argv[0] == "fail2ban-client" && argv[1] == "set" && argv[3] == "unbanip":
		var kept []string
		for _, ip := range f.fail2banBanned {
			if ip != argv[4] {
				kept = append(kept, ip)
			}
		}
		f.fail2banBanned = kept
		return &hostopsdomain.ExecOutput{Stdout: []byte("1\n")}, nil
	}
	return &hostopsdomain.ExecOutput{ExitCode: 0}, nil
}

func (f *wave5bFakeHostOpsExec) ReadFile(_ context.Context, _, p string, _ int64) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch p {
	case "/etc/ssh/sshd_config":
		return []byte(f.sshdConfig), nil
	case "/root/.ssh/authorized_keys":
		return []byte(f.authorizedKeys), nil
	default:
		return nil, hostopsdomain.ErrNotFound
	}
}

func (f *wave5bFakeHostOpsExec) FileOp(context.Context, string, string, any, any, uint32) error {
	return nil
}

func wave5bTestFixture(t *testing.T) (*API, http.Handler, *http.Cookie, *store.Server, *wave5bFakeHostOpsExec, *wave5bFakeNodeExec, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "wave5b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	box, err := secret.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.SetSecretBox(box)

	agentDir := filepath.Join(dir, "agents")
	_ = os.MkdirAll(agentDir, 0o755)
	_ = os.WriteFile(filepath.Join(agentDir, "opshub-agent-linux-amd64"), []byte("fake-agent-binary-v2"), 0o755)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	issuer, _ := web.NewACMEWithStore(web.LetsEncrypt, "", dir, st, box)
	wm := web.NewManager(st, h, issuer, log)
	bk := backup.NewManager(st, h, box, log)

	ctx := context.Background()
	owner, err := st.CreateUser(ctx, "owner", "hash")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := st.CreateSession(ctx, owner.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	enroll, _, err := st.CreateEnrollToken(ctx, owner.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv, _, err := st.RegisterServer(ctx, enroll, store.HostInfo{
		Hostname:     "prod-web-01",
		OS:           "linux",
		Arch:         "amd64",
		Platform:     "ubuntu",
		AgentVersion: "1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	nodeExec := newWave5bFakeNodeExec()
	a := New(Config{
		AgentDir:     agentDir,
		NodeExecutor: nodeExec,
	}, st, h, wm, bk, box, log)

	hostExec := &wave5bFakeHostOpsExec{
		sshdConfig:     "Port 22\nPermitRootLogin prohibit-password\nPasswordAuthentication yes\nPubkeyAuthentication yes\nMaxAuthTries 6\n",
		fail2banBanned: []string{"198.51.100.77"},
	}
	repo := hostopsinfra.NewRepository(st.PlatformDB())
	svc := hostopsapp.NewService(hostopsapp.Config{}, hostExec, repo, repo)
	a.SetHostOpsService(svc)

	return a, a.Handler(), &http.Cookie{Name: sessionCookie, Value: tok}, srv, hostExec, nodeExec, dir
}

func TestWave5B_MultiDiskMetricsAPI(t *testing.T) {
	a, handler, cookie, srv, _, _, _ := wave5bTestFixture(t)
	now := time.Now().UTC().Truncate(time.Minute)
	if err := a.store.InsertDiskMetrics(context.Background(), srv.ID, []store.DiskMetricPoint{
		{
			OrgID: "default", ServerID: srv.ID, TS: now.Unix(),
			MountPoint: "/", Device: "/dev/vda1", FSType: "ext4",
			TotalBytes: 50 << 30, UsedBytes: 12 << 30,
			InodesTotal: 3000000, InodesUsed: 150000,
			ReadBytesRate: 10240, WriteBytesRate: 20480, ReadIOPS: 12.5, WriteIOPS: 25.0,
		},
		{
			OrgID: "default", ServerID: srv.ID, TS: now.Unix(),
			MountPoint: "/data", Device: "/dev/vdb1", FSType: "xfs",
			TotalBytes: 500 << 30, UsedBytes: 120 << 30,
			InodesTotal: 9000000, InodesUsed: 300000,
			ReadBytesRate: 512000, WriteBytesRate: 1024000, ReadIOPS: 150, WriteIOPS: 300,
		},
	}); err != nil {
		t.Fatalf("InsertDiskMetrics: %v", err)
	}

	rec := doAuthedJSON(t, handler, cookie, http.MethodGet, "/api/servers/"+srv.ID+"/disks?range=1h", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /disks status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Mounts  []hub.DiskMount         `json:"mounts"`
		History []store.DiskMetricPoint `json:"history"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Mounts) != 2 || len(resp.History) != 2 {
		t.Fatalf("expected 2 mounts & 2 history points, got mounts=%d history=%d", len(resp.Mounts), len(resp.History))
	}
	if resp.Mounts[1].MountPoint != "/data" || resp.Mounts[1].WriteIOPS != 300 {
		t.Fatalf("unexpected /data mount: %+v", resp.Mounts[1])
	}
}

func TestWave5B_PackagesUpdateAndUpgradeNDJSON(t *testing.T) {
	_, handler, cookie, srv, _, _, _ := wave5bTestFixture(t)

	rec := doAuthedJSON(t, handler, cookie, http.MethodGet, "/api/servers/"+srv.ID+"/packages/updates", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET packages/updates status=%d body=%s", rec.Code, rec.Body.String())
	}
	var upd hostopsdomain.PackageUpdatesResult
	if err := json.Unmarshal(rec.Body.Bytes(), &upd); err != nil {
		t.Fatal(err)
	}
	if upd.Manager != "apt" || upd.TotalCount != 2 || upd.SecurityCount != 1 {
		t.Fatalf("unexpected package updates: %+v", upd)
	}

	// Malicious package name must be rejected with 422 VALIDATION_ERROR.
	bad := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srv.ID+"/packages/upgrade", `{"packages":["openssl; id"]}`)
	if bad.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for malicious package name, got %d body=%s", bad.Code, bad.Body.String())
	}

	// Valid security-only upgrade streams NDJSON events.
	okRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srv.ID+"/packages/upgrade", `{"security_only":true}`)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 NDJSON upgrade, got %d body=%s", okRec.Code, okRec.Body.String())
	}
	if !strings.Contains(okRec.Header().Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("expected application/x-ndjson, got %q", okRec.Header().Get("Content-Type"))
	}
	if !strings.Contains(okRec.Body.String(), `"type":"done"`) {
		t.Fatalf("expected done NDJSON frame, got %s", okRec.Body.String())
	}
}

func TestWave5B_SSHHardeningRedLines(t *testing.T) {
	_, handler, cookie, srv, hostExec, _, _ := wave5bTestFixture(t)

	// 1. GET ssh-hardening returns config + logins.
	getRec := doAuthedJSON(t, handler, cookie, http.MethodGet, "/api/servers/"+srv.ID+"/ssh-hardening", "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET ssh-hardening status=%d body=%s", getRec.Code, getRec.Body.String())
	}

	// 2. HARD QA RED LINE 1: Reject disabling password_authentication with 0 authorized keys -> 422 VALIDATION_ERROR!
	noKeyRec := doAuthedJSON(t, handler, cookie, http.MethodPut, "/api/servers/"+srv.ID+"/ssh-hardening", `{"password_authentication":false}`)
	if noKeyRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("HARD RED LINE 1 FAILED: expected 422 when disabling password auth with 0 keys, got %d body=%s", noKeyRec.Code, noKeyRec.Body.String())
	}
	if !strings.Contains(noKeyRec.Body.String(), `"VALIDATION_ERROR"`) {
		t.Fatalf("expected VALIDATION_ERROR code, got %s", noKeyRec.Body.String())
	}

	// 3. Reject invalid SSH public key on POST /keys.
	badKeyRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srv.ID+"/ssh-hardening/keys", `{"public_key":"not-a-valid-key"}`)
	if badKeyRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for invalid SSH public key, got %d", badKeyRec.Code)
	}

	// 4. Add a valid Ed25519 SSH public key.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	pubStr := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " ops@admin"
	addKeyBody, _ := json.Marshal(map[string]string{"public_key": pubStr})
	addKeyRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srv.ID+"/ssh-hardening/keys", string(addKeyBody))
	if addKeyRec.Code != http.StatusCreated {
		t.Fatalf("POST ssh key status=%d body=%s", addKeyRec.Code, addKeyRec.Body.String())
	}
	var addKeyResp struct {
		Key hostopsdomain.SSHAuthorizedKey `json:"key"`
	}
	_ = json.Unmarshal(addKeyRec.Body.Bytes(), &addKeyResp)

	// 5. HARD QA RED LINE 2: If `sshd -t -f <staged>` fails, abort with 422 VALIDATION_ERROR and NEVER touch live /etc/ssh/sshd_config!
	hostExec.mu.Lock()
	hostExec.sshdTFail = true
	hostExec.recordedArgv = nil
	hostExec.mu.Unlock()
	syntaxFailRec := doAuthedJSON(t, handler, cookie, http.MethodPut, "/api/servers/"+srv.ID+"/ssh-hardening", `{"password_authentication":false,"extra_directives":"InvalidDirective foo"}`)
	if syntaxFailRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("HARD RED LINE 2 FAILED: expected 422 when sshd -t fails, got %d body=%s", syntaxFailRec.Code, syntaxFailRec.Body.String())
	}
	hostExec.mu.Lock()
	for _, argv := range hostExec.recordedArgv {
		if strings.Contains(strings.Join(argv, " "), "mv -f") && strings.Contains(strings.Join(argv, " "), "/etc/ssh/sshd_config") {
			t.Fatalf("HARD RED LINE 2 VIOLATION: attempted to replace live /etc/ssh/sshd_config despite sshd -t failure!")
		}
	}
	hostExec.sshdTFail = false
	hostExec.mu.Unlock()

	// 6. Now with valid key + sshd -t passing, disabling password auth + changing port succeeds!
	applyRec := doAuthedJSON(t, handler, cookie, http.MethodPut, "/api/servers/"+srv.ID+"/ssh-hardening", `{"port":2222,"password_authentication":false}`)
	if applyRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid SSH hardening update, got %d body=%s", applyRec.Code, applyRec.Body.String())
	}
	if !strings.Contains(applyRec.Body.String(), `"port_changed":true`) {
		t.Fatalf("expected port_changed=true in response: %s", applyRec.Body.String())
	}

	// 7. Removing the last key while password_authentication=false MUST be blocked with 422!
	hostExec.mu.Lock()
	hostExec.sshdConfig = "Port 2222\nPasswordAuthentication no\nPubkeyAuthentication yes\n"
	hostExec.mu.Unlock()
	delLastRec := doAuthedJSON(t, handler, cookie, http.MethodDelete, "/api/servers/"+srv.ID+"/ssh-hardening/keys/"+addKeyResp.Key.ID, "")
	if delLastRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 blocking removal of last key when password auth disabled, got %d body=%s", delLastRec.Code, delLastRec.Body.String())
	}
}

func TestWave5B_Fail2banLifecycle(t *testing.T) {
	_, handler, cookie, srv, _, _, _ := wave5bTestFixture(t)

	rec := doAuthedJSON(t, handler, cookie, http.MethodGet, "/api/servers/"+srv.ID+"/fail2ban", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "198.51.100.77") {
		t.Fatalf("GET fail2ban status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Invalid IP rejected with 422.
	badIP := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srv.ID+"/fail2ban/ban", `{"jail":"sshd","ip":"not-an-ip"}`)
	if badIP.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for invalid IP, got %d", badIP.Code)
	}

	// Valid ban & unban.
	banRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srv.ID+"/fail2ban/ban", `{"jail":"sshd","ip":"203.0.113.88"}`)
	if banRec.Code != http.StatusOK {
		t.Fatalf("ban failed: %d %s", banRec.Code, banRec.Body.String())
	}
	unbanRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srv.ID+"/fail2ban/unban", `{"jail":"sshd","ip":"203.0.113.88"}`)
	if unbanRec.Code != http.StatusOK {
		t.Fatalf("unban failed: %d %s", unbanRec.Code, unbanRec.Body.String())
	}

	// Update jail policy with bounds validation.
	badBounds := doAuthedJSON(t, handler, cookie, http.MethodPut, "/api/servers/"+srv.ID+"/fail2ban/jails/sshd", `{"maxretry":0,"bantime":600,"findtime":600}`)
	if badBounds.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for maxretry=0, got %d", badBounds.Code)
	}
	updRec := doAuthedJSON(t, handler, cookie, http.MethodPut, "/api/servers/"+srv.ID+"/fail2ban/jails/sshd", `{"maxretry":3,"bantime":3600,"findtime":600,"ignore_ips":["10.0.0.0/8"]}`)
	if updRec.Code != http.StatusOK {
		t.Fatalf("update fail2ban jail failed: %d %s", updRec.Code, updRec.Body.String())
	}
}

func TestWave5B_AgentVersionsUpgradeBatchAndUninstallL2(t *testing.T) {
	_, handler, cookie, srv, _, nodeExec, _ := wave5bTestFixture(t)
	origPoll, origWait := agentUpgradePollInterval, agentUpgradeWaitTimeout
	agentUpgradePollInterval = 5 * time.Millisecond
	agentUpgradeWaitTimeout = 2 * time.Second
	t.Cleanup(func() {
		agentUpgradePollInterval = origPoll
		agentUpgradeWaitTimeout = origWait
	})

	// Simulate detached upgrade runner writing its atomic status file on completion.
	nodeExec.onExec = func(hostID string, req nodedomain.ExecRequest) (*nodedomain.ExecResult, error) {
		if statusFile := req.Env["OPSHUB_UPGRADE_STATUS_FILE"]; statusFile != "" {
			nodeExec.mu.Lock()
			if nodeExec.files[hostID] == nil {
				nodeExec.files[hostID] = map[string][]byte{}
			}
			nodeExec.files[hostID][statusFile] = []byte("0\n{\"status\":\"upgraded\"}\n")
			nodeExec.mu.Unlock()
		}
		return &nodedomain.ExecResult{ExitCode: 0}, nil
	}

	verRec := doAuthedJSON(t, handler, cookie, http.MethodGet, "/api/agents/versions", "")
	if verRec.Code != http.StatusOK || !strings.Contains(verRec.Body.String(), srv.ID) {
		t.Fatalf("GET /api/agents/versions status=%d body=%s", verRec.Code, verRec.Body.String())
	}

	diagRec := doAuthedJSON(t, handler, cookie, http.MethodGet, "/api/servers/"+srv.ID+"/agent/diagnose", "")
	if diagRec.Code != http.StatusOK || !strings.Contains(diagRec.Body.String(), `"exec_probe_ok":true`) {
		t.Fatalf("GET agent/diagnose status=%d body=%s", diagRec.Code, diagRec.Body.String())
	}

	// Single upgrade + batch upgrade pass SHA-256 to detached opshub-agent upgrade.
	upgRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srv.ID+"/agent/upgrade", `{}`)
	if upgRec.Code != http.StatusOK || !strings.Contains(upgRec.Body.String(), `"status":"upgraded"`) {
		t.Fatalf("POST agent/upgrade status=%d body=%s", upgRec.Code, upgRec.Body.String())
	}
	batchRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/agents/upgrade/batch", `{"server_ids":["`+srv.ID+`"]}`)
	if batchRec.Code != http.StatusOK || !strings.Contains(batchRec.Body.String(), `"succeeded":1`) {
		t.Fatalf("POST agents/upgrade/batch status=%d body=%s", batchRec.Code, batchRec.Body.String())
	}
	nodeExec.mu.Lock()
	foundUpgradeCmd := false
	for _, argv := range nodeExec.execLog {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "opshub-agent") && strings.Contains(joined, "upgrade --url") && strings.Contains(joined, "systemd-run") {
			foundUpgradeCmd = true
			break
		}
	}
	nodeExec.mu.Unlock()
	if !foundUpgradeCmd {
		t.Fatal("expected detached opshub-agent upgrade command to be dispatched")
	}

	// Uninstall requires L2 confirm_target matching server name or ID.
	badUninst := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srv.ID+"/agent/uninstall", `{"confirm_target":"wrong-host"}`)
	if badUninst.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on mismatched confirm_target, got %d", badUninst.Code)
	}
	okUninst := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srv.ID+"/agent/uninstall", `{"confirm_target":"prod-web-01"}`)
	if okUninst.Code != http.StatusOK {
		t.Fatalf("expected 200 on matching confirm_target, got %d body=%s", okUninst.Code, okUninst.Body.String())
	}
}

func TestCEBatch2_DetachedAgentUpgradeReconnectAndFailureOutcomes(t *testing.T) {
	_, handler, cookie, srv, _, nodeExec, _ := wave5bTestFixture(t)
	origPoll, origWait := agentUpgradePollInterval, agentUpgradeWaitTimeout
	agentUpgradePollInterval = 10 * time.Millisecond
	agentUpgradeWaitTimeout = 2 * time.Second
	t.Cleanup(func() {
		agentUpgradePollInterval = origPoll
		agentUpgradeWaitTimeout = origWait
	})

	// 1. Agent disconnects briefly while restarting, then reconnects and exposes status=0 -> 200 upgraded.
	nodeExec.onExec = func(hostID string, req nodedomain.ExecRequest) (*nodedomain.ExecResult, error) {
		if statusFile := req.Env["OPSHUB_UPGRADE_STATUS_FILE"]; statusFile != "" {
			go func(sf string) {
				time.Sleep(45 * time.Millisecond)
				nodeExec.mu.Lock()
				if nodeExec.files[hostID] == nil {
					nodeExec.files[hostID] = map[string][]byte{}
				}
				nodeExec.files[hostID][sf] = []byte("0\n{\"status\":\"upgraded\",\"rolled_back\":false}\n")
				nodeExec.mu.Unlock()
			}(statusFile)
		}
		return &nodedomain.ExecResult{ExitCode: 0}, nil
	}
	okRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srv.ID+"/agent/upgrade", `{}`)
	if okRec.Code != http.StatusOK || !strings.Contains(okRec.Body.String(), `"status":"upgraded"`) {
		t.Fatalf("CE-BUG-16 regression: expected 200 upgraded after async reconnect, got %d body=%s", okRec.Code, okRec.Body.String())
	}

	// 2. Bad SHA-256 abort or 30s Watchdog rollback exits non-zero in status file -> 502 rolled_back_or_failed.
	nodeExec.onExec = func(hostID string, req nodedomain.ExecRequest) (*nodedomain.ExecResult, error) {
		if statusFile := req.Env["OPSHUB_UPGRADE_STATUS_FILE"]; statusFile != "" {
			nodeExec.mu.Lock()
			if nodeExec.files[hostID] == nil {
				nodeExec.files[hostID] = map[string][]byte{}
			}
			nodeExec.files[hostID][statusFile] = []byte("1\n{\"status\":\"rolled_back\",\"rolled_back\":true,\"failure_reason\":\"sha256 mismatch\"}\n")
			nodeExec.mu.Unlock()
		}
		return &nodedomain.ExecResult{ExitCode: 0}, nil
	}
	failRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srv.ID+"/agent/upgrade", `{}`)
	if failRec.Code != http.StatusBadGateway || !strings.Contains(failRec.Body.String(), `"status":"rolled_back_or_failed"`) {
		t.Fatalf("expected 502 rolled_back_or_failed on non-zero upgrade exit, got %d body=%s", failRec.Code, failRec.Body.String())
	}
}

func TestWave5B_AgentlessSSHCountsTowardCE3HostQuota(t *testing.T) {
	a, handler, cookie, _, _, _, _ := wave5bTestFixture(t)
	// Fixture already registered 1 agent host (prod-web-01).
	// Register 2 Agentless SSH hosts -> total = 3 (CE quota limit).
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	pin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	makeSSH := func(name, host string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{
			"name":            name,
			"host":            host,
			"port":            22,
			"username":        "ops",
			"auth_type":       "password",
			"host_public_key": pin,
			"credential":      "secret-pw-123",
			"ack":             "save-ssh-connection-v1",
		})
		return doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/ssh-servers", string(body))
	}

	if rec := makeSSH("ssh-host-2", "10.0.0.2"); rec.Code != http.StatusOK {
		t.Fatalf("2nd host (SSH) failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := makeSSH("ssh-host-3", "10.0.0.3"); rec.Code != http.StatusOK {
		t.Fatalf("3rd host (SSH) failed: %d %s", rec.Code, rec.Body.String())
	}

	// HARD QA RED LINE 2: 4th host via Agentless SSH MUST be rejected with 403 QUOTA_EXCEEDED!
	rec4 := makeSSH("ssh-host-4", "10.0.0.4")
	if rec4.Code != http.StatusForbidden {
		t.Fatalf("HARD RED LINE FAILED: expected 403 QUOTA_EXCEEDED for 4th host via SSH, got %d body=%s", rec4.Code, rec4.Body.String())
	}
	if !strings.Contains(rec4.Body.String(), `"QUOTA_EXCEEDED"`) {
		t.Fatalf("expected QUOTA_EXCEEDED code in body, got %s", rec4.Body.String())
	}
	// Confirm total servers in DB remained 3.
	n, _ := a.store.CountServers(context.Background())
	if n != 3 {
		t.Fatalf("expected server count to stay at 3, got %d", n)
	}
}

func TestWave5B_CrossHostFileDistributeAndTerminalSnippetsCRUD(t *testing.T) {
	a, handler, cookie, srv1, _, nodeExec, _ := wave5bTestFixture(t)
	// Add a 2nd server for parallel fan-out.
	ctx := context.Background()
	u, _ := a.store.UserByUsername(ctx, "owner")
	tok2, _, _ := a.store.CreateEnrollToken(ctx, u.ID, time.Hour)
	srv2, _, _ := a.store.RegisterServer(ctx, tok2, store.HostInfo{Hostname: "prod-web-02"})

	// Protected path MUST be rejected with 403 FORBIDDEN.
	protRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/files/distribute",
		`{"target_server_ids":["`+srv1.ID+`"],"destination_path":"/etc/shadow","content":"evil"}`)
	if protRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for protected path /etc/shadow, got %d body=%s", protRec.Code, protRec.Body.String())
	}

	// Distribute file to both hosts and verify SHA-256 on both targets.
	payload := "worker_processes auto;\n"
	sum := sha256.Sum256([]byte(payload))
	wantSHA := hex.EncodeToString(sum[:])

	distRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/files/distribute",
		`{"target_server_ids":["`+srv1.ID+`","`+srv2.ID+`"],"destination_path":"/etc/nginx/conf.d/app.conf","content":"worker_processes auto;\n","mode":"0644"}`)
	if distRec.Code != http.StatusOK {
		t.Fatalf("POST /api/files/distribute status=%d body=%s", distRec.Code, distRec.Body.String())
	}
	var distResp struct {
		ExpectedSHA256 string `json:"expected_sha256"`
		Succeeded      int    `json:"succeeded"`
		Failed         int    `json:"failed"`
		AllVerified    bool   `json:"all_verified"`
	}
	if err := json.Unmarshal(distRec.Body.Bytes(), &distResp); err != nil {
		t.Fatal(err)
	}
	if !distResp.AllVerified || distResp.Succeeded != 2 || distResp.Failed != 0 || distResp.ExpectedSHA256 != wantSHA {
		t.Fatalf("unexpected distribute response: %+v", distResp)
	}
	if !bytes.Equal(nodeExec.files[srv2.ID]["/etc/nginx/conf.d/app.conf"], []byte(payload)) {
		t.Fatal("payload not written to second target host")
	}

	// Terminal Snippets CRUD (including built-in seeded snippets).
	listRec := doAuthedJSON(t, handler, cookie, http.MethodGet, "/api/terminal/snippets", "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET snippets status=%d", listRec.Code)
	}
	var listResp struct {
		Snippets []store.TerminalSnippet `json:"snippets"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listResp)
	if len(listResp.Snippets) < 5 {
		t.Fatalf("expected seeded built-in terminal snippets, got %d", len(listResp.Snippets))
	}

	createRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/terminal/snippets",
		`{"name":"Tail Nginx Error","category":"web","command":"tail -n 100 /var/log/nginx/error.log","description":"Inspect recent nginx errors"}`)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST snippet status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	var created store.TerminalSnippet
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	if created.ID == "" {
		t.Fatal("expected created snippet ID")
	}

	patchRec := doAuthedJSON(t, handler, cookie, http.MethodPatch, "/api/terminal/snippets/"+created.ID,
		`{"name":"Tail Nginx Error (200 lines)","command":"tail -n 200 /var/log/nginx/error.log"}`)
	if patchRec.Code != http.StatusOK || !strings.Contains(patchRec.Body.String(), "200 lines") {
		t.Fatalf("PATCH snippet status=%d body=%s", patchRec.Code, patchRec.Body.String())
	}

	delRec := doAuthedJSON(t, handler, cookie, http.MethodDelete, "/api/terminal/snippets/"+created.ID, "")
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE snippet status=%d body=%s", delRec.Code, delRec.Body.String())
	}
}

func TestWave5B_RBACViewerDeniedOnAllMutatingRoutes(t *testing.T) {
	_, handler, ownerCookie, srv, _, _, _ := wave5bTestFixture(t)

	// Create viewer account & log in.
	cr := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/users",
		`{"username":"viewer-w5b","password":"ViewerPass123!","role":"viewer"}`)
	if cr.Code != http.StatusCreated {
		t.Fatalf("create viewer status=%d body=%s", cr.Code, cr.Body.String())
	}
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"viewer-w5b","password":"ViewerPass123!"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	var viewerCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == sessionCookie {
			viewerCookie = c
		}
	}
	if viewerCookie == nil {
		t.Fatal("viewer login did not set session cookie")
	}

	mutating := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/servers/" + srv.ID + "/packages/upgrade", `{"security_only":true}`},
		{http.MethodPut, "/api/servers/" + srv.ID + "/ssh-hardening", `{"port":2222}`},
		{http.MethodPost, "/api/servers/" + srv.ID + "/ssh-hardening/keys", `{"public_key":"ssh-ed25519 AAAA"}`},
		{http.MethodDelete, "/api/servers/" + srv.ID + "/ssh-hardening/keys/abc", ``},
		{http.MethodPut, "/api/servers/" + srv.ID + "/fail2ban/jails/sshd", `{"maxretry":3,"bantime":600,"findtime":600}`},
		{http.MethodPost, "/api/servers/" + srv.ID + "/fail2ban/ban", `{"jail":"sshd","ip":"203.0.113.1"}`},
		{http.MethodPost, "/api/servers/" + srv.ID + "/fail2ban/unban", `{"jail":"sshd","ip":"203.0.113.1"}`},
		{http.MethodPost, "/api/servers/" + srv.ID + "/agent/upgrade", `{}`},
		{http.MethodPost, "/api/agents/upgrade/batch", `{"server_ids":["` + srv.ID + `"]}`},
		{http.MethodPost, "/api/servers/" + srv.ID + "/agent/uninstall", `{"confirm_target":"prod-web-01"}`},
		{http.MethodPost, "/api/files/distribute", `{"target_server_ids":["` + srv.ID + `"],"destination_path":"/tmp/x","content":"a"}`},
		{http.MethodPost, "/api/terminal/snippets", `{"name":"x","command":"id"}`},
		{http.MethodPatch, "/api/terminal/snippets/snip_builtin_ports", `{"name":"x"}`},
		{http.MethodDelete, "/api/terminal/snippets/snip_builtin_ports", ``},
	}
	for _, tc := range mutating {
		rec := doAuthedJSON(t, handler, viewerCookie, tc.method, tc.path, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Errorf("RBAC leak: viewer allowed %s %s -> status %d (body=%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

type scopedHostAuthorizer struct {
	*identitydomain.CEAuthorizer
	deniedGroupID string
}

func (s scopedHostAuthorizer) Authorize(ctx context.Context, actor identitydomain.Actor, perm identitydomain.Permission) error {
	if perm.GroupID != "" && perm.GroupID == s.deniedGroupID {
		return identitydomain.ErrForbidden
	}
	return s.CEAuthorizer.Authorize(ctx, actor, perm)
}

func TestWave5BPerHostResourceGroupRBACOnBatchUpgradeAndDistribute(t *testing.T) {
	a, handler, cookie, srvAllowed, _, _, _ := wave5bTestFixture(t)
	ctx := context.Background()

	// Seed a second server in a restricted resource group.
	enroll, _, err := a.store.CreateEnrollToken(ctx, 1, time.Hour)
	if err != nil {
		t.Fatalf("CreateEnrollToken: %v", err)
	}
	srvRestricted, _, err := a.store.RegisterServer(ctx, enroll, store.HostInfo{Hostname: "restricted-host", OS: "linux", Arch: "amd64"})
	if err != nil {
		t.Fatalf("RegisterServer restricted: %v", err)
	}
	if _, err := a.store.PlatformDB().ExecContext(ctx,
		`INSERT INTO server_groups (id, org_id, name, description, sort_order, created_at, updated_at) VALUES ('grp-restricted', 'default', 'Restricted', '', 0, 1, 1)`); err != nil {
		t.Fatalf("insert server_groups: %v", err)
	}
	if _, err := a.store.PlatformDB().ExecContext(ctx, `UPDATE servers SET group_id = 'grp-restricted' WHERE id = ?`, srvRestricted.ID); err != nil {
		t.Fatalf("set group_id: %v", err)
	}

	// Wire a scoped authorizer that allows global hosts:write and srvAllowed,
	// while denying hosts inside 'grp-restricted'.
	reg := extension.NewRegistry()
	reg.SetAuthorizer(scopedHostAuthorizer{CEAuthorizer: identitydomain.NewCEAuthorizer(), deniedGroupID: "grp-restricted"})
	a.cfg.Extensions = reg
	a.wave1 = nil

	// Smuggling restricted host into /api/agents/upgrade/batch MUST return 403 FORBIDDEN!
	upRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/agents/upgrade/batch",
		`{"server_ids":["`+srvAllowed.ID+`","`+srvRestricted.ID+`"]}`)
	if upRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when smuggling out-of-scope host into batch agent upgrade, got %d body=%s", upRec.Code, upRec.Body.String())
	}

	// Smuggling restricted host into /api/files/distribute MUST return 403 FORBIDDEN!
	distRec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/files/distribute",
		`{"target_server_ids":["`+srvAllowed.ID+`","`+srvRestricted.ID+`"],"destination_path":"/tmp/rbac-check.txt","content":"hello"}`)
	if distRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when smuggling out-of-scope host into file distribute, got %d body=%s", distRec.Code, distRec.Body.String())
	}
}
