package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"opshub/internal/modules/sysupgrade/domain"
	"opshub/internal/modules/sysupgrade/infra"
	platformdb "opshub/internal/platform/db"
	"opshub/internal/platform/extension"
)

func generateSelfSignedCertForDomain(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

// [P0-2] Verifies upgrade-supervisor's loopback HTTPS probe succeeds against BOTH
// self-signed certs and strict autocert-style SNI HostWhitelist checks, while NEVER
// relaxing TLS verification for non-loopback remote hosts.
func TestSupervisorLoopbackHTTPSAndSNIHostWhitelistProbe(t *testing.T) {
	const wantDomain = "ops.example.com"
	cert := generateSelfSignedCertForDomain(t, wantDomain)

	var seenSNI atomic.Value
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/public/bootstrap":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"setup_required":false}`))
		case "/api/version":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]string{"version": "v2.2.0"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	ts.TLS = &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			seenSNI.Store(hello.ServerName)
			if hello.ServerName != wantDomain {
				return nil, x509.HostnameError{Host: hello.ServerName}
			}
			return &cert, nil
		},
	}
	ts.StartTLS()
	defer ts.Close()

	// Remote URLs MUST NEVER get InsecureSkipVerify!
	remoteClient := NewLocalProbeHTTPClient("https://releases.opshub.test/manifest.json", wantDomain)
	if tr, ok := remoteClient.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("SECURITY VIOLATION: non-loopback HTTPS client enabled InsecureSkipVerify")
	}

	fx := setupSQLiteSupervisorFixture(t, "upg-p02-https")
	stageDir := filepath.Join(fx.stateStore.UpgradesDir(), "stage-consumed-1")
	_ = os.MkdirAll(stageDir, 0o700)
	st, _ := fx.stateStore.LoadState()
	st.StageDir = stageDir
	_ = fx.stateStore.SaveState(st)

	svcCtrl := &fakeServiceController{active: true, binPath: fx.liveBin}
	var auditedAction atomic.Value
	sup := NewSupervisor(SupervisorConfig{
		DataDir:          fx.dataDir,
		DBDSN:            fx.dbPath,
		ProbeBaseURL:     ts.URL,
		ProbeTLSServer:   wantDomain,
		Service:          svcCtrl,
		RunMigrate:       func(context.Context, string, string) error { return nil },
		UpgradeWatchdog:  2 * time.Second,
		RollbackWatchdog: 1 * time.Second,
		PollInterval:     20 * time.Millisecond,
		RecordAuditFn: func(_ context.Context, _, action, _ string, _ map[string]any) {
			auditedAction.Store(action)
		},
	})
	if err := sup.Run(context.Background(), fx.upgradeID); err != nil {
		t.Fatalf("HTTPS loopback probe supervisor failed: %v", err)
	}
	if got, _ := seenSNI.Load().(string); got != wantDomain {
		t.Fatalf("expected SNI %q, got %q", wantDomain, got)
	}
	if got, _ := auditedAction.Load().(string); got != "system.upgrade.committed" {
		t.Fatalf("expected terminal audit system.upgrade.committed, got %q", got)
	}
	// [P1-5] Consumed stage directory must be cleaned up on COMMITTED.
	if _, err := os.Stat(stageDir); !os.IsNotExist(err) {
		t.Fatalf("expected consumed stage dir %s to be deleted after COMMITTED", stageDir)
	}
}

// [P0-4] Verifies MaintenanceBarrier drains active LoopDrainer ticks before Acquire
// returns, blocks new ticks while active, and resumes cleanly after Release.
func TestMaintenanceBarrierDrainsActiveLoopDrainersAndExtensionDrainers(t *testing.T) {
	var coreLoop, extLoop extension.LoopDrainer
	reg := extension.NewRegistry()
	reg.AddMaintenanceDrainer("ee-bg-worker", &extLoop)

	hubQ := &fakeHubQuiescer{}
	b := NewMaintenanceBarrier(hubQ, nil)
	b.RegisterDrainer("core-scheduler", coreLoop.PauseAndDrain, coreLoop.Resume)
	for _, nd := range reg.MaintenanceDrainers() {
		d := nd.Drainer
		b.RegisterDrainer(nd.Name, d.PauseAndDrain, d.Resume)
	}

	// Simulate an in-flight background tick on coreLoop.
	if !coreLoop.Enter() {
		t.Fatal("expected Enter() to succeed before pause")
	}
	var tickFinished atomic.Bool
	go func() {
		time.Sleep(60 * time.Millisecond)
		tickFinished.Store(true)
		coreLoop.Leave()
	}()

	if _, err := b.Acquire(context.Background(), "upg-drain-1", "v2.2.0"); err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if !tickFinished.Load() {
		t.Fatalf("MaintenanceBarrier.Acquire returned before in-flight background tick drained!")
	}
	if coreLoop.Enter() || extLoop.Enter() {
		t.Fatalf("paused background drainers MUST reject new ticks while barrier is active")
	}

	if err := b.Release(context.Background(), "upg-drain-1"); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if !coreLoop.Enter() {
		t.Fatalf("coreLoop did not resume after Release")
	}
	coreLoop.Leave()
	if !extLoop.Enter() {
		t.Fatalf("extLoop did not resume after Release")
	}
	extLoop.Leave()
}

// [R2-P1-1] Verifies MaintenanceBarrier.Acquire resumes BOTH previously paused drainers
// AND the timed-out drainer itself when PauseAndDrain fails/times out, leaving zero stuck state.
func TestMaintenanceBarrierAcquireTimeoutResumesTimedOutDrainerAndRollsBackAll(t *testing.T) {
	var fastLoop, busyLoop extension.LoopDrainer
	var customPaused atomic.Bool
	var customResumed atomic.Bool

	hubQ := &fakeHubQuiescer{}
	b := NewMaintenanceBarrier(hubQ, nil)
	b.SetTimeout(30 * time.Millisecond)

	b.RegisterDrainer("fast-loop", fastLoop.PauseAndDrain, fastLoop.Resume)
	b.RegisterDrainer("busy-loop", busyLoop.PauseAndDrain, busyLoop.Resume)

	// Hold an in-flight tick on busyLoop that outlives the 30ms barrier timeout.
	if !busyLoop.Enter() {
		t.Fatal("expected busyLoop.Enter() to succeed")
	}
	tickDone := make(chan struct{})
	go func() {
		time.Sleep(80 * time.Millisecond)
		busyLoop.Leave()
		close(tickDone)
	}()

	if _, err := b.Acquire(context.Background(), "upg-timeout-1", "v2.2.0"); err == nil {
		t.Fatalf("expected MaintenanceBarrier.Acquire to fail on busyLoop drain timeout")
	}
	if b.Active() {
		t.Fatalf("expected MaintenanceBarrier.Active() == false after rollback")
	}
	if hubQ.QuiesceWrites() {
		t.Fatalf("expected hub quiesce to be rolled back on Acquire timeout")
	}
	if fastLoop.Paused() || !fastLoop.Enter() {
		t.Fatalf("expected earlier drainer fastLoop to be resumed on Acquire rollback")
	}
	fastLoop.Leave()
	if busyLoop.Paused() || !busyLoop.Enter() {
		t.Fatalf("expected timed-out busyLoop to be resumed immediately on Acquire timeout")
	}
	busyLoop.Leave()
	<-tickDone

	// Also verify a custom drainer whose pause() does NOT self-reset on error still gets its
	// resume() callback invoked by MaintenanceBarrier.Acquire before rollbackLayers().
	b2 := NewMaintenanceBarrier(hubQ, nil)
	b2.SetTimeout(30 * time.Millisecond)
	b2.RegisterDrainer("sticky-custom", func(ctx context.Context) error {
		customPaused.Store(true)
		return context.DeadlineExceeded
	}, func() {
		customPaused.Store(false)
		customResumed.Store(true)
	})
	if _, err := b2.Acquire(context.Background(), "upg-timeout-2", "v2.2.0"); err == nil {
		t.Fatalf("expected Acquire error from sticky-custom drainer")
	}
	if !customResumed.Load() || customPaused.Load() {
		t.Fatalf("expected MaintenanceBarrier.Acquire to invoke failing drainer's resume() callback (resumed=%v paused=%v)", customResumed.Load(), customPaused.Load())
	}
}

// [BUG-V21-07] Verifies MaintenanceBarrier HTTP middleware blocks business write APIs
// (POST/PUT/PATCH/DELETE) and WebSocket terminals with 503 SYSTEM_UPGRADING while
// allowing all read-only GET endpoints (e.g. GET /api/servers, /api/dashboard/overview).
func TestBUGV2107_MaintenanceBarrierAllowsReadOnlyGETAndBlocksWriteAndWS(t *testing.T) {
	b := NewMaintenanceBarrier(&fakeHubQuiescer{}, nil)
	if _, err := b.Acquire(context.Background(), "upg-barrier-ro", "v2.2.0"); err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer func() { _ = b.Release(context.Background(), "upg-barrier-ro") }()

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	wrapped := b.HTTPMiddleware(next)

	// Read-only GET endpoints MUST pass through (200 OK).
	for _, p := range []string{
		"/api/servers",
		"/api/dashboard/overview",
		"/api/public/bootstrap",
		"/api/system/upgrade/status",
		"/api/system/capabilities",
	} {
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s must NOT be blocked by maintenance barrier, got %d %s", p, rec.Code, rec.Body.String())
		}
	}

	// Business write endpoints & WebSocket terminals MUST return 503 SYSTEM_UPGRADING.
	for _, tc := range []struct {
		method string
		path   string
		ws     bool
	}{
		{http.MethodPost, "/api/servers", false},
		{http.MethodPut, "/api/settings/general", false},
		{http.MethodPatch, "/api/servers/srv-1", false},
		{http.MethodDelete, "/api/servers/srv-1", false},
		{http.MethodGet, "/api/servers/srv-1/terminal", true},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.ws {
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Connection", "Upgrade")
		}
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s (ws=%v) expected 503 SYSTEM_UPGRADING, got %d %s", tc.method, tc.path, tc.ws, rec.Code, rec.Body.String())
		}
	}
}

// [PM-V21-05] & [PM-V21-06] Verifies live SQLite PlatformDB ALWAYS reports db_driver="sqlite"
// even if ServiceConfig.DBDriver was stale/mismatched, and SQLite manual recovery commands
// split rm -f and install -m 0600 onto separate concise lines.
func TestPMV21_SQLiteStatusDBDriverTruthAndSplitRecoveryCommands(t *testing.T) {
	fx := setupSQLiteSupervisorFixture(t, "upg-pmv21-05-06")

	// Open real SQLite DB and intentionally pass stale DBDriver="postgres" -> Status MUST return "sqlite"!
	pdb, err := platformdb.OpenSQLite(fx.dbPath)
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	defer pdb.Close()

	svc := NewService(ServiceConfig{
		DataDir:        fx.dataDir,
		DBDriver:       "postgres", // stale/mismatched caller value
		DBDSN:          fx.dbPath,
		DB:             pdb,
		CurrentVersion: "v2.1.0-rc1",
		CurrentEdition: "ce",
	})
	status, err := svc.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.DBDriver != "sqlite" {
		t.Fatalf("PM-V21-05: live SQLite DB must report db_driver=sqlite, got %q", status.DBDriver)
	}

	// [PM-V21-06] SQLite manual recovery commands must split rm -f and install -m 0600 into separate lines.
	cmds := buildManualRecoveryCommands(fx.dataDir, fx.manifest)
	foundRM := false
	foundInstallDB := false
	for _, cmd := range cmds {
		if strings.Contains(cmd, "rm -f") && strings.Contains(cmd, "&&") {
			t.Fatalf("PM-V21-06: rm -f and install must be split into separate lines, got %q", cmd)
		}
		if strings.HasPrefix(cmd, "rm -f ") && strings.Contains(cmd, "opshub.db-wal") {
			foundRM = true
		}
		if strings.HasPrefix(cmd, "install -m 0600 ") && strings.Contains(cmd, fx.manifest.DBBackupFile) {
			foundInstallDB = true
		}
	}
	if !foundRM || !foundInstallDB {
		t.Fatalf("PM-V21-06: expected separate rm -f and install -m 0600 commands, got %v", cmds)
	}
}

// [P1-2] Fail-closed LoadState + automatic inProgress reconciliation on terminal state.
func TestServiceStartFailClosedAndInProgressReset(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	_ = os.MkdirAll(dataDir, 0o700)
	svc := NewService(ServiceConfig{
		DataDir:        dataDir,
		CurrentVersion: "v2.1.0",
		CurrentEdition: "ce",
	})

	// 1. Corrupt upgrade-state.json MUST fail closed.
	if err := os.WriteFile(infra.NewStateStore(dataDir).StatePath(), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(context.Background(), domain.StartRequest{StagedID: "missing"}, "owner"); err == nil {
		t.Fatalf("expected fail-closed error on corrupt upgrade-state.json")
	}

	// 2. Simulate inProgress=true from a prior handoff, then disk state reaches ROLLED_BACK:
	// Start must reset inProgress instead of permanently returning ErrUpgradeInProgress!
	_ = infra.NewStateStore(dataDir).SaveState(&domain.UpgradeState{
		UpgradeID: "upg-prev",
		State:     domain.StateRolledBack,
	})
	svc.mu.Lock()
	svc.inProgress = true
	svc.mu.Unlock()
	_, err := svc.Start(context.Background(), domain.StartRequest{StagedID: "missing"}, "owner")
	if err == nil || err == domain.ErrUpgradeInProgress {
		t.Fatalf("expected inProgress to auto-reset on ROLLED_BACK (and fail on missing stage, NOT ErrUpgradeInProgress), got %v", err)
	}
}

// [P2-4] SemVer 2.0 numeric prerelease ordering + -ee/-ce suffix stripping.
func TestCompareSemVer20AndEditionSuffixes(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v2.1.0-rc.10", "v2.1.0-rc.2", 1},
		{"v2.1.0-rc.10-ee", "v2.1.0-rc.2-ee", 1},
		{"v2.1.0-ee", "v2.1.0-rc.10-ee", 1},
		{"v2.1.0-ee", "v2.0.0-ee", 1},
		{"v2.1.0-ce", "v2.1.0", 0},
		{"v2.1.0-alpha.1", "v2.1.0-alpha.beta", -1},
	}
	for _, tc := range cases {
		got, err := domain.CompareSemVer(tc.a, tc.b)
		if err != nil {
			t.Fatalf("CompareSemVer(%q, %q): %v", tc.a, tc.b, err)
		}
		if got != tc.want {
			t.Fatalf("CompareSemVer(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func parseSystemdQuotedEnvFileForTest(t *testing.T, raw string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("malformed env line: %q", line)
		}
		if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
			t.Fatalf("expected double-quoted systemd env value for %s, got %q", k, v)
		}
		inner := v[1 : len(v)-1]
		var b strings.Builder
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
				switch inner[i] {
				case '\\':
					b.WriteByte('\\')
				case '"':
					b.WriteByte('"')
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				default:
					b.WriteByte(inner[i])
				}
				continue
			}
			b.WriteByte(inner[i])
		}
		out[k] = b.String()
	}
	return out
}

// [BUG-V21-11] Verifies WriteSupervisorEnvFile & LaunchDetachedSupervisor use a
// mode-0600 temporary .supervisor.env file inside a mode-0700 upgrade dir, filter
// strictly to whitelisted OPSHUB_* + PATH vars, escape special chars/quotes losslessly,
// NEVER leak secrets or --setenv into systemd-run argv, and clean up on launch error.
func TestBUGV2111_SupervisorEnvFileSecurityPermissionsEscapingAndSystemdRunZeroLeak(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	upgradeID := "upg-bugv2111-env"
	prevBin := filepath.Join(tmp, "opshub-server.prev")
	_ = os.WriteFile(prevBin, []byte("prev"), 0o755)
	logPath := filepath.Join(dataDir, "upgrades", upgradeID, "supervisor.log")

	secretKey := `k3y"with\slash $dollar #hash; spaces 'single'`
	dbDSN := `postgres://opshub:P@ss"w\ord$1@10.0.0.5:5432/opshub?sslmode=verify-full&sslrootcert=/etc/opshub/ca.crt`
	mockEnv := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"OPSHUB_SECRET_KEY=" + secretKey,
		"OPSHUB_DB_DSN=" + dbDSN,
		"OPSHUB_NODE_ID=node-B",
		"OPSHUB_PEER_LISTEN=:9443",
		"AWS_SECRET_ACCESS_KEY=must-never-be-written",
		"SSH_AUTH_SOCK=/tmp/ssh-agent.sock",
		"UNRELATED_TOKEN=drop-me",
	}

	var capturedName string
	var capturedArgs []string
	var envFilePath string
	var envMode os.FileMode
	var dirMode os.FileMode
	var envRaw string

	deps := detachedLauncherDeps{
		hasSystemd: func() bool { return true },
		lookPath:   func(name string) (string, error) { return "/usr/bin/" + name, nil },
		environ:    func() []string { return mockEnv },
		runCmd: func(name string, args ...string) ([]byte, error) {
			capturedName = name
			capturedArgs = append([]string(nil), args...)
			envFilePath = SupervisorEnvPath(dataDir, upgradeID)
			if dinfo, err := os.Stat(filepath.Dir(envFilePath)); err == nil {
				dirMode = dinfo.Mode().Perm()
			}
			if finfo, err := os.Stat(envFilePath); err == nil {
				envMode = finfo.Mode().Perm()
			}
			if b, err := os.ReadFile(envFilePath); err == nil {
				envRaw = string(b)
			}
			return nil, nil
		},
	}

	if err := launchDetachedSupervisorWith(prevBin, upgradeID, dataDir, logPath, deps); err != nil {
		t.Fatalf("launchDetachedSupervisorWith: %v", err)
	}
	if capturedName != "/usr/bin/systemd-run" {
		t.Fatalf("expected /usr/bin/systemd-run, got %q", capturedName)
	}
	if dirMode != 0o700 {
		t.Fatalf("upgradeDir mode=%04o, want 0700", dirMode)
	}
	if envMode != 0o600 {
		t.Fatalf(".supervisor.env mode=%04o, want 0600", envMode)
	}

	// Verify ZERO --setenv and ZERO secret leakage in systemd-run argv!
	wantProp := "--property=EnvironmentFile=" + envFilePath
	foundProp := false
	for _, arg := range capturedArgs {
		if strings.Contains(arg, "--setenv") || strings.Contains(arg, "OPSHUB_SECRET_KEY") ||
			strings.Contains(arg, "k3y") || strings.Contains(arg, "P@ss") {
			t.Fatalf("SECURITY VIOLATION: secret or --setenv leaked into systemd-run argv: %q", arg)
		}
		if arg == wantProp {
			foundProp = true
		}
	}
	if !foundProp {
		t.Fatalf("missing %q in systemd-run args: %v", wantProp, capturedArgs)
	}

	// Verify strict whitelist filtering and lossless special-char round-trip parsing.
	parsed := parseSystemdQuotedEnvFileForTest(t, envRaw)
	if parsed["OPSHUB_SECRET_KEY"] != secretKey {
		t.Fatalf("OPSHUB_SECRET_KEY round-trip mismatch: got %q want %q", parsed["OPSHUB_SECRET_KEY"], secretKey)
	}
	if parsed["OPSHUB_DB_DSN"] != dbDSN {
		t.Fatalf("OPSHUB_DB_DSN round-trip mismatch: got %q want %q", parsed["OPSHUB_DB_DSN"], dbDSN)
	}
	if parsed["OPSHUB_NODE_ID"] != "node-B" || parsed["OPSHUB_PEER_LISTEN"] != ":9443" || parsed["PATH"] == "" {
		t.Fatalf("missing expected whitelisted vars: %+v", parsed)
	}
	for _, forbidden := range []string{"AWS_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK", "UNRELATED_TOKEN"} {
		if _, exists := parsed[forbidden]; exists {
			t.Fatalf("non-whitelisted env var %s leaked into .supervisor.env", forbidden)
		}
	}

	// Verify failed systemd-run immediately deletes .supervisor.env so no secret file lingers!
	failDeps := deps
	failDeps.runCmd = func(name string, args ...string) ([]byte, error) {
		return []byte("systemd-run failed"), os.ErrPermission
	}
	if err := launchDetachedSupervisorWith(prevBin, upgradeID+"-fail", dataDir, logPath, failDeps); err == nil {
		t.Fatalf("expected error when systemd-run fails")
	}
	if _, err := os.Stat(SupervisorEnvPath(dataDir, upgradeID+"-fail")); !os.IsNotExist(err) {
		t.Fatalf(".supervisor.env must be removed immediately when systemd-run fails (err=%v)", err)
	}
}

type spyClusterCoord struct {
	haMode           bool
	acquireCalls     atomic.Int32
	releaseCalls     atomic.Int32
	releaseLeaseCall atomic.Int32
}

func (s *spyClusterCoord) IsHAMode() bool { return s.haMode }
func (s *spyClusterCoord) AcquireClusterUpgrade(context.Context, string, string, time.Duration) ([]extension.ClusterUpgradeReplica, error) {
	s.acquireCalls.Add(1)
	return nil, nil
}
func (s *spyClusterCoord) VerifyClusterVersionConverged(context.Context, string) ([]extension.ClusterUpgradeReplica, bool, error) {
	return nil, true, nil
}
func (s *spyClusterCoord) ReleaseClusterUpgradeLease(context.Context, string, string) error {
	s.releaseLeaseCall.Add(1)
	return nil
}
func (s *spyClusterCoord) ReleaseClusterUpgrade(context.Context, string) error {
	s.releaseCalls.Add(1)
	return nil
}

// [BUG-V21-11] Verifies that when LaunchDetachedSupervisor fails in Service.Start,
// MaintenanceBarrier and HA ClusterCoord.ReleaseClusterUpgrade are immediately released
// so the cluster is NEVER permanently locked at 503 SYSTEM_UPGRADING.
func TestBUGV2111_ServiceStartLaunchFailureReleasesBarrierAndClusterUpgrade(t *testing.T) {
	fx := setupSQLiteSupervisorFixture(t, "upg-bugv2111-launch-fail-base")

	// Build a valid signed offline upgrade bundle staged directly on Service.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	baseManifest := domain.Manifest{
		SchemaVersion:  1,
		Version:        "v2.2.0",
		Edition:        "ce",
		Commit:         "abc1234",
		MinFromVersion: "v2.0.0",
	}
	rawManifest, rawSig, archivePath, _ := buildSignedTestArtifact(t, priv, baseManifest)
	var manifest domain.Manifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		t.Fatal(err)
	}

	hubQ := &fakeHubQuiescer{}
	coord := &spyClusterCoord{haMode: true}
	barrier := NewMaintenanceBarrier(hubQ, coord)

	svc := NewService(ServiceConfig{
		DataDir:          fx.dataDir,
		BinaryPath:       fx.liveBin,
		DBDriver:         "sqlite",
		DBDSN:            fx.dbPath,
		CurrentVersion:   "v2.1.0",
		CurrentEdition:   "ce",
		CurrentOS:        "linux",
		CurrentArch:      "amd64",
		ReleasePublicKey: pub,
		ClusterCoord:     coord,
		Barrier:          barrier,
		DiskSpaceFn:      func(string) (uint64, error) { return 4 << 30, nil },
		ProbeBinary: func(context.Context, string) (*domain.BinaryVersionProbe, error) {
			return &domain.BinaryVersionProbe{
				Version: "v2.2.0",
				Commit:  "abc1234",
				Edition: "ce",
				OS:      "linux",
				Arch:    "amd64",
			}, nil
		},
		LaunchSupervisorFn: func(context.Context, string, string, string, string) error {
			return os.ErrPermission
		},
	})
	svc.staged["stage-bugv2111"] = &stagedUpload{
		StagedID:         "stage-bugv2111",
		Source:           "offline",
		ArchivePath:      archivePath,
		StagedBinaryPath: fx.stagedBin,
		RawManifest:      rawManifest,
		RawSignature:     rawSig,
		Manifest:         &manifest,
		CreatedAt:        time.Now().UTC(),
	}

	// Reset fixture state to IDLE before starting.
	_ = fx.stateStore.SaveState(&domain.UpgradeState{State: domain.StateIdle})

	_, startErr := svc.Start(context.Background(), domain.StartRequest{StagedID: "stage-bugv2111"}, "owner")
	if startErr == nil || !strings.Contains(startErr.Error(), "launch upgrade-supervisor") {
		t.Fatalf("expected launch upgrade-supervisor error, got %v", startErr)
	}
	if barrier.Active() || hubQ.QuiesceWrites() {
		t.Fatalf("MaintenanceBarrier remained active after LaunchSupervisorFn failure! active=%v hubQ=%v", barrier.Active(), hubQ.QuiesceWrites())
	}
	if coord.acquireCalls.Load() != 1 || coord.releaseCalls.Load() != 1 {
		t.Fatalf("expected ClusterCoord Acquire=1 and Release=1 on launch failure, got acq=%d rel=%d",
			coord.acquireCalls.Load(), coord.releaseCalls.Load())
	}
	st, serr := fx.stateStore.LoadState()
	if serr != nil || st.State != domain.StateIdle || st.ErrorCode != "SUPERVISOR_LAUNCH_FAILED" {
		t.Fatalf("expected IDLE + SUPERVISOR_LAUNCH_FAILED persisted on disk, got state=%+v err=%v", st, serr)
	}
}
