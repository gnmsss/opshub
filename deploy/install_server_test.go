package deploy

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type installHarness struct {
	root        string
	releaseDir  string
	mockBinDir  string
	binPath     string
	unitPath    string
	envDir      string
	envFile     string
	dataDir     string
	invokedLog  string
	listenAddr  string
	bootstrapFn func() string
}

func newInstallHarness(t *testing.T, bootstrapBody string) *installHarness {
	t.Helper()
	root := t.TempDir()
	releaseDir := filepath.Join(root, "release")
	mockBinDir := filepath.Join(root, "mockbin")
	dataDir := filepath.Join(root, "data")
	envDir := filepath.Join(root, "etc-opshub")
	unitDir := filepath.Join(root, "systemd")
	binDir := filepath.Join(root, "usr-local-bin")
	for _, d := range []string{releaseDir, filepath.Join(releaseDir, "agents"), mockBinDir, unitDir, binDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Copy real install-server.sh into releaseDir.
	scriptBytes, err := os.ReadFile("install-server.sh")
	if err != nil {
		t.Fatalf("read install-server.sh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(releaseDir, "install-server.sh"), scriptBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	invokedLog := filepath.Join(root, "opshub-server.invocations")
	// Fake opshub-server binary that logs every invocation (e.g. if reset-password were ever called).
	fakeServer := fmt.Sprintf("#!/usr/bin/env bash\necho \"$*\" >> %q\nexit 0\n", invokedLog)
	if err := os.WriteFile(filepath.Join(releaseDir, "opshub-server"), []byte(fakeServer), 0o755); err != nil {
		t.Fatal(err)
	}

	// Mock `id` (returns 0), `systemctl` (always active), `journalctl`.
	writeMock := func(name, body string) {
		if err := os.WriteFile(filepath.Join(mockBinDir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeMock("id", "#!/usr/bin/env bash\necho 0\n")
	writeMock("systemctl", "#!/usr/bin/env bash\ncase \"$1\" in\n  is-active) exit 0 ;;\n  show) echo \"active\"; exit 0 ;;\n  *) exit 0 ;;\nesac\n")
	writeMock("journalctl", "#!/usr/bin/env bash\nexit 0\n")

	// Start a real local HTTP server serving /api/public/bootstrap.
	h := &installHarness{
		root:       root,
		releaseDir: releaseDir,
		mockBinDir: mockBinDir,
		binPath:    filepath.Join(binDir, "opshub-server"),
		unitPath:   filepath.Join(unitDir, "opshub-server.service"),
		envDir:     envDir,
		envFile:    filepath.Join(envDir, "opshub-server.env"),
		dataDir:    dataDir,
		invokedLog: invokedLog,
		bootstrapFn: func() string {
			return bootstrapBody
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/public/bootstrap" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(h.bootstrapFn()))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	h.listenAddr = "127.0.0.1:" + port
	return h
}

func (h *installHarness) run(t *testing.T, extraArgs ...string) string {
	t.Helper()
	args := append([]string{
		filepath.Join(h.releaseDir, "install-server.sh"),
		"--listen", h.listenAddr,
		"--data", h.dataDir,
	}, extraArgs...)
	cmd := exec.Command("bash", args...)
	cmd.Dir = h.releaseDir
	cmd.Env = append(os.Environ(),
		"PATH="+h.mockBinDir+":"+os.Getenv("PATH"),
		"OPSHUB_BIN="+h.binPath,
		"OPSHUB_UNIT="+h.unitPath,
		"OPSHUB_ENV_DIR="+h.envDir,
		"OPSHUB_ENV_FILE="+h.envFile,
		"OPSHUB_READY_TIMEOUT=5",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("install-server.sh failed: %v\noutput:\n%s", err, string(out))
	}
	return string(out)
}

func TestInstallServerPreservesCustomUnitEnvironmentOnReinstall(t *testing.T) {
	h := newInstallHarness(t, `{"brand_name":"OpsHub","edition":"ce","default_theme":"dark","auth_providers":["local"],"setup_required":false,"supported_db_drivers":["sqlite","postgres"]}`)

	// Pre-populate an existing systemd unit where admin hand-wrote PG env vars & extra EnvironmentFile.
	existingUnit := `[Unit]
Description=OpsHub Server

[Service]
Environment=OPSHUB_DB_DRIVER=postgres
Environment="OPSHUB_DB_DSN=postgres://opshub:SuperSecret@10.0.0.9:5432/opshub?sslmode=require"
EnvironmentFile=-/etc/opshub/extra-custom.env
ExecStart=/usr/local/bin/opshub-server --data /var/lib/opshub --listen :8080
`
	if err := os.WriteFile(h.unitPath, []byte(existingUnit), 0o644); err != nil {
		t.Fatal(err)
	}

	h.run(t)

	// Verify migrated env file exists with 0600 and preserves both PG variables.
	envInfo, err := os.Stat(h.envFile)
	if err != nil {
		t.Fatalf("stat envFile: %v", err)
	}
	if perm := envInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("envFile perm=%#o, want 0600", perm)
	}
	envRaw, err := os.ReadFile(h.envFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(envRaw), "OPSHUB_DB_DRIVER=postgres") ||
		!strings.Contains(string(envRaw), "OPSHUB_DB_DSN=postgres://opshub:SuperSecret@10.0.0.9:5432/opshub?sslmode=require") {
		t.Fatalf("custom Environment= settings were lost on reinstall:\n%s", string(envRaw))
	}

	// Verify rewritten unit includes both EnvironmentFile=-$ENV_FILE and preserved extra EnvironmentFile.
	unitRaw, err := os.ReadFile(h.unitPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unitRaw), "EnvironmentFile=-"+h.envFile) {
		t.Fatalf("unit missing EnvironmentFile=-%s:\n%s", h.envFile, string(unitRaw))
	}
	if !strings.Contains(string(unitRaw), "EnvironmentFile=-/etc/opshub/extra-custom.env") {
		t.Fatalf("unit lost custom EnvironmentFile:\n%s", string(unitRaw))
	}
}

func TestInstallServerNeverOverwritesExistingEnvFile(t *testing.T) {
	h := newInstallHarness(t, `{"brand_name":"OpsHub","edition":"ce","default_theme":"dark","auth_providers":["local"],"setup_required":false,"supported_db_drivers":["sqlite","postgres"]}`)

	if err := os.MkdirAll(h.envDir, 0o700); err != nil {
		t.Fatal(err)
	}
	customContent := "# Admin managed\nOPSHUB_DB_DRIVER=postgres\nOPSHUB_SECRET_KEY=0123456789abcdef\n"
	if err := os.WriteFile(h.envFile, []byte(customContent), 0o600); err != nil {
		t.Fatal(err)
	}

	h.run(t)

	got, err := os.ReadFile(h.envFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != customContent {
		t.Fatalf("existing env file was modified:\ngot:\n%s\nwant:\n%s", string(got), customContent)
	}
}

func TestInstallServerExternalPGNoSQLiteSkipsResetPasswordAndNeverCreatesBypassDB(t *testing.T) {
	// External PG deployment: NO local opshub.db exists, bootstrap reports setup_required: false.
	h := newInstallHarness(t, `{"brand_name":"OpsHub","edition":"ee","default_theme":"dark","auth_providers":["local"],"setup_required":false,"supported_db_drivers":["sqlite","postgres"]}`)

	out := h.run(t)

	// Must NOT invoke opshub-server reset-password!
	if invoked, err := os.ReadFile(h.invokedLog); err == nil && strings.Contains(string(invoked), "reset-password") {
		t.Fatalf("reset-password MUST NOT be called when setup_required=false; invocations:\n%s", string(invoked))
	}
	// Must NOT create any bypass local opshub.db!
	if _, err := os.Stat(filepath.Join(h.dataDir, "opshub.db")); !os.IsNotExist(err) {
		t.Fatalf("bypass opshub.db must not be created for external PG installation")
	}
	if strings.Contains(out, "Setup Token:") {
		t.Fatalf("should not print Setup Mode banner when setup_required=false:\n%s", out)
	}
}

func TestInstallServerFreshSetupModePrintsSetupTokenAndSkipsResetPassword(t *testing.T) {
	h := newInstallHarness(t, `{"brand_name":"OpsHub","edition":"ce","default_theme":"dark","auth_providers":["local"],"setup_required":true,"supported_db_drivers":["sqlite","postgres"]}`)
	if err := os.MkdirAll(h.dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantToken := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	if err := os.WriteFile(filepath.Join(h.dataDir, "setup.token"), []byte(wantToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out := h.run(t)
	if !strings.Contains(out, "/setup") || !strings.Contains(out, wantToken) {
		t.Fatalf("expected Setup URL and Setup Token in output:\n%s", out)
	}
	if invoked, err := os.ReadFile(h.invokedLog); err == nil && strings.Contains(string(invoked), "reset-password") {
		t.Fatalf("reset-password MUST NOT be called in Setup Mode; invocations:\n%s", string(invoked))
	}
}

func TestInstallServerMultiEnvExecArgsAndDomainResolve(t *testing.T) {
	h := newInstallHarness(t, `{"brand_name":"OpsHub","edition":"ce","default_theme":"dark","auth_providers":["local"],"setup_required":false,"supported_db_drivers":["sqlite","postgres"]}`)

	// [P1-7] Pre-populate unit with multi-assignment Environment line AND custom ExecStart flags.
	existingUnit := `[Unit]
Description=OpsHub Server

[Service]
Environment="OPSHUB_MULTI_A=alpha" "OPSHUB_MULTI_B=hello world" OPSHUB_MULTI_C=gamma
ExecStart=/usr/local/bin/opshub-server --data /var/lib/opshub --listen :8080 --trusted-proxies 10.0.0.0/8 --ha-node-id ha-node-1 --tls-cert /etc/ssl/opshub.crt --tls-key /etc/ssl/opshub.key
`
	if err := os.WriteFile(h.unitPath, []byte(existingUnit), 0o644); err != nil {
		t.Fatal(err)
	}

	h.run(t)

	envBytes, err := os.ReadFile(h.envFile)
	if err != nil {
		t.Fatalf("read env file: %v", err)
	}
	envStr := string(envBytes)
	for _, want := range []string{"OPSHUB_MULTI_A=alpha", "OPSHUB_MULTI_B=hello world", "OPSHUB_MULTI_C=gamma"} {
		if !strings.Contains(envStr, want) {
			t.Fatalf("missing migrated multi-assignment env %q in:\n%s", want, envStr)
		}
	}

	unitBytes, err := os.ReadFile(h.unitPath)
	if err != nil {
		t.Fatalf("read unit file: %v", err)
	}
	unitStr := string(unitBytes)
	for _, want := range []string{
		"--trusted-proxies 10.0.0.0/8",
		"--ha-node-id ha-node-1",
		"--tls-cert /etc/ssl/opshub.crt",
		"--tls-key /etc/ssl/opshub.key",
	} {
		if !strings.Contains(unitStr, want) {
			t.Fatalf("custom ExecStart flag %q was lost on reinstall:\n%s", want, unitStr)
		}
	}

	// [P1-7] Verify --domain + custom --listen port invokes curl --resolve <domain>:<port>:127.0.0.1!
	curlLog := filepath.Join(h.root, "curl.args")
	fakeCurl := fmt.Sprintf("#!/usr/bin/env bash\necho \"$*\" >> %q\necho '{\"setup_required\":false}'\nexit 0\n", curlLog)
	if err := os.WriteFile(filepath.Join(h.mockBinDir, "curl"), []byte(fakeCurl), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash",
		filepath.Join(h.releaseDir, "install-server.sh"),
		"--domain", "ops.example.com",
		"--listen", ":8443",
		"--data", h.dataDir,
	)
	cmd.Dir = h.releaseDir
	cmd.Env = append(os.Environ(),
		"PATH="+h.mockBinDir+":"+os.Getenv("PATH"),
		"OPSHUB_BIN="+h.binPath,
		"OPSHUB_UNIT="+h.unitPath,
		"OPSHUB_ENV_DIR="+h.envDir,
		"OPSHUB_ENV_FILE="+h.envFile,
		"OPSHUB_READY_TIMEOUT=5",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("domain install failed: %v\n%s", err, string(out))
	}
	curlArgs, err := os.ReadFile(curlLog)
	if err != nil {
		t.Fatalf("read curl log: %v", err)
	}
	if !strings.Contains(string(curlArgs), "--resolve ops.example.com:8443:127.0.0.1") ||
		!strings.Contains(string(curlArgs), "https://ops.example.com:8443/api/public/bootstrap") {
		t.Fatalf("expected --resolve SNI probe respecting --listen port, got:\n%s", string(curlArgs))
	}
}

func TestInstallServerIPv6DisplayHostBracketed(t *testing.T) {
	h := newInstallHarness(t, `{"brand_name":"OpsHub","edition":"ce","default_theme":"dark","auth_providers":["local"],"setup_required":true,"supported_db_drivers":["sqlite","postgres"]}`)
	if err := os.MkdirAll(h.dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantToken := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	if err := os.WriteFile(filepath.Join(h.dataDir, "setup.token"), []byte(wantToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate an IPv6-only host: `ip -4 route get` returns nothing; `hostname -I` returns a bare IPv6 address.
	if err := os.WriteFile(filepath.Join(h.mockBinDir, "ip"), []byte("#!/usr/bin/env bash\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.mockBinDir, "hostname"), []byte("#!/usr/bin/env bash\necho '2001:db8::1'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Mock curl so --listen :8080 succeeds without binding port 8080 on the host.
	if err := os.WriteFile(filepath.Join(h.mockBinDir, "curl"), []byte("#!/usr/bin/env bash\necho '{\"setup_required\":true}'\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("bash",
		filepath.Join(h.releaseDir, "install-server.sh"),
		"--listen", ":8080",
		"--data", h.dataDir,
	)
	cmd.Dir = h.releaseDir
	cmd.Env = append(os.Environ(),
		"PATH="+h.mockBinDir+":"+os.Getenv("PATH"),
		"OPSHUB_BIN="+h.binPath,
		"OPSHUB_UNIT="+h.unitPath,
		"OPSHUB_ENV_DIR="+h.envDir,
		"OPSHUB_ENV_FILE="+h.envFile,
		"OPSHUB_READY_TIMEOUT=5",
	)
	outBytes, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("IPv6 install-server.sh failed: %v\noutput:\n%s", err, string(outBytes))
	}
	out := string(outBytes)
	if !strings.Contains(out, "http://[2001:db8::1]:8080/setup") {
		t.Fatalf("expected bracketed IPv6 Setup URL, got:\n%s", out)
	}
	if strings.Contains(out, "http://2001:db8::1:8080") {
		t.Fatalf("malformed unbracketed IPv6 URL found in output:\n%s", out)
	}
	if !strings.Contains(out, "Setup Token: "+wantToken) {
		t.Fatalf("expected Setup Token in output:\n%s", out)
	}
}
