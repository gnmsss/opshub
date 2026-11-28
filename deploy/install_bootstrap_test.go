package deploy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const (
	wantCEPubkeyHex    = "70fd48be43c11d3938f30e66ba21abdad0ac72eeeaf76d5e514398255272bba8"
	wantCEPubkeySHA256 = "56c8ab7a67382b2813f4ade428e2bfbfd9f95fb3f659eb0f59c91d8315c67310"
	prodCEPubkeyB64    = "MCowBQYDK2VwAyEAcP1IvkPBHTk48w5muiGr2tCscu7q921eUUOYJVJyu6g="
)

func findCapableOpenSSLDir(t *testing.T) string {
	t.Helper()
	candidates := []string{
		"/opt/homebrew/opt/openssl@3/bin/openssl",
		"/opt/homebrew/bin/openssl",
		"/usr/local/opt/openssl@3/bin/openssl",
		"/usr/local/bin/openssl",
		"/usr/bin/openssl",
	}
	if p, err := exec.LookPath("openssl"); err == nil {
		candidates = append([]string{p}, candidates...)
	}

	tmp := t.TempDir()
	pubPEM := "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAPUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=\n-----END PUBLIC KEY-----\n"
	sigBytes, _ := hex.DecodeString("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
	pubFile := filepath.Join(tmp, "pub.pem")
	sigFile := filepath.Join(tmp, "sig.bin")
	msgFile := filepath.Join(tmp, "msg.bin")
	_ = os.WriteFile(pubFile, []byte(pubPEM), 0o600)
	_ = os.WriteFile(sigFile, sigBytes, 0o600)
	_ = os.WriteFile(msgFile, []byte("r"), 0o600)

	for _, c := range candidates {
		if _, err := os.Stat(c); err != nil {
			continue
		}
		cmd := exec.Command(c, "pkeyutl", "-verify", "-pubin", "-inkey", pubFile, "-rawin", "-in", msgFile, "-sigfile", sigFile)
		if err := cmd.Run(); err == nil {
			return filepath.Dir(c)
		}
	}
	t.Skip("no OpenSSL binary with Ed25519 -rawin support found on host")
	return ""
}

func ed25519SPKIBase64(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func writeTLSCACertPEM(t *testing.T, srv *httptest.Server, dest string) {
	t.Helper()
	cert := srv.Certificate()
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(dest, block, 0o600); err != nil {
		t.Fatalf("write cacert pem: %v", err)
	}
}

// prepareTestCEInstallScript copies the production ../install.sh into a temporary test file
// and patches ONLY the temp copy with the ephemeral test Ed25519 public key, local TLS CA,
// and optional release base URL — production install.sh itself has zero test hooks.
func prepareTestCEInstallScript(t *testing.T, dir string, pub ed25519.PublicKey, caCertPath, releaseBaseURL string) (string, []byte) {
	t.Helper()
	raw, err := os.ReadFile("../install.sh")
	if err != nil {
		t.Fatalf("read ../install.sh: %v", err)
	}
	text := string(raw)

	testB64 := ed25519SPKIBase64(t, pub)
	if !strings.Contains(text, prodCEPubkeyB64) {
		t.Fatal("production CE SPKI base64 not found in ../install.sh")
	}
	text = strings.Replace(text, prodCEPubkeyB64, testB64, 1)

	if releaseBaseURL != "" {
		oldBase := `local DEFAULT_RELEASE_BASE="https://github.com/gnmsss/opshub/releases"`
		if !strings.Contains(text, oldBase) {
			t.Fatal("DEFAULT_RELEASE_BASE line not found in ../install.sh")
		}
		text = strings.Replace(text, oldBase, fmt.Sprintf(`local DEFAULT_RELEASE_BASE=%q`, releaseBaseURL), 1)
	}

	if caCertPath != "" {
		oldCurl := `curl "${curl_args[@]}" -o "$dest" -- "$url"`
		if !strings.Contains(text, oldCurl) {
			t.Fatal("curl invocation line not found in ../install.sh")
		}
		text = strings.Replace(text, oldCurl, fmt.Sprintf(`curl "${curl_args[@]}" --cacert %q -o "$dest" -- "$url"`, caCertPath), 1)
	}

	outPath := filepath.Join(dir, "install-test-copy.sh")
	if err := os.WriteFile(outPath, []byte(text), 0o755); err != nil {
		t.Fatalf("write test install copy: %v", err)
	}
	return outPath, []byte(text)
}

type tarItem struct {
	Name     string
	Typeflag byte
	Body     []byte
	Linkname string
	Mode     int64
}

func buildTarGz(t *testing.T, items []tarItem) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, it := range items {
		mode := it.Mode
		if mode == 0 {
			if it.Typeflag == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		tf := it.Typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     it.Name,
			Typeflag: tf,
			Mode:     mode,
			Size:     int64(len(it.Body)),
			Linkname: it.Linkname,
		}
		if tf == tar.TypeDir || tf == tar.TypeSymlink || tf == tar.TypeLink {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar write header %s: %v", it.Name, err)
		}
		if tf == tar.TypeReg && len(it.Body) > 0 {
			if _, err := tw.Write(it.Body); err != nil {
				t.Fatalf("tar write body %s: %v", it.Name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func makeStandardReleaseTarball(t *testing.T, topDir, version, edition, arch string, tamperInnerSum bool, notices ...tarItem) []byte {
	t.Helper()
	realInstallServer, err := os.ReadFile("install-server.sh")
	if err != nil {
		t.Fatalf("read deploy/install-server.sh: %v", err)
	}
	fakeServer := []byte(fmt.Sprintf(`#!/usr/bin/env bash
if [ "${1:-}" = "version" ] && [ "${2:-}" = "--json" ]; then
  printf '{"version":"%s","commit":"test1234","edition":"%s","os":"linux","arch":"%s","license_public_key_fingerprint":"00"}\n'
  exit 0
fi
exit 0
`, version, edition, arch))
	fakeAgentAMD64 := []byte("#!/usr/bin/env bash\necho agent-amd64\n")
	fakeAgentARM64 := []byte("#!/usr/bin/env bash\necho agent-arm64\n")

	serverSum := fmt.Sprintf("%s  opshub-server\n", sha256Hex(fakeServer))
	agentAMD64Sum := fmt.Sprintf("%s  opshub-agent-linux-amd64\n", sha256Hex(fakeAgentAMD64))
	agentARM64Sum := fmt.Sprintf("%s  opshub-agent-linux-arm64\n", sha256Hex(fakeAgentARM64))

	installHash := sha256Hex(realInstallServer)
	if tamperInnerSum {
		installHash = strings.Repeat("0", 64)
	}
	shaSums := strings.Join([]string{
		fmt.Sprintf("%s  agents/opshub-agent-linux-amd64", sha256Hex(fakeAgentAMD64)),
		fmt.Sprintf("%s  agents/opshub-agent-linux-amd64.sha256", sha256Hex([]byte(agentAMD64Sum))),
		fmt.Sprintf("%s  agents/opshub-agent-linux-arm64", sha256Hex(fakeAgentARM64)),
		fmt.Sprintf("%s  agents/opshub-agent-linux-arm64.sha256", sha256Hex([]byte(agentARM64Sum))),
		fmt.Sprintf("%s  install-server.sh", installHash),
		fmt.Sprintf("%s  opshub-server", sha256Hex(fakeServer)),
		fmt.Sprintf("%s  opshub-server.sha256", sha256Hex([]byte(serverSum))),
	}, "\n") + "\n"

	prefix := ""
	if topDir != "" {
		prefix = topDir + "/"
	}
	items := []tarItem{}
	if topDir != "" {
		items = append(items, tarItem{Name: topDir + "/", Typeflag: tar.TypeDir, Mode: 0o755})
	}
	for _, notice := range notices {
		shaSums += fmt.Sprintf("%s  %s\n", sha256Hex(notice.Body), notice.Name)
		notice.Name = prefix + notice.Name
		items = append(items, notice)
	}
	items = append(items,
		tarItem{Name: prefix + "agents/", Typeflag: tar.TypeDir, Mode: 0o755},
		tarItem{Name: prefix + "opshub-server", Body: fakeServer, Mode: 0o755},
		tarItem{Name: prefix + "opshub-server.sha256", Body: []byte(serverSum), Mode: 0o644},
		tarItem{Name: prefix + "install-server.sh", Body: realInstallServer, Mode: 0o755},
		tarItem{Name: prefix + "agents/opshub-agent-linux-amd64", Body: fakeAgentAMD64, Mode: 0o755},
		tarItem{Name: prefix + "agents/opshub-agent-linux-amd64.sha256", Body: []byte(agentAMD64Sum), Mode: 0o644},
		tarItem{Name: prefix + "agents/opshub-agent-linux-arm64", Body: fakeAgentARM64, Mode: 0o755},
		tarItem{Name: prefix + "agents/opshub-agent-linux-arm64.sha256", Body: []byte(agentARM64Sum), Mode: 0o644},
		tarItem{Name: prefix + "SHA256SUMS", Body: []byte(shaSums), Mode: 0o644},
	)
	return buildTarGz(t, items)
}

type ceBootstrapEnv struct {
	root          string
	mockBin       string
	tmpDir        string
	binPath       string
	unitPath      string
	envDir        string
	envFile       string
	dataDir       string
	systemdDir    string
	caCertFile    string
	pub           ed25519.PublicKey
	priv          ed25519.PrivateKey
	opensslDir    string
	bootstrapAddr string
	setupRequired atomic.Bool
}

func (e *ceBootstrapEnv) setSetupRequired(v bool) {
	e.setupRequired.Store(v)
}

func newCEBootstrapEnv(t *testing.T) *ceBootstrapEnv {
	t.Helper()
	opensslDir := findCapableOpenSSLDir(t)
	root := t.TempDir()
	mockBin := filepath.Join(root, "mockbin")
	tmpDir := filepath.Join(root, "tmp")
	dataDir := filepath.Join(root, "data")
	envDir := filepath.Join(root, "etc-opshub")
	unitDir := filepath.Join(root, "systemd")
	binDir := filepath.Join(root, "usr-local-bin")
	systemdDir := filepath.Join(root, "run-systemd-system")
	for _, d := range []string{mockBin, tmpDir, dataDir, unitDir, binDir, systemdDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	env := &ceBootstrapEnv{
		root:       root,
		mockBin:    mockBin,
		tmpDir:     tmpDir,
		binPath:    filepath.Join(binDir, "opshub-server"),
		unitPath:   filepath.Join(unitDir, "opshub-server.service"),
		envDir:     envDir,
		envFile:    filepath.Join(envDir, "opshub-server.env"),
		dataDir:    dataDir,
		systemdDir: systemdDir,
		pub:        pub,
		priv:       priv,
		opensslDir: opensslDir,
	}
	env.setupRequired.Store(true)

	// Default mocks for Linux x86_64 root + systemd
	env.writeMock(t, "uname", "#!/usr/bin/env bash\ncase \"${1:-}\" in\n  -s) echo Linux ;;\n  -m) echo x86_64 ;;\n  *) echo Linux ;;\nesac\n")
	env.writeMock(t, "id", "#!/usr/bin/env bash\necho 0\n")
	env.writeMock(t, "systemctl", "#!/usr/bin/env bash\ncase \"${1:-}\" in\n  is-active) exit 0 ;;\n  show) echo active; exit 0 ;;\n  *) exit 0 ;;\nesac\n")
	env.writeMock(t, "journalctl", "#!/usr/bin/env bash\nexit 0\n")

	bsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/public/bootstrap" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"edition":"ce","setup_required":%t}`, env.setupRequired.Load())
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(bsSrv.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(bsSrv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	env.bootstrapAddr = "127.0.0.1:" + port

	return env
}

func (e *ceBootstrapEnv) writeMock(t *testing.T, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.mockBin, name), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (e *ceBootstrapEnv) testScript(t *testing.T, releaseBaseURL string) (string, []byte) {
	t.Helper()
	return prepareTestCEInstallScript(t, e.root, e.pub, e.caCertFile, releaseBaseURL)
}

func (e *ceBootstrapEnv) baseEnv(extra ...string) []string {
	pathVal := e.mockBin + ":" + e.opensslDir + ":" + os.Getenv("PATH")
	out := append([]string{}, os.Environ()...)
	out = append(out,
		"PATH="+pathVal,
		"TMPDIR="+e.tmpDir,
		"OPSHUB_BIN="+e.binPath,
		"OPSHUB_UNIT="+e.unitPath,
		"OPSHUB_ENV_DIR="+e.envDir,
		"OPSHUB_ENV_FILE="+e.envFile,
		"OPSHUB_DATA_DIR_DEFAULT="+e.dataDir,
		"OPSHUB_SYSTEMD_CHECK_DIR="+e.systemdDir,
		"OPSHUB_READY_TIMEOUT=5",
	)
	return append(out, extra...)
}

func (e *ceBootstrapEnv) assertNoLeftoverTmp(t *testing.T) {
	t.Helper()
	entries, err := os.ReadDir(e.tmpDir)
	if err != nil {
		t.Fatalf("readdir tmpDir: %v", err)
	}
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), "opshub-ce-install.") {
			t.Fatalf("temporary install directory was not cleaned up: %s", ent.Name())
		}
	}
}

func TestCEBootstrapEmbeddedPubkeyMatchesProduction(t *testing.T) {
	raw, err := os.ReadFile("../install.sh")
	if err != nil {
		t.Fatalf("read ../install.sh: %v", err)
	}
	text := string(raw)

	reHex := regexp.MustCompile(`CE_RELEASE_PUBKEY_HEX="([0-9a-fA-F]{64})"`)
	mHex := reHex.FindStringSubmatch(text)
	if len(mHex) != 2 || mHex[1] != wantCEPubkeyHex {
		t.Fatalf("CE_RELEASE_PUBKEY_HEX mismatch: got %v want %s", mHex, wantCEPubkeyHex)
	}

	reFP := regexp.MustCompile(`CE_RELEASE_PUBKEY_SHA256="([0-9a-fA-F]{64})"`)
	mFP := reFP.FindStringSubmatch(text)
	if len(mFP) != 2 || mFP[1] != wantCEPubkeySHA256 {
		t.Fatalf("CE_RELEASE_PUBKEY_SHA256 mismatch: got %v want %s", mFP, wantCEPubkeySHA256)
	}

	rePEM := regexp.MustCompile(`(?s)CE_RELEASE_PUBKEY_PEM="\$\(cat <<'EOF'\n(-----BEGIN PUBLIC KEY-----\n.*?\n-----END PUBLIC KEY-----)\nEOF`)
	mPEM := rePEM.FindStringSubmatch(text)
	if len(mPEM) != 2 {
		t.Fatalf("failed to extract CE_RELEASE_PUBKEY_PEM from ../install.sh")
	}
	block, _ := pem.Decode([]byte(mPEM[1]))
	if block == nil {
		t.Fatalf("failed to decode CE_RELEASE_PUBKEY_PEM")
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey: %v", err)
	}
	pub, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("expected ed25519.PublicKey, got %T", pubAny)
	}
	wantBytes, err := hex.DecodeString(wantCEPubkeyHex)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub, wantBytes) {
		t.Fatalf("SPKI PEM bytes (%x) != CE 64-hex key (%x)", []byte(pub), wantBytes)
	}
	if gotFP := sha256Hex(pub); gotFP != wantCEPubkeySHA256 {
		t.Fatalf("SHA-256 fingerprint mismatch: got %s want %s", gotFP, wantCEPubkeySHA256)
	}
}

func TestCEBootstrapZeroEELeakageAndZeroTestHooks(t *testing.T) {
	files := []string{
		"../install.sh",
		"INSTALL_BOOTSTRAP_DESIGN.md",
		"../README.md",
	}
	forbiddenGlobal := []string{
		"OPSHUB_TEST_",
		"internal/ee",
		"releases.opshub.enterprise",
		"install-ee",
		"OPSHUB_EE_",
		"490f38b9e0cf63adfdfd74b98957c1985b56bcc8135e3bc391382a3f5cd65ccb",
		"8eb27f9902f9ab3486d9a55e054272e8485778439da58ff3edf6bef14f7fd94a",
		"MCowBQYDK2VwAyEASQ84ueDPY639/XS5iVfBmFtWvMgTXjvDkTgqP1zWXMs=",
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		text := string(raw)
		for _, needle := range forbiddenGlobal {
			if strings.Contains(text, needle) {
				t.Fatalf("CE file %s MUST NOT contain %q", f, needle)
			}
		}
	}
}

// TestCEBootstrapProductionScriptIgnoresOPSHUBTestEnvVars proves at runtime that the
// untouched production ../install.sh completely ignores OPSHUB_TEST_* env vars and enforces
// the hardcoded production CE Ed25519 public key.
func TestCEBootstrapProductionScriptIgnoresOPSHUBTestEnvVars(t *testing.T) {
	e := newCEBootstrapEnv(t)
	tarball := makeStandardReleaseTarball(t, "opshub-v2.1.0-linux-amd64", "v2.1.0", "ce", "amd64", false)

	var mu sync.RWMutex
	var manifestBytes, sigBytes []byte
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		mCopy, sCopy := manifestBytes, sigBytes
		mu.RUnlock()
		switch r.URL.Path {
		case "/gnmsss/opshub/releases/latest/download/manifest.json":
			_, _ = w.Write(mCopy)
		case "/gnmsss/opshub/releases/latest/download/manifest.json.sig":
			_, _ = w.Write(sCopy)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(tlsSrv.Close)

	e.caCertFile = filepath.Join(e.root, "ca.pem")
	writeTLSCACertPEM(t, tlsSrv, e.caCertFile)

	// Write an ephemeral test pubkey PEM file and attempt to inject it via OPSHUB_TEST_*
	der, _ := x509.MarshalPKIXPublicKey(e.pub)
	injectedPEM := filepath.Join(e.root, "injected.pub.pem")
	_ = os.WriteFile(injectedPEM, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600)

	m := map[string]any{
		"schema_version": 1,
		"version":        "v2.1.0",
		"edition":        "ce",
		"artifacts": map[string]any{
			"linux/amd64": map[string]any{
				"os":     "linux",
				"arch":   "amd64",
				"url":    "https://github.com/gnmsss/opshub/releases/download/v2.1.0/opshub-v2.1.0-linux-amd64.tar.gz",
				"sha256": sha256Hex(tarball),
				"size":   len(tarball),
			},
		},
	}
	mb, _ := json.Marshal(m)
	sb := []byte(hex.EncodeToString(ed25519.Sign(e.priv, mb)))
	mu.Lock()
	manifestBytes, sigBytes = mb, sb
	mu.Unlock()

	// Thin curl wrapper only adds --cacert for the local TLS server; untouched ../install.sh runs directly.
	realCurl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal(err)
	}
	e.writeMock(t, "curl", fmt.Sprintf("#!/usr/bin/env bash\nexec %q --cacert %q \"$@\"\n", realCurl, e.caCertFile))

	cmd := exec.Command("bash", "../install.sh", "--mirror", tlsSrv.URL, "--listen", e.bootstrapAddr, "--data", e.dataDir)
	cmd.Env = e.baseEnv(
		"OPSHUB_TEST_RELEASE_PUBKEY_PEM_FILE="+injectedPEM,
		"OPSHUB_TEST_CACERT="+e.caCertFile,
		"OPSHUB_TEST_RELEASE_BASE_URL=http://must-be-ignored.invalid",
	)
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "signature verification FAILED") {
		t.Fatalf("real production ../install.sh MUST reject test-key signature even when OPSHUB_TEST_* env vars are set; err=%v out:\n%s", err, string(out))
	}
	e.assertNoLeftoverTmp(t)
}

func TestCEBootstrapCurlPipeBashZeroArgsArgsMirrorAndAwkFallback(t *testing.T) {
	env := newCEBootstrapEnv(t)
	tarball := makeStandardReleaseTarball(t, "opshub-v2.1.0-linux-amd64", "v2.1.0", "ce", "amd64", false)
	var tlsSrv *httptest.Server
	var mu sync.RWMutex
	var manifestBytes, sigBytes []byte

	tlsSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		mCopy := manifestBytes
		sCopy := sigBytes
		mu.RUnlock()
		switch r.URL.Path {
		case "/releases/latest/download/manifest.json",
			"/releases/download/v2.1.0/manifest.json",
			"/gnmsss/opshub/releases/latest/download/manifest.json":
			_, _ = w.Write(mCopy)
		case "/releases/latest/download/manifest.json.sig",
			"/releases/download/v2.1.0/manifest.json.sig",
			"/gnmsss/opshub/releases/latest/download/manifest.json.sig":
			_, _ = w.Write(sCopy)
		case "/releases/download/v2.1.0/opshub-v2.1.0-linux-amd64.tar.gz",
			"/gnmsss/opshub/releases/download/v2.1.0/opshub-v2.1.0-linux-amd64.tar.gz":
			_, _ = w.Write(tarball)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(tlsSrv.Close)

	env.caCertFile = filepath.Join(env.root, "ca.pem")
	writeTLSCACertPEM(t, tlsSrv, env.caCertFile)

	manifestObj := map[string]any{
		"schema_version": 1,
		"version":        "v2.1.0",
		"edition":        "ce",
		"artifacts": map[string]any{
			"linux/amd64": map[string]any{
				"os":     "linux",
				"arch":   "amd64",
				"url":    tlsSrv.URL + "/releases/download/v2.1.0/opshub-v2.1.0-linux-amd64.tar.gz?a=1&b=2",
				"sha256": sha256Hex(tarball),
				"size":   len(tarball),
			},
		},
	}
	mu.Lock()
	// json.MarshalIndent escapes '&' as '\u0026' — exercises P2-1 awk \u00XX decoding too!
	manifestBytes, _ = json.MarshalIndent(manifestObj, "", "  ")
	sigBytes = []byte(hex.EncodeToString(ed25519.Sign(env.priv, manifestBytes)) + "\n")
	mu.Unlock()

	// Subtest 1: Zero-arg `curl | bash` defaults to --listen :8080 and prints Setup URL + Setup Token!
	t.Run("ZeroArgsDefaultsToListen8080AndPrintsSetupToken", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.caCertFile = env.caCertFile
		e.pub = env.pub
		_, scriptBytes := e.testScript(t, tlsSrv.URL+"/releases")

		wantToken := "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
		if err := os.WriteFile(filepath.Join(e.dataDir, "setup.token"), []byte(wantToken+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		realCurl, err := exec.LookPath("curl")
		if err != nil {
			t.Fatal(err)
		}
		e.writeMock(t, "curl", fmt.Sprintf(`#!/usr/bin/env bash
for arg in "$@"; do
  if [ "$arg" = "http://127.0.0.1:8080/api/public/bootstrap" ]; then
    printf '{"edition":"ce","setup_required":true}'
    exit 0
  fi
done
exec %q "$@"
`, realCurl))

		cmd := exec.Command("bash")
		cmd.Stdin = bytes.NewReader(scriptBytes)
		cmd.Env = e.baseEnv("OPSHUB_DISPLAY_HOST=192.0.2.10")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("zero-arg pipe install failed: %v\noutput:\n%s", err, string(out))
		}
		outStr := string(out)
		if !strings.Contains(outStr, "http://192.0.2.10:8080/setup") {
			t.Fatalf("expected Setup URL with :8080 and host IP in output:\n%s", outStr)
		}
		if !strings.Contains(outStr, "Setup Token: "+wantToken) {
			t.Fatalf("expected one-time Setup Token in output:\n%s", outStr)
		}
		unitRaw, err := os.ReadFile(e.unitPath)
		if err != nil {
			t.Fatalf("read unit: %v", err)
		}
		if !strings.Contains(string(unitRaw), "--listen :8080") {
			t.Fatalf("expected default --listen :8080 in unit:\n%s", string(unitRaw))
		}
		e.assertNoLeftoverTmp(t)
	})

	// Subtest 2: Piped `bash -s -- --version v2.1.0 ... --auto-init` + relative TMPDIR canonicalization (P2-3)
	t.Run("PipedWithExplicitArgsAutoInitAndRelativeTMPDIR", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.caCertFile = env.caCertFile
		e.pub = env.pub
		e.setSetupRequired(false)
		_, scriptBytes := e.testScript(t, tlsSrv.URL+"/releases")

		relTmp := filepath.Join(e.root, "reltmp")
		_ = os.MkdirAll(relTmp, 0o755)

		cmd := exec.Command("bash", "-s", "--",
			"--version", "v2.1.0",
			"--listen", e.bootstrapAddr,
			"--data", e.dataDir,
			"--auto-init",
		)
		cmd.Dir = e.root
		cmd.Stdin = bytes.NewReader(scriptBytes)
		cmd.Env = e.baseEnv("TMPDIR=./reltmp")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("piped install with relative TMPDIR failed: %v\noutput:\n%s", err, string(out))
		}
		unitRaw, err := os.ReadFile(e.unitPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(unitRaw), "--auto-init") || !strings.Contains(string(unitRaw), "--listen "+e.bootstrapAddr) {
			t.Fatalf("forwarded args missing from systemd unit:\n%s", string(unitRaw))
		}
		entries, _ := os.ReadDir(relTmp)
		if len(entries) != 0 {
			t.Fatalf("relative TMPDIR not cleaned up: %v", entries)
		}
	})

	// Subtest 3: Pure POSIX awk JSON parser fallback (without python3 in PATH, including \u0026 decoding!)
	t.Run("AwkJSONParserWithoutPython3AndUnicodeEscape", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.caCertFile = env.caCertFile
		e.pub = env.pub
		e.setSetupRequired(false)
		scriptPath, _ := e.testScript(t, tlsSrv.URL+"/releases")

		noPyDir := filepath.Join(e.root, "nopybin")
		if err := os.MkdirAll(noPyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		tools := []string{"bash", "curl", "tar", "awk", "sed", "grep", "tr", "wc", "mktemp", "chmod", "cp", "rm", "mkdir", "cat", "base64", "install", "dirname", "seq", "sleep", "env", "ps", "hostname", "shasum"}
		for _, tool := range tools {
			if p, err := exec.LookPath(tool); err == nil {
				_ = os.Symlink(p, filepath.Join(noPyDir, tool))
			}
		}
		if p, err := exec.LookPath("sha256sum"); err == nil {
			_ = os.Symlink(p, filepath.Join(noPyDir, "sha256sum"))
		}
		_ = os.Symlink(filepath.Join(e.opensslDir, "openssl"), filepath.Join(noPyDir, "openssl"))

		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = []string{
			"PATH=" + e.mockBin + ":" + noPyDir,
			"TMPDIR=" + e.tmpDir,
			"OPSHUB_BIN=" + e.binPath,
			"OPSHUB_UNIT=" + e.unitPath,
			"OPSHUB_ENV_DIR=" + e.envDir,
			"OPSHUB_ENV_FILE=" + e.envFile,
			"OPSHUB_DATA_DIR_DEFAULT=" + e.dataDir,
			"OPSHUB_SYSTEMD_CHECK_DIR=" + e.systemdDir,
			"OPSHUB_READY_TIMEOUT=5",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("awk-only install failed: %v\noutput:\n%s", err, string(out))
		}
		e.assertNoLeftoverTmp(t)
	})

	// Subtest 4: HTTPS mirror rewrite + HTTP mirror rejection + multiline version rejection (P2-2)
	t.Run("HTTPSMirrorAllowedHTTPMirrorAndMultilineVersionRejected", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.caCertFile = env.caCertFile
		e.pub = env.pub
		e.setSetupRequired(false)
		// Keep default https://github.com/gnmsss/opshub/releases so --mirror rewrites it!
		scriptPath, _ := e.testScript(t, "")

		ghManifest := map[string]any{
			"schema_version": 1,
			"version":        "v2.1.0",
			"edition":        "ce",
			"artifacts": map[string]any{
				"linux/amd64": map[string]any{
					"os":     "linux",
					"arch":   "amd64",
					"url":    "https://github.com/gnmsss/opshub/releases/download/v2.1.0/opshub-v2.1.0-linux-amd64.tar.gz",
					"sha256": sha256Hex(tarball),
					"size":   len(tarball),
				},
			},
		}
		mu.Lock()
		origManifest := manifestBytes
		origSig := sigBytes
		manifestBytes, _ = json.Marshal(ghManifest)
		sigBytes = []byte(hex.EncodeToString(ed25519.Sign(env.priv, manifestBytes)))
		mu.Unlock()
		t.Cleanup(func() {
			mu.Lock()
			manifestBytes = origManifest
			sigBytes = origSig
			mu.Unlock()
		})

		// Reject multiline OPSHUB_VERSION (P2-2)
		badVerCmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr)
		badVerCmd.Env = e.baseEnv("OPSHUB_VERSION=v2.1.0\n/../../evil")
		if out, err := badVerCmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "single-line semver") {
			t.Fatalf("expected multiline version rejection, err=%v out:\n%s", err, string(out))
		}

		// Reject http:// mirror
		badCmd := exec.Command("bash", scriptPath, "--mirror", "http://evil.example.com", "--listen", e.bootstrapAddr)
		badCmd.Env = e.baseEnv()
		if out, err := badCmd.CombinedOutput(); err == nil {
			t.Fatalf("expected http:// mirror to fail, output:\n%s", string(out))
		}

		// Accept https:// mirror
		goodCmd := exec.Command("bash", scriptPath, "--mirror", tlsSrv.URL, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		goodCmd.Env = e.baseEnv()
		if out, err := goodCmd.CombinedOutput(); err != nil {
			t.Fatalf("https:// mirror install failed: %v\noutput:\n%s", err, string(out))
		}
		e.assertNoLeftoverTmp(t)
	})
}

func TestCEBootstrapPlatformArchSystemdAndVerifierFailClosed(t *testing.T) {
	t.Run("LinuxARM64Selected", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.setSetupRequired(false)
		e.writeMock(t, "uname", "#!/usr/bin/env bash\ncase \"${1:-}\" in\n  -s) echo Linux ;;\n  -m) echo aarch64 ;;\n  *) echo Linux ;;\nesac\n")

		tarARM64 := makeStandardReleaseTarball(t, "opshub-v2.1.0-linux-arm64", "v2.1.0", "ce", "arm64", false)
		var mu sync.RWMutex
		var manifestBytes, sigBytes []byte
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.RLock()
			mCopy, sCopy := manifestBytes, sigBytes
			mu.RUnlock()
			switch r.URL.Path {
			case "/releases/latest/download/manifest.json":
				_, _ = w.Write(mCopy)
			case "/releases/latest/download/manifest.json.sig":
				_, _ = w.Write(sCopy)
			case "/releases/download/v2.1.0/opshub-v2.1.0-linux-arm64.tar.gz":
				_, _ = w.Write(tarARM64)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(tlsSrv.Close)
		e.caCertFile = filepath.Join(e.root, "ca.pem")
		writeTLSCACertPEM(t, tlsSrv, e.caCertFile)

		mObj := map[string]any{
			"schema_version": 1,
			"version":        "v2.1.0",
			"edition":        "ce",
			"artifacts": map[string]any{
				"linux/arm64": map[string]any{
					"os":     "linux",
					"arch":   "arm64",
					"url":    tlsSrv.URL + "/releases/download/v2.1.0/opshub-v2.1.0-linux-arm64.tar.gz",
					"sha256": sha256Hex(tarARM64),
					"size":   len(tarARM64),
				},
			},
		}
		mb, _ := json.Marshal(mObj)
		sb := []byte(hex.EncodeToString(ed25519.Sign(e.priv, mb)))
		mu.Lock()
		manifestBytes, sigBytes = mb, sb
		mu.Unlock()

		scriptPath, _ := e.testScript(t, tlsSrv.URL+"/releases")
		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("arm64 install failed: %v\noutput:\n%s", err, string(out))
		}
		verOut, err := exec.Command(e.binPath, "version", "--json").Output()
		if err != nil || !strings.Contains(string(verOut), `"arch":"arm64"`) {
			t.Fatalf("expected installed arm64 binary, got %q err=%v", string(verOut), err)
		}
		e.assertNoLeftoverTmp(t)
	})

	t.Run("RejectsNonLinuxOS", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.writeMock(t, "uname", "#!/usr/bin/env bash\ncase \"${1:-}\" in\n  -s) echo Darwin ;;\n  -m) echo arm64 ;;\nesac\n")
		cmd := exec.Command("bash", "../install.sh")
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "only supports Linux") {
			t.Fatalf("expected non-Linux rejection, err=%v out:\n%s", err, string(out))
		}
	})

	t.Run("RejectsUnsupportedArch", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.writeMock(t, "uname", "#!/usr/bin/env bash\ncase \"${1:-}\" in\n  -s) echo Linux ;;\n  -m) echo mips64 ;;\nesac\n")
		cmd := exec.Command("bash", "../install.sh")
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "only supports Linux amd64 and arm64") {
			t.Fatalf("expected unsupported arch rejection, err=%v out:\n%s", err, string(out))
		}
	})

	t.Run("RejectsMissingSystemd", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		_ = os.RemoveAll(e.systemdDir)
		e.writeMock(t, "ps", "#!/usr/bin/env bash\necho init\n")
		cmd := exec.Command("bash", "../install.sh")
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "systemd is required") {
			t.Fatalf("expected missing systemd rejection, err=%v out:\n%s", err, string(out))
		}
	})

	t.Run("FailClosedWithoutEd25519Verifier", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.writeMock(t, "openssl", "#!/usr/bin/env bash\necho 'pkeyutl: Unknown option -rawin' >&2\nexit 1\n")
		e.writeMock(t, "python3", "#!/usr/bin/env bash\nexit 1\n")
		cmd := exec.Command("bash", "../install.sh")
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "no PureEd25519 signature verification tool") {
			t.Fatalf("expected fail-closed verifier error, err=%v out:\n%s", err, string(out))
		}
		e.assertNoLeftoverTmp(t)
	})
}

func TestCEBootstrapSignatureFormatsAndTamperRejection(t *testing.T) {
	tarball := makeStandardReleaseTarball(t, "opshub-v2.1.0-linux-amd64", "v2.1.0", "ce", "amd64", false)
	tamperedTarball := append([]byte(nil), tarball...)
	tamperedTarball[len(tamperedTarball)-1] ^= 0xff

	var mu sync.RWMutex
	var manifestBytes, sigBytes, serveTarball []byte
	setServed := func(m, s, tb []byte) {
		mu.Lock()
		manifestBytes, sigBytes, serveTarball = m, s, tb
		mu.Unlock()
	}
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		mCopy, sCopy, tCopy := manifestBytes, sigBytes, serveTarball
		mu.RUnlock()
		switch r.URL.Path {
		case "/releases/latest/download/manifest.json",
			"/releases/download/v2.2.0-rc.1/manifest.json":
			_, _ = w.Write(mCopy)
		case "/releases/latest/download/manifest.json.sig",
			"/releases/download/v2.2.0-rc.1/manifest.json.sig":
			_, _ = w.Write(sCopy)
		case "/releases/download/v2.1.0/opshub-v2.1.0-linux-amd64.tar.gz":
			_, _ = w.Write(tCopy)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(tlsSrv.Close)

	makeValidManifest := func(ver, edition string, tb []byte) []byte {
		m := map[string]any{
			"schema_version": 1,
			"version":        ver,
			"edition":        edition,
			"artifacts": map[string]any{
				"linux/amd64": map[string]any{
					"os":     "linux",
					"arch":   "amd64",
					"url":    tlsSrv.URL + "/releases/download/v2.1.0/opshub-v2.1.0-linux-amd64.tar.gz",
					"sha256": sha256Hex(tb),
					"size":   len(tb),
				},
			},
		}
		b, _ := json.Marshal(m)
		return b
	}

	for _, tc := range []struct {
		name  string
		encFn func(rawSig []byte) []byte
	}{
		{"Hex128", func(s []byte) []byte { return []byte(hex.EncodeToString(s) + "\n") }},
		{"StdBase64", func(s []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(s) + "\n") }},
		{"RawURLBase64", func(s []byte) []byte { return []byte(base64.RawURLEncoding.EncodeToString(s)) }},
		{"Raw64Bytes", func(s []byte) []byte { return append([]byte(nil), s...) }},
	} {
		t.Run("SigFormat_"+tc.name, func(t *testing.T) {
			e := newCEBootstrapEnv(t)
			e.setSetupRequired(false)
			e.caCertFile = filepath.Join(e.root, "ca.pem")
			writeTLSCACertPEM(t, tlsSrv, e.caCertFile)

			m := makeValidManifest("v2.1.0", "ce", tarball)
			setServed(m, tc.encFn(ed25519.Sign(e.priv, m)), tarball)

			scriptPath, _ := e.testScript(t, tlsSrv.URL+"/releases")
			cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
			cmd.Env = e.baseEnv()
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("sig format %s failed: %v\noutput:\n%s", tc.name, err, string(out))
			}
			e.assertNoLeftoverTmp(t)
		})
	}

	t.Run("RejectsTamperedManifest", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.caCertFile = filepath.Join(e.root, "ca.pem")
		writeTLSCACertPEM(t, tlsSrv, e.caCertFile)

		orig := makeValidManifest("v2.1.0", "ce", tarball)
		setServed(bytes.Replace(orig, []byte(`"v2.1.0"`), []byte(`"v2.1.1"`), 1), []byte(hex.EncodeToString(ed25519.Sign(e.priv, orig))), tarball)

		scriptPath, _ := e.testScript(t, tlsSrv.URL+"/releases")
		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "signature verification FAILED") {
			t.Fatalf("expected signature verification failure, err=%v out:\n%s", err, string(out))
		}
		e.assertNoLeftoverTmp(t)
	})

	t.Run("RejectsTamperedSig", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.caCertFile = filepath.Join(e.root, "ca.pem")
		writeTLSCACertPEM(t, tlsSrv, e.caCertFile)

		m := makeValidManifest("v2.1.0", "ce", tarball)
		rawSig := ed25519.Sign(e.priv, m)
		rawSig[0] ^= 0x01
		setServed(m, []byte(hex.EncodeToString(rawSig)), tarball)

		scriptPath, _ := e.testScript(t, tlsSrv.URL+"/releases")
		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "signature verification FAILED") {
			t.Fatalf("expected signature failure on tampered sig, err=%v out:\n%s", err, string(out))
		}
		e.assertNoLeftoverTmp(t)
	})

	t.Run("RejectsTamperedArchiveSHA256", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.caCertFile = filepath.Join(e.root, "ca.pem")
		writeTLSCACertPEM(t, tlsSrv, e.caCertFile)

		m := makeValidManifest("v2.1.0", "ce", tarball)
		setServed(m, []byte(hex.EncodeToString(ed25519.Sign(e.priv, m))), tamperedTarball)

		scriptPath, _ := e.testScript(t, tlsSrv.URL+"/releases")
		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "SHA-256 mismatch") {
			t.Fatalf("expected archive SHA-256 mismatch, err=%v out:\n%s", err, string(out))
		}
		e.assertNoLeftoverTmp(t)
	})

	t.Run("RejectsTruncatedArchiveSize", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.caCertFile = filepath.Join(e.root, "ca.pem")
		writeTLSCACertPEM(t, tlsSrv, e.caCertFile)

		m := makeValidManifest("v2.1.0", "ce", tarball)
		setServed(m, []byte(hex.EncodeToString(ed25519.Sign(e.priv, m))), tarball[:len(tarball)/2])

		scriptPath, _ := e.testScript(t, tlsSrv.URL+"/releases")
		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "size mismatch") {
			t.Fatalf("expected archive size mismatch, err=%v out:\n%s", err, string(out))
		}
		e.assertNoLeftoverTmp(t)
	})

	t.Run("RejectsTamperedInnerSHA256SUMS", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.caCertFile = filepath.Join(e.root, "ca.pem")
		writeTLSCACertPEM(t, tlsSrv, e.caCertFile)

		badInner := makeStandardReleaseTarball(t, "opshub-v2.1.0-linux-amd64", "v2.1.0", "ce", "amd64", true)
		m := makeValidManifest("v2.1.0", "ce", badInner)
		setServed(m, []byte(hex.EncodeToString(ed25519.Sign(e.priv, m))), badInner)

		scriptPath, _ := e.testScript(t, tlsSrv.URL+"/releases")
		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "inner checksum verification failed") {
			t.Fatalf("expected inner SHA256SUMS failure, err=%v out:\n%s", err, string(out))
		}
		e.assertNoLeftoverTmp(t)
	})

	t.Run("TruncatedScriptNeverExecutes", func(t *testing.T) {
		raw, err := os.ReadFile("../install.sh")
		if err != nil {
			t.Fatal(err)
		}
		idx := bytes.LastIndex(raw, []byte("\nmain "))
		if idx <= 0 {
			t.Fatal("install.sh must end with main \"$@\"")
		}
		truncated := raw[:idx]
		e := newCEBootstrapEnv(t)
		cmd := exec.Command("bash")
		cmd.Stdin = bytes.NewReader(truncated)
		cmd.Env = e.baseEnv()
		out, _ := cmd.CombinedOutput()
		if _, err := os.Stat(e.binPath); !os.IsNotExist(err) {
			t.Fatalf("truncated script must not install anything; output:\n%s", string(out))
		}
	})

	t.Run("PrereleaseRejectedByDefault", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.setSetupRequired(false)
		e.caCertFile = filepath.Join(e.root, "ca.pem")
		writeTLSCACertPEM(t, tlsSrv, e.caCertFile)

		preTar := makeStandardReleaseTarball(t, "opshub-v2.2.0-rc.1-linux-amd64", "v2.2.0-rc.1", "ce", "amd64", false)
		m := makeValidManifest("v2.2.0-rc.1", "ce", preTar)
		setServed(m, []byte(hex.EncodeToString(ed25519.Sign(e.priv, m))), preTar)

		scriptPath, _ := e.testScript(t, tlsSrv.URL+"/releases")

		cmd1 := exec.Command("bash", scriptPath, "--version", "v2.2.0-rc.1", "--listen", e.bootstrapAddr)
		cmd1.Env = e.baseEnv()
		if out, err := cmd1.CombinedOutput(); err == nil || !strings.Contains(string(out), "pre-release") {
			t.Fatalf("expected prerelease rejection on --version, err=%v out:\n%s", err, string(out))
		}

		cmd2 := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr)
		cmd2.Env = e.baseEnv()
		if out, err := cmd2.CombinedOutput(); err == nil || !strings.Contains(string(out), "pre-release") {
			t.Fatalf("expected prerelease rejection on manifest, err=%v out:\n%s", err, string(out))
		}

		cmd3 := exec.Command("bash", scriptPath, "--version", "v2.2.0-rc.1", "--allow-prerelease", "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd3.Env = e.baseEnv()
		if out, err := cmd3.CombinedOutput(); err != nil {
			t.Fatalf("expected --allow-prerelease to succeed, err=%v out:\n%s", err, string(out))
		}
		e.assertNoLeftoverTmp(t)
	})
}

func TestCEBootstrapEditionAndTarSecurityGuards(t *testing.T) {
	var mu sync.RWMutex
	var manifestBytes, sigBytes, serveTarball []byte
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		mCopy, sCopy, tCopy := manifestBytes, sigBytes, serveTarball
		mu.RUnlock()
		switch r.URL.Path {
		case "/releases/latest/download/manifest.json":
			_, _ = w.Write(mCopy)
		case "/releases/latest/download/manifest.json.sig":
			_, _ = w.Write(sCopy)
		case "/releases/download/v2.1.0/pkg.tar.gz":
			_, _ = w.Write(tCopy)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(tlsSrv.Close)

	runCase := func(t *testing.T, edition string, tb []byte, wantErrSubstr string) {
		t.Helper()
		e := newCEBootstrapEnv(t)
		e.caCertFile = filepath.Join(e.root, "ca.pem")
		writeTLSCACertPEM(t, tlsSrv, e.caCertFile)

		m := map[string]any{
			"schema_version": 1,
			"version":        "v2.1.0",
			"edition":        edition,
			"artifacts": map[string]any{
				"linux/amd64": map[string]any{
					"os":     "linux",
					"arch":   "amd64",
					"url":    tlsSrv.URL + "/releases/download/v2.1.0/pkg.tar.gz",
					"sha256": sha256Hex(tb),
					"size":   len(tb),
				},
			},
		}
		mb, _ := json.Marshal(m)
		sb := []byte(hex.EncodeToString(ed25519.Sign(e.priv, mb)))
		mu.Lock()
		serveTarball = tb
		manifestBytes = mb
		sigBytes = sb
		mu.Unlock()

		scriptPath, _ := e.testScript(t, tlsSrv.URL+"/releases")
		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if wantErrSubstr == "" {
			if err != nil {
				t.Fatalf("expected install to succeed, err=%v output:\n%s", err, string(out))
			}
			if _, err := os.Stat(e.binPath); err != nil {
				t.Fatalf("expected installed binary: %v", err)
			}
			e.assertNoLeftoverTmp(t)
			return
		}
		if err == nil || !strings.Contains(string(out), wantErrSubstr) {
			t.Fatalf("expected failure containing %q, err=%v output:\n%s", wantErrSubstr, err, string(out))
		}
		if _, err := os.Stat(e.binPath); !os.IsNotExist(err) {
			t.Fatalf("blocked install must not write %s", e.binPath)
		}
		e.assertNoLeftoverTmp(t)
	}

	t.Run("CERejectsEEManifest", func(t *testing.T) {
		tb := makeStandardReleaseTarball(t, "opshub-v2.1.0-linux-amd64", "v2.1.0", "ee", "amd64", false)
		runCase(t, "ee", tb, "is not 'ce'")
	})

	t.Run("RejectsAbsolutePathInTar", func(t *testing.T) {
		tb := buildTarGz(t, []tarItem{
			{Name: "/etc/evil", Body: []byte("boom")},
			{Name: "opshub-server", Body: []byte("bin")},
			{Name: "install-server.sh", Body: []byte("#!/bin/sh\n")},
		})
		runCase(t, "ce", tb, "unsafe absolute path")
	})

	t.Run("RejectsDotDotTraversalInTar", func(t *testing.T) {
		tb := buildTarGz(t, []tarItem{
			{Name: "opshub-v2.1.0/../../etc/evil", Body: []byte("boom")},
			{Name: "opshub-v2.1.0/opshub-server", Body: []byte("bin")},
			{Name: "opshub-v2.1.0/install-server.sh", Body: []byte("#!/bin/sh\n")},
		})
		runCase(t, "ce", tb, "path traversal")
	})

	t.Run("RejectsSymlinkInTar", func(t *testing.T) {
		tb := buildTarGz(t, []tarItem{
			{Name: "opshub-server", Body: []byte("bin")},
			{Name: "install-server.sh", Body: []byte("#!/bin/sh\n")},
			{Name: "agents/opshub-agent-linux-amd64", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		})
		runCase(t, "ce", tb, "unsafe tar entry type")
	})

	t.Run("RejectsHardlinkInTar", func(t *testing.T) {
		tb := buildTarGz(t, []tarItem{
			{Name: "opshub-server", Body: []byte("bin")},
			{Name: "install-server.sh", Body: []byte("#!/bin/sh\n")},
			{Name: "agents/opshub-agent-linux-amd64", Typeflag: tar.TypeLink, Linkname: "opshub-server"},
		})
		runCase(t, "ce", tb, "unsafe tar entry type")
	})

	t.Run("RejectsUnexpectedFileInTar", func(t *testing.T) {
		tb := buildTarGz(t, []tarItem{
			{Name: "opshub-server", Body: []byte("bin")},
			{Name: "install-server.sh", Body: []byte("#!/bin/sh\n")},
			{Name: "unexpected-payload.sh", Body: []byte("echo pwn")},
		})
		runCase(t, "ce", tb, "outside release allowlist")
	})

	t.Run("AcceptsChecksummedReleaseNotices", func(t *testing.T) {
		tb := makeStandardReleaseTarball(t, "opshub-v2.1.0-linux-amd64", "v2.1.0", "ce", "amd64", false,
			tarItem{Name: "LICENSE", Body: []byte("license")},
			tarItem{Name: "NOTICE", Body: []byte("notice")},
			tarItem{Name: "third_party/notices/inventory.json", Body: []byte("{}")},
			tarItem{Name: "third_party/notices/go-modules/github.com/module@v1.0.0/LICENSE-3RD-PARTY.md", Body: []byte("module notice")},
			tarItem{Name: "third_party/notices/go-toolchain/go1.26.5/PATENTS", Body: []byte("toolchain notice")},
			tarItem{Name: "third_party/notices/npm/module@1.0.0/LICENSE", Body: []byte("package license")},
		)
		runCase(t, "ce", tb, "")
	})

	t.Run("RejectsDuplicateNoticeEntry", func(t *testing.T) {
		tb := buildTarGz(t, []tarItem{
			{Name: "opshub-server", Body: []byte("bin")},
			{Name: "install-server.sh", Body: []byte("#!/bin/sh\n")},
			{Name: "NOTICE", Body: []byte("notice")},
			{Name: "./NOTICE", Body: []byte("second notice")},
		})
		runCase(t, "ce", tb, "duplicate release archive entry")
	})

	t.Run("RejectsReleaseManifestInsideNotices", func(t *testing.T) {
		tb := buildTarGz(t, []tarItem{
			{Name: "opshub-server", Body: []byte("bin")},
			{Name: "install-server.sh", Body: []byte("#!/bin/sh\n")},
			{Name: "third_party/notices/manifest.json", Body: []byte("{}")},
		})
		runCase(t, "ce", tb, "unexpected file under third_party/notices/")
	})

	t.Run("RejectsNoticeMissingFromSHA256SUMS", func(t *testing.T) {
		server, installer := []byte("bin"), []byte("#!/bin/sh\n")
		sums := fmt.Sprintf("%s  opshub-server\n%s  install-server.sh\n", sha256Hex(server), sha256Hex(installer))
		tb := buildTarGz(t, []tarItem{
			{Name: "opshub-server", Body: server},
			{Name: "install-server.sh", Body: installer},
			{Name: "SHA256SUMS", Body: []byte(sums)},
			{Name: "NOTICE", Body: []byte("notice")},
		})
		runCase(t, "ce", tb, "SHA256SUMS does not cover all release notices")
	})

	t.Run("RejectsAppleDoubleAndDSStoreMetadataInTar", func(t *testing.T) {
		tbDS := buildTarGz(t, []tarItem{
			{Name: "opshub-v2.1.0/opshub-server", Body: []byte("bin")},
			{Name: "opshub-v2.1.0/install-server.sh", Body: []byte("#!/bin/sh\n")},
			{Name: "opshub-v2.1.0/.DS_Store", Body: []byte("mac")},
		})
		runCase(t, "ce", tbDS, "unexpected metadata file")

		tbAD := buildTarGz(t, []tarItem{
			{Name: "opshub-v2.1.0/opshub-server", Body: []byte("bin")},
			{Name: "opshub-v2.1.0/install-server.sh", Body: []byte("#!/bin/sh\n")},
			{Name: "opshub-v2.1.0/._metadata", Body: []byte("mac")},
		})
		runCase(t, "ce", tbAD, "error:")
	})
}

func TestCEBootstrapExistingInstanceProtection(t *testing.T) {
	tarball := makeStandardReleaseTarball(t, "opshub-v2.1.0-linux-amd64", "v2.1.0", "ce", "amd64", false)
	var mu sync.RWMutex
	var manifestBytes, sigBytes []byte
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		mCopy, sCopy := manifestBytes, sigBytes
		mu.RUnlock()
		switch r.URL.Path {
		case "/releases/latest/download/manifest.json":
			_, _ = w.Write(mCopy)
		case "/releases/latest/download/manifest.json.sig":
			_, _ = w.Write(sCopy)
		case "/releases/download/v2.1.0/opshub-v2.1.0-linux-amd64.tar.gz":
			_, _ = w.Write(tarball)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(tlsSrv.Close)

	setupSignedManifest := func(e *ceBootstrapEnv) string {
		e.caCertFile = filepath.Join(e.root, "ca.pem")
		writeTLSCACertPEM(t, tlsSrv, e.caCertFile)
		m := map[string]any{
			"schema_version": 1,
			"version":        "v2.1.0",
			"edition":        "ce",
			"artifacts": map[string]any{
				"linux/amd64": map[string]any{
					"os":     "linux",
					"arch":   "amd64",
					"url":    tlsSrv.URL + "/releases/download/v2.1.0/opshub-v2.1.0-linux-amd64.tar.gz",
					"sha256": sha256Hex(tarball),
					"size":   len(tarball),
				},
			},
		}
		mb, _ := json.Marshal(m)
		sb := []byte(hex.EncodeToString(ed25519.Sign(e.priv, mb)))
		mu.Lock()
		manifestBytes = mb
		sigBytes = sb
		mu.Unlock()
		scriptPath, _ := e.testScript(t, tlsSrv.URL+"/releases")
		return scriptPath
	}

	t.Run("BlocksDifferentVersionOverwrite", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		scriptPath := setupSignedManifest(e)
		origBin := "#!/usr/bin/env bash\necho '{\"version\":\"v2.0.9\",\"edition\":\"ce\",\"os\":\"linux\",\"arch\":\"amd64\"}'\n"
		if err := os.WriteFile(e.binPath, []byte(origBin), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "设置 → 版本、更新与授权") {
			t.Fatalf("expected version-mismatch block with Web UI upgrade hint, err=%v out:\n%s", err, string(out))
		}
		gotBin, _ := os.ReadFile(e.binPath)
		if string(gotBin) != origBin {
			t.Fatalf("existing binary must not be modified on blocked install")
		}
		e.assertNoLeftoverTmp(t)
	})

	t.Run("BlocksLegacyBinaryWithoutVersionJSON", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		scriptPath := setupSignedManifest(e)
		origBin := "#!/usr/bin/env bash\necho 'unknown command: version' >&2\nexit 2\n"
		if err := os.WriteFile(e.binPath, []byte(origBin), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "version --json") {
			t.Fatalf("expected legacy binary rejection, err=%v out:\n%s", err, string(out))
		}
		gotBin, _ := os.ReadFile(e.binPath)
		if string(gotBin) != origBin {
			t.Fatalf("legacy binary must not be modified")
		}
		e.assertNoLeftoverTmp(t)
	})

	t.Run("BlocksCrossEditionEEInstalled", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		scriptPath := setupSignedManifest(e)
		origBin := "#!/usr/bin/env bash\necho '{\"version\":\"v2.1.0\",\"edition\":\"ee\",\"os\":\"linux\",\"arch\":\"amd64\"}'\n"
		if err := os.WriteFile(e.binPath, []byte(origBin), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "cross-edition") {
			t.Fatalf("expected cross-edition block, err=%v out:\n%s", err, string(out))
		}
		gotBin, _ := os.ReadFile(e.binPath)
		if string(gotBin) != origBin {
			t.Fatalf("existing EE binary must not be overwritten by CE installer")
		}
		e.assertNoLeftoverTmp(t)
	})

	// P1-2 regression: non-root running against an unsearchable 0700 root:root data/env dir (mode 0000 here)
	// MUST fail closed instead of misclassifying as EXISTING_FOUND=0!
	t.Run("BlocksNonRootInaccessibleProtectedDataOrEnvDir", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 EACCES test requires non-root euid")
		}
		e := newCEBootstrapEnv(t)
		scriptPath := setupSignedManifest(e)
		e.writeMock(t, "id", "#!/usr/bin/env bash\necho 1000\n")

		// Seed a hidden config inside $DATA and lock $DATA to 0000 (simulating 0700 root:root for non-root user)
		_ = os.WriteFile(filepath.Join(e.dataDir, "config.yaml"), []byte("initialized: true\n"), 0o600)
		if err := os.Chmod(e.dataDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(e.dataDir, 0o700) })

		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "EACCES") {
			t.Fatalf("expected non-root EACCES fail-closed guard on protected dir, err=%v out:\n%s", err, string(out))
		}
		if _, statErr := os.Stat(e.binPath); !os.IsNotExist(statErr) {
			t.Fatalf("blocked non-root EACCES install must not write %s", e.binPath)
		}
		e.assertNoLeftoverTmp(t)
	})

	t.Run("AllowsSameVersionIdempotentReinstallExternalPG", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.setSetupRequired(false)
		scriptPath := setupSignedManifest(e)

		origBin := "#!/usr/bin/env bash\necho '{\"version\":\"v2.1.0\",\"edition\":\"ce\",\"os\":\"linux\",\"arch\":\"amd64\"}'\n"
		if err := os.WriteFile(e.binPath, []byte(origBin), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(e.envDir, 0o700); err != nil {
			t.Fatal(err)
		}
		wantEnv := "OPSHUB_DB_DRIVER=postgres\nOPSHUB_DB_DSN=postgres://opshub:secret@10.0.0.5:5432/opshub?sslmode=require\n"
		if err := os.WriteFile(e.envFile, []byte(wantEnv), 0o600); err != nil {
			t.Fatal(err)
		}
		wantCfg := "initialized: true\ndb_driver: postgres\n"
		wantKey := "0123456789abcdef0123456789abcdef"
		wantNode := "node-ce-1"
		_ = os.WriteFile(filepath.Join(e.dataDir, "config.yaml"), []byte(wantCfg), 0o600)
		_ = os.WriteFile(filepath.Join(e.dataDir, "secret.key"), []byte(wantKey), 0o600)
		_ = os.WriteFile(filepath.Join(e.dataDir, "node.id"), []byte(wantNode), 0o600)

		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("same-version idempotent reinstall failed: %v\noutput:\n%s", err, string(out))
		}
		if got, _ := os.ReadFile(e.envFile); string(got) != wantEnv {
			t.Fatalf("env file modified on reinstall: got %q", string(got))
		}
		if got, _ := os.ReadFile(filepath.Join(e.dataDir, "config.yaml")); string(got) != wantCfg {
			t.Fatalf("config.yaml modified")
		}
		if got, _ := os.ReadFile(filepath.Join(e.dataDir, "secret.key")); string(got) != wantKey {
			t.Fatalf("secret.key modified")
		}
		if got, _ := os.ReadFile(filepath.Join(e.dataDir, "node.id")); string(got) != wantNode {
			t.Fatalf("node.id modified")
		}
		if _, err := os.Stat(filepath.Join(e.dataDir, "opshub.db")); !os.IsNotExist(err) {
			t.Fatalf("external PG reinstall must not create local opshub.db")
		}
		e.assertNoLeftoverTmp(t)
	})
}

func TestCEBootstrapSudoHandling(t *testing.T) {
	tarball := makeStandardReleaseTarball(t, "opshub-v2.1.0-linux-amd64", "v2.1.0", "ce", "amd64", false)
	var mu sync.RWMutex
	var manifestBytes, sigBytes []byte
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		mCopy, sCopy := manifestBytes, sigBytes
		mu.RUnlock()
		switch r.URL.Path {
		case "/releases/latest/download/manifest.json":
			_, _ = w.Write(mCopy)
		case "/releases/latest/download/manifest.json.sig":
			_, _ = w.Write(sCopy)
		case "/releases/download/v2.1.0/opshub-v2.1.0-linux-amd64.tar.gz":
			_, _ = w.Write(tarball)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(tlsSrv.Close)

	setManifest := func(e *ceBootstrapEnv) string {
		e.caCertFile = filepath.Join(e.root, "ca.pem")
		writeTLSCACertPEM(t, tlsSrv, e.caCertFile)
		m := map[string]any{
			"schema_version": 1,
			"version":        "v2.1.0",
			"edition":        "ce",
			"artifacts": map[string]any{
				"linux/amd64": map[string]any{
					"os":     "linux",
					"arch":   "amd64",
					"url":    tlsSrv.URL + "/releases/download/v2.1.0/opshub-v2.1.0-linux-amd64.tar.gz",
					"sha256": sha256Hex(tarball),
					"size":   len(tarball),
				},
			},
		}
		mb, _ := json.Marshal(m)
		sb := []byte(hex.EncodeToString(ed25519.Sign(e.priv, mb)))
		mu.Lock()
		manifestBytes, sigBytes = mb, sb
		mu.Unlock()
		scriptPath, _ := e.testScript(t, tlsSrv.URL+"/releases")
		return scriptPath
	}

	t.Run("PasswordlessSudoSucceedsAndForwardsTLSEnv", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.setSetupRequired(false)
		scriptPath := setManifest(e)

		sudoLog := filepath.Join(e.root, "sudo.log")
		e.writeMock(t, "id", "#!/usr/bin/env bash\nif [ \"${MOCK_ROOT:-0}\" = \"1\" ]; then echo 0; else echo 1000; fi\n")
		e.writeMock(t, "sudo", fmt.Sprintf(`#!/usr/bin/env bash
echo "$*" >> %q
if [ "${1:-}" = "-n" ] && [ "${2:-}" = "true" ]; then
  exit 0
fi
if [ "${1:-}" = "-n" ]; then shift; fi
export MOCK_ROOT=1
exec "$@"
`, sudoLog))

		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv(
			"OPSHUB_TLS_CERT=/etc/ssl/opshub.crt",
			"OPSHUB_TLS_KEY=/etc/ssl/opshub.key",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("passwordless sudo install failed: %v\noutput:\n%s", err, string(out))
		}
		logged, _ := os.ReadFile(sudoLog)
		if !strings.Contains(string(logged), "-n true") || !strings.Contains(string(logged), "install-server.sh") {
			t.Fatalf("expected sudo -n probe and execution, got:\n%s", string(logged))
		}
		if !strings.Contains(string(logged), "OPSHUB_TLS_CERT=/etc/ssl/opshub.crt") ||
			!strings.Contains(string(logged), "OPSHUB_TLS_KEY=/etc/ssl/opshub.key") {
			t.Fatalf("expected OPSHUB_TLS_CERT/KEY forwarded via sudo env, got:\n%s", string(logged))
		}
		e.assertNoLeftoverTmp(t)
	})

	t.Run("NonInteractiveWithoutPasswordlessSudoFailsClosed", func(t *testing.T) {
		e := newCEBootstrapEnv(t)
		e.setSetupRequired(false)
		scriptPath := setManifest(e)

		e.writeMock(t, "id", "#!/usr/bin/env bash\necho 1000\n")
		e.writeMock(t, "sudo", "#!/usr/bin/env bash\nexit 1\n")

		cmd := exec.Command("bash", scriptPath, "--listen", e.bootstrapAddr, "--data", e.dataDir)
		cmd.Env = e.baseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-root without working sudo to fail closed, output:\n%s", string(out))
		}
		e.assertNoLeftoverTmp(t)
	})
}
