package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
)

type managedFixture struct {
	*managedFixtureControl
	dir, binary string
	child       *exec.Cmd
	done        chan error
	expectBad   bool
	rejected    bool
}

func newManagedFixture(t *testing.T, httpPort, httpsPort int) *managedFixture {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || !safePathRe.MatchString(dir) {
		t.Fatal("fixture requires a canonical private temporary path")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	env := &Env{WebEnv: &store.WebEnv{ServerID: "fixture", Mode: "native", HTTPPort: httpPort, HTTPSPort: httpsPort,
		NginxVersion: "1.26.3"},
		ConfDir: dir + "/source", CertRoot: dir + "/certs", WebRoot: dir + "/sites",
		LogDir: dir + "/logs", AcmeRoot: dir + "/acme"}
	for _, name := range []string{"source", "certs", "sites", "logs", "acme", "execution", "client-body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		if err := root.Mkdir(name, 0700); err != nil {
			t.Fatal("cannot make fixture tree")
		}
	}
	for _, host := range []string{fixtureSiteA, fixtureSiteB} {
		if root.Mkdir("sites/"+host, 0700) != nil ||
			root.WriteFile("sites/"+host+"/index.html", []byte(siteMarker(host)), 0600) != nil {
			t.Fatal("cannot create synthetic site")
		}
	}
	lab := &managedFixture{dir: dir, managedFixtureControl: &managedFixtureControl{env: env, root: root}}
	lab.testConfig = lab.nativeConfigCheck
	lab.reload = lab.signalReload
	return lab
}

func siteMarker(host string) string { return "synthetic managed fixture: " + host + "\n" }

var (
	fixtureBinarySHA = regexp.MustCompile(`^[0-9a-f]{64}$`)
	fixtureVersion   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
)

func (lab *managedFixture) pinBinary(ctx context.Context, source, version, digest string) error {
	if !filepath.IsAbs(source) || !fixtureBinarySHA.MatchString(digest) ||
		!fixtureVersion.MatchString(version) || !nginxAtLeast(version, [3]int{1, 25, 1}) {
		return errors.New("require an absolute approved Nginx path, >=1.25.1 exact version, and independent lowercase SHA-256")
	}
	const limit = 32 << 20
	canonical, err := filepath.EvalSymlinks(source)
	fi, statErr := os.Lstat(source)
	if err != nil || canonical != source || statErr != nil || !fi.Mode().IsRegular() ||
		fi.Size() < 4 || fi.Size() > limit || fi.Mode().Perm()&0022 != 0 ||
		fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || fi.Mode().Perm()&0111 == 0 {
		return errors.New("approved executable must be ordinary and canonical, non-setid and not group/world writable")
	}
	in, err := os.Open(source)
	if err != nil {
		return fixtureFailure
	}
	defer in.Close()
	opened, err := in.Stat()
	if err != nil || !os.SameFile(fi, opened) {
		return fixtureFailure
	}
	binary, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || int64(len(binary)) != fi.Size() || !bytes.HasPrefix(binary, []byte("\x7fELF")) ||
		fmt.Sprintf("%x", sha256.Sum256(binary)) != digest {
		return errors.New("executable did not match approved ELF bytes")
	}
	out, err := lab.root.OpenFile("approved-nginx", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0500)
	if err != nil {
		return fixtureFailure
	}
	_, err = out.Write(binary)
	closeErr := out.Close()
	if err != nil || closeErr != nil {
		return fixtureFailure
	}
	lab.binary = lab.dir + "/approved-nginx"
	message, err := lab.diagnostic(ctx, "-v")
	if err != nil || strings.TrimSpace(string(message)) != "nginx version: nginx/"+version {
		return errors.New("approved executable did not report exact expected Nginx version")
	}
	lab.env.NginxVersion = version
	return nil
}

func (lab *managedFixture) command(ctx context.Context, flags ...string) *exec.Cmd {
	args := []string{"-p", lab.dir + "/", "-c", lab.dir + "/nginx.conf", "-e", lab.dir + "/bootstrap.log"}
	cmd := exec.CommandContext(ctx, lab.binary, append(args, flags...)...)
	cmd.Dir = lab.dir
	cmd.Env = []string{"HOME=" + lab.dir, "TMPDIR=" + lab.dir, "LC_ALL=C", "TZ=UTC"}
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

type fixtureDiagnostic struct {
	buf      bytes.Buffer
	overflow bool
}

func (w *fixtureDiagnostic) Write(p []byte) (int, error) {
	if len(p) > 64<<10-w.buf.Len() {
		w.overflow = true
		return 0, errors.New("fixture command output bound exceeded")
	}
	return w.buf.Write(p)
}

func (lab *managedFixture) diagnostic(ctx context.Context, flag string) ([]byte, error) {
	cmd := lab.command(ctx, flag)
	var output fixtureDiagnostic
	cmd.Stdout, cmd.Stderr = &output, &output
	err := cmd.Run()
	if output.overflow {
		return nil, fixtureFailure
	}
	return output.buf.Bytes(), err
}

func (lab *managedFixture) writeMain() error {
	// Explicit paths override distro-configured defaults, including temporary
	// request/body paths even though this fixture never proxies or writes HTTP.
	conf := fmt.Sprintf(`daemon off;
master_process on;
worker_processes 1;
pid %s/nginx.pid;
lock_file %s/nginx.lock;
error_log %s/error.log notice;
events { worker_connections 32; }
http {
    access_log off;
    ssl_session_tickets off;
    client_body_temp_path %s/client-body;
    proxy_temp_path %s/proxy;
    fastcgi_temp_path %s/fastcgi;
    uwsgi_temp_path %s/uwsgi;
    scgi_temp_path %s/scgi;
    server { listen 127.0.0.1:%d default_server; server_name _; return 404; }
    include %s/execution/*.conf;
}
`, lab.dir, lab.dir, lab.dir, lab.dir, lab.dir, lab.dir, lab.dir, lab.dir, lab.env.HTTPPort, lab.dir)
	return lab.root.WriteFile("nginx.conf", []byte(conf), 0600)
}

func (lab *managedFixture) syncExecution() error {
	for _, site := range []string{fixtureSiteA, fixtureSiteB} {
		name := "opshub-" + site + ".conf"
		data, err := lab.root.ReadFile("source/" + name)
		if errors.Is(err, os.ErrNotExist) {
			if err := lab.root.Remove("execution/" + name); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fixtureFailure
			}
			continue
		}
		if err != nil {
			return fixtureFailure
		}
		data, err = lab.project(data, site, lab.expectBad && site == fixtureSiteA)
		if err != nil || lab.root.WriteFile("execution/"+name, data, 0600) != nil {
			return fixtureFailure
		}
	}
	return nil
}

func (lab *managedFixture) nativeConfigCheck(ctx context.Context) (int32, error) {
	if err := lab.syncExecution(); err != nil {
		return 0, err
	}
	out, err := lab.diagnostic(ctx, "-t")
	if err == nil {
		return 0, nil
	}
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() <= 0 {
		return 0, fixtureFailure
	}
	// Reject a false green if the adapter, missing dependency, or a stale
	// compiled default, rather than the intended fixture line, caused failure.
	if !lab.expectBad || !bytes.Contains(out, []byte(`unknown directive "opshub_fixture_unknown_directive"`)) {
		return 0, fixtureFailure
	}
	lab.rejected = true
	return int32(exit.ExitCode()), nil
}

func (lab *managedFixture) ownPID() bool {
	if lab.child == nil || lab.child.Process == nil {
		return false
	}
	p, err := lab.root.ReadFile("nginx.pid")
	return err == nil && len(p) <= 32 && strings.TrimSpace(string(p)) == strconv.Itoa(lab.child.Process.Pid)
}

func (lab *managedFixture) signalReload() error {
	if !lab.ownPID() {
		return fixtureFailure
	}
	// Never invoke `nginx -s`; signal the own foreground process handle,
	// never the PID text read from a path alone.
	return lab.child.Process.Signal(syscall.SIGHUP)
}

func (lab *managedFixture) start(ctx context.Context) error {
	if lab.child != nil || lab.expectBad {
		return fixtureFailure
	}
	if _, err := lab.nativeConfigCheck(ctx); err != nil {
		return err
	}
	// The owning test must stop the master gracefully even if its assertion
	// context is canceled. Do not let CommandContext kill it before cleanup.
	lab.child = lab.command(context.WithoutCancel(ctx))
	lab.child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := lab.child.Start(); err != nil {
		lab.child = nil
		return fixtureFailure
	}
	lab.done = make(chan error, 1)
	cmd, done := lab.child, lab.done
	go func() { done <- cmd.Wait(); close(done) }()
	ready, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for !lab.ownPID() {
		select {
		case <-lab.done:
			return fixtureFailure
		case <-ready.Done():
			return fixtureFailure
		case <-time.After(15 * time.Millisecond):
		}
	}
	return nil
}

func (lab *managedFixture) stop() error {
	if lab.child == nil {
		return nil
	}
	cmd, done := lab.child, lab.done
	lab.child, lab.done = nil, nil
	_ = cmd.Process.Signal(syscall.SIGQUIT)
	select {
	case err, ok := <-done:
		if !ok { // startup observed that the child had already exited
			return fixtureFailure
		}
		if err != nil {
			return err
		}
		// Signal 0 only observes the private process group. Success requires
		// its worker children to have exited as well as the master.
		for i := 0; i < 50; i++ {
			if errors.Is(syscall.Kill(-cmd.Process.Pid, 0), syscall.ESRCH) {
				return nil
			}
			time.Sleep(10 * time.Millisecond)
		}
		return errors.New("owned fixture group still present; tear down disposable executor")
	case <-time.After(1500 * time.Millisecond):
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		// Do not abruptly kill just the master and orphan workers.
	}
	return errors.New("owned Nginx cleanup not proven; tear down disposable executor")
}

func (lab *managedFixture) snapshotGenerations(t *testing.T) map[string][sha256.Size]byte {
	t.Helper()
	dirs, err := os.ReadDir(lab.env.CertRoot)
	if err != nil {
		t.Fatal("fixture certificate directory unavailable")
	}
	out := map[string][sha256.Size]byte{}
	for _, dir := range dirs {
		if !dir.IsDir() || !fixtureGeneration.MatchString(dir.Name()) {
			t.Fatal("unexpected generation entry")
		}
		for _, file := range []string{"fullchain.pem", "privkey.pem"} {
			p := dir.Name() + "/" + file
			raw, err := lab.root.ReadFile("certs/" + p)
			if err != nil {
				t.Fatal("fixture generation unavailable")
			}
			out[p] = sha256.Sum256(raw)
		}
	}
	return out
}

type fixtureLeaf struct {
	host, cert, key string
	digest          [sha256.Size]byte
}

func managedFixtureCertificates(t *testing.T) (*x509.CertPool, fixtureLeaf, fixtureLeaf, fixtureLeaf) {
	t.Helper()
	now := time.Now()
	makeKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rootKey, intermediateKey := makeKey(), makeKey()
	makeCert := func(subject, parent *x509.Certificate, k, signer *ecdsa.PrivateKey) []byte {
		der, err := x509.CreateCertificate(rand.Reader, subject, parent, &k.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	authority := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	}
	root := authority(1, "synthetic fixture root")
	rootDER := makeCert(root, root, rootKey, rootKey)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})) {
		t.Fatal("cannot parse fixture CA")
	}
	intermediate := authority(2, "synthetic fixture intermediate")
	intermediateDER := makeCert(intermediate, root, intermediateKey, rootKey)
	makeLeaf := func(serial int64, host string) fixtureLeaf {
		k := makeKey()
		der := makeCert(&x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{host},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
			intermediate, k, intermediateKey)
		keyBytes, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		certs := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intermediateDER})...)
		return fixtureLeaf{host, string(certs), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})),
			sha256.Sum256(der)}
	}
	return pool, makeLeaf(3, fixtureSiteA), makeLeaf(4, fixtureSiteA), makeLeaf(5, fixtureSiteB)
}

func observeFixtureTLS(ctx context.Context, port int, roots *x509.CertPool, want fixtureLeaf) error {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	host := net.JoinHostPort(want.host, strconv.Itoa(port))
	tr := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10,
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: want.host, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, network, actual string) (net.Conn, error) {
			if network != "tcp" || actual != host {
				return nil, fixtureFailure
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
		}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return fixtureFailure }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		return fixtureFailure
	}
	res, err := client.Do(req)
	if err != nil {
		return fixtureFailure
	}
	defer res.Body.Close()
	state := res.TLS
	if res.StatusCode != http.StatusOK || state == nil || state.DidResume || len(state.VerifiedChains) == 0 ||
		len(state.PeerCertificates) != 2 || sha256.Sum256(state.PeerCertificates[0].Raw) != want.digest {
		return fixtureFailure
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 256))
	if err != nil || string(data) != siteMarker(want.host) {
		return fixtureFailure
	}
	return nil
}

func awaitFixtureTLS(t *testing.T, ctx context.Context, port int, roots *x509.CertPool, a, b fixtureLeaf) {
	t.Helper()
	limit, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	for observeFixtureTLS(limit, port, roots, a) != nil {
		if observeFixtureTLS(limit, port, roots, b) != nil {
			t.Fatal("B no longer has its prior verified connection")
		}
		select {
		case <-limit.Done():
			t.Fatal("A did not reach expected verified leaf and same-response HTTP marker")
		case <-time.After(25 * time.Millisecond):
		}
	}
	if observeFixtureTLS(limit, port, roots, b) != nil {
		t.Fatal("B did not retain its exact trusted leaf and marker")
	}
}

func TestManagedApplyWithNativeNginx(t *testing.T) {
	switch os.Getenv("OPSHUB_NGINX_NATIVE_ACCEPTANCE") {
	case "":
		t.Skip("explicit isolated Linux acceptance only; see docs/MANAGED-NGINX-NATIVE-ACCEPTANCE.md")
	case "1":
	default:
		t.Fatal("invalid native acceptance opt-in")
	}
	if runtime.GOOS != "linux" || os.Geteuid() == 0 || os.Getuid() != os.Geteuid() {
		t.Fatal("requires an isolated non-root Linux executor")
	}
	listen := func() *net.TCPListener {
		t.Helper()
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal("cannot reserve local fixture port")
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	http, https := listen(), listen()
	lab := newManagedFixture(t, http.Addr().(*net.TCPAddr).Port, https.Addr().(*net.TCPAddr).Port)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	t.Cleanup(func() {
		if err := lab.stop(); err != nil {
			t.Error(err)
		}
	})
	if err := lab.pinBinary(ctx, os.Getenv("OPSHUB_NGINX_NATIVE_BIN"), os.Getenv("OPSHUB_NGINX_NATIVE_VERSION"),
		os.Getenv("OPSHUB_NGINX_NATIVE_SHA256")); err != nil {
		t.Fatal(err)
	}
	if lab.writeMain() != nil || http.Close() != nil || https.Close() != nil {
		t.Fatal("cannot prepare native fixture")
	}
	if err := lab.start(ctx); err != nil {
		t.Fatal("cannot start approved Nginx fixture")
	}
	roots, a1, a2, b1 := managedFixtureCertificates(t)
	m := NewManager(nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	apply := func(leaf fixtureLeaf, extra string) error {
		s := &store.Site{ServerID: "fixture", Domains: []string{leaf.host}, Type: "static", CertPEM: leaf.cert,
			KeyPEM: leaf.key, Config: store.SiteConfig{Extra: extra}}
		return m.applyLocked(ctx, lab.env, lab.managedFixtureControl, s, "")
	}
	await := func(a fixtureLeaf) {
		t.Helper()
		awaitFixtureTLS(t, ctx, lab.env.HTTPSPort, roots, a, b1)
	}
	read := func(host string) []byte {
		t.Helper()
		r, err := lab.root.ReadFile("source/opshub-" + host + ".conf")
		if err != nil || len(r) == 0 {
			t.Fatal("cannot read exact product candidate")
		}
		return r
	}
	preserved := func(before map[string][sha256.Size]byte, expectedDelta int) {
		t.Helper()
		after := lab.snapshotGenerations(t)
		if len(after) != len(before)+expectedDelta {
			t.Fatal("unexpected number of retained generation files")
		}
		for path, digest := range before {
			if after[path] != digest {
				t.Fatal("prior cert or private-key bytes changed")
			}
		}
	}
	// Establish B first; verify it before applying A so B cannot pass on a
	// stale outcome from the second Apply.
	if err := apply(b1, ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		if observeFixtureTLS(ctx, lab.env.HTTPSPort, roots, b1) == nil {
			break
		}
		if i == 39 || ctx.Err() != nil {
			t.Fatal("initial B certificate not independently verified")
		}
		time.Sleep(30 * time.Millisecond)
	}
	if err := apply(a1, ""); err != nil {
		t.Fatal(err)
	}
	await(a1)
	savedB, initial := read(fixtureSiteB), lab.snapshotGenerations(t)
	if err := apply(a2, ""); err != nil {
		t.Fatal(err)
	}
	await(a2)
	preserved(initial, 2)
	savedA, beforeBad := read(fixtureSiteA), lab.snapshotGenerations(t)
	if !bytes.Equal(savedB, read(fixtureSiteB)) {
		t.Fatal("rotating A rewrote B configuration")
	}
	lab.expectBad = true
	err := apply(a1, badDirective)
	var rejection *NginxError
	if !errors.As(err, &rejection) || !rejection.DiskRestored || !lab.rejected || lab.checks != 4 || lab.reloads != 3 ||
		!bytes.Equal(savedA, read(fixtureSiteA)) || !bytes.Equal(savedB, read(fixtureSiteB)) {
		t.Fatal("no confirmed real test rejection, correct reload count, or exact prior disk restoration")
	}
	preserved(beforeBad, 2)
	await(a2)
	// Stop the exact child and refresh only the lab's safe execution copy from
	// the product's restored source bytes, not an independently reconstructed site.
	if err := lab.stop(); err != nil {
		t.Fatal(err)
	}
	lab.expectBad = false
	if err := lab.start(ctx); err != nil {
		t.Fatal("could not restart fixture from restored files")
	}
	await(a2)
	if err := lab.stop(); err != nil {
		t.Fatal(err)
	}
}

func TestManagedNginxFixtureProjectionAndScope(t *testing.T) {
	lab := newManagedFixture(t, 20825, 20443)
	ctx := t.Context()
	gen := ".opshub-tls-" + strings.Repeat("a", 32)
	reserve := &agentv1.ExecRequest{Argv: []string{"/bin/sh", "-c", fixtureReserveScript, "opshub-tls-generation", lab.env.CertRoot, gen}, Dir: "/", TimeoutSeconds: 30}
	for _, want := range []int32{0, 1} {
		s, err := lab.Exec(ctx, reserve)
		if err != nil {
			t.Fatal(err)
		}
		m, err := s.Recv()
		if err != nil || m.GetExitCode() != want {
			t.Fatal("exclusive stage fixture not enforced")
		}
	}
	for _, bad := range [][]string{{"/bin/sh", "-c", ":"}, {"nginx", "-t", "-c", "/elsewhere"},
		{"/bin/sh", "-c", fixtureReserveScript, "opshub-tls-generation", lab.env.CertRoot, "../escape"}} {
		reserve.Argv = bad
		if _, err := lab.Exec(ctx, reserve); status.Code(err) != codes.FailedPrecondition {
			t.Fatal("unexpected command accepted")
		}
	}
	for _, p := range []string{"/elsewhere", lab.dir + "/source/../nginx.conf", lab.dir + "/source/something.conf"} {
		if _, err := lab.ReadFile(ctx, &agentv1.ReadFileRequest{Path: p}); status.Code(err) != codes.FailedPrecondition {
			t.Fatal("unexpected source accepted")
		}
	}
	if err := lab.signalReload(); err == nil {
		t.Fatal("signal allowed without owned process")
	}
	if err := lab.pinBinary(ctx, lab.dir+"/does-not-exist", "1.26.3", hex.EncodeToString(make([]byte, 32))); err == nil {
		t.Fatal("unavailable executable pin passed")
	}
	_, a1, _, _ := managedFixtureCertificates(t)
	s := &store.Site{Domains: []string{fixtureSiteA}, Type: "static", CertPEM: a1.cert, KeyPEM: a1.key}
	if err := Normalize(s, lab.env); err != nil {
		t.Fatal(err)
	}
	original := renderWithCertDir(s, lab.env, lab.env.CertRoot+"/"+gen)
	out, err := lab.project([]byte(original), fixtureSiteA, false)
	if err != nil || bytes.Count(out, []byte("listen 127.0.0.1:")) != 2 || bytes.Contains(out, []byte("listen [::]")) {
		t.Fatal("projection did not constrain exact expected listen lines", err)
	}
	for _, mutation := range []string{original + "include /elsewhere;\n", original + badDirective + "\n",
		strings.Replace(original, lab.env.CertRoot, "/outside", 1),
		strings.Replace(original, lab.env.CertRoot, lab.dir+"/alias/../certs", 1),
		strings.Replace(original, "listen 20443 ssl;", "listen 0.0.0.0:20443 ssl;", 1)} {
		if _, err := lab.project([]byte(mutation), fixtureSiteA, false); err == nil {
			t.Fatal("projection accepted nonfixture input")
		}
	}
	s.Config.Extra = badDirective
	if _, err := lab.project([]byte(renderWithCertDir(s, lab.env, lab.env.CertRoot+"/"+gen)), fixtureSiteA, true); err != nil {
		t.Fatal("intentional invalid fixture directive did not pass safety projection", err)
	}
}

// Exercise the real Apply method body and the backing filesystem adapter even
// on hosts without Nginx. This does not count as native/serving acceptance.
func TestManagedApplyRootedFixtureWithoutNginx(t *testing.T) {
	lab := newManagedFixture(t, 20825, 20443)
	badChecks := 0
	lab.testConfig = func(context.Context) (int32, error) {
		if err := lab.syncExecution(); err != nil {
			return 0, err
		}
		if lab.expectBad {
			badChecks++
			return 1, nil // fixture status only
		}
		return 0, nil
	}
	lab.reload = func() error { return nil }
	_, a1, a2, b := managedFixtureCertificates(t)
	m := NewManager(nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	apply := func(leaf fixtureLeaf, extra string) error {
		return m.applyLocked(t.Context(), lab.env, lab.managedFixtureControl, &store.Site{
			ServerID: "fixture", Type: "static", Domains: []string{leaf.host},
			CertPEM: leaf.cert, KeyPEM: leaf.key, Config: store.SiteConfig{Extra: extra},
		}, "")
	}
	for _, leaf := range []fixtureLeaf{b, a1, a2} {
		if err := apply(leaf, ""); err != nil {
			t.Fatal(err)
		}
	}
	nameA := "source/opshub-" + fixtureSiteA + ".conf"
	before, err := lab.root.ReadFile(nameA)
	if err != nil {
		t.Fatal(err)
	}
	certs := lab.snapshotGenerations(t)
	if len(certs) != 6 {
		t.Fatal("must keep one pair per successful activation")
	}
	lab.expectBad = true
	err = apply(a1, badDirective)
	var rejected *NginxError
	if !errors.As(err, &rejected) || !rejected.DiskRestored || lab.checks != 4 || lab.reloads != 3 || badChecks != 1 {
		t.Fatal("synthetic config check did not exercise native fixture rejection path")
	}
	after, err := lab.root.ReadFile(nameA)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("restored source bytes differ")
	}
	afterCerts := lab.snapshotGenerations(t)
	if len(afterCerts) != 8 {
		t.Fatal("must retain rejected generation for review")
	}
	for name, digest := range certs {
		if afterCerts[name] != digest {
			t.Fatal("prior PEM bytes changed")
		}
	}
}

func TestManagedNginxFixtureDiagnosticBound(t *testing.T) {
	var out fixtureDiagnostic
	n, err := io.Copy(&out, bytes.NewReader(make([]byte, 64<<10)))
	if err != nil || n != 64<<10 || out.overflow {
		t.Fatal("diagnostics rejected exact limit")
	}
	if n, err := io.Copy(&out, bytes.NewReader([]byte{0})); err == nil || n != 0 || !out.overflow || out.buf.Len() != 64<<10 {
		t.Fatal("diagnostics accepted over-limit data")
	}
}
