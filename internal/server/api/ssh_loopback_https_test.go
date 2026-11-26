package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

// The normal client trust is restricted to the one ephemeral root, and
// the only leaf identity is the IPv4 loopback IP used in the request URL.
func sshTrialHTTPSCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "OpsHub isolated test root"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafPub, leafKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, leafPub, signer)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, roots
}

func TestSSHLoopbackPreviewHTTPSWire(t *testing.T) {
	if os.Getenv("OPSHUB_API_SSH_LOOPBACK_FIXTURE") != "1" {
		t.Skip("explicit owned HTTPS and SSH loopback fixture")
	}
	sshListener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal("owned SSH fixture:", err)
	}
	defer sshListener.Close()
	if err := sshListener.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal("could not bound fixture accept")
	}
	sshPort := sshListener.Addr().(*net.TCPAddr).Port

	tlsListener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal("owned HTTPS fixture:", err)
	}
	server := &httptest.Server{Listener: tlsListener, Config: &http.Server{}}
	defer server.Close()
	bound, err := netip.ParseAddrPort(server.Listener.Addr().String())
	if err != nil || bound.Addr().String() != "127.0.0.1" || bound.Port() < 1024 || int(bound.Port()) == sshPort {
		t.Fatal("HTTPS fixture was not bound to a separate unprivileged IPv4 loopback socket")
	}
	origin := "https://" + bound.String()

	a, u := auditFixture(t)
	if a.box, err = secret.New(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	allowed, err := a.store.CreateSession(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	unapproved, err := a.store.CreateUser(ctx, "other-wire-fixture", "unused-hash")
	if err != nil {
		t.Fatal(err)
	}
	unapprovedToken, err := a.store.CreateSession(ctx, unapproved.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	raw := pem.EncodeToMemory(block)
	defer clear(raw)
	const id = "1234567890abcdef"
	sealed, err := a.box.EncryptBound(secret.Binding{Purpose: sshCredentialPurpose, ServerID: id, Revision: 1}, raw)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.store.CreateSSHServer(ctx, u.ID, allowed, store.SSHConnection{
		ServerID: id, Name: "wire-fixture", Host: "127.0.0.1", Port: sshPort, Username: "fixture", AuthType: "private_key",
		HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(host.PublicKey()))), EncryptedCredential: sealed,
	})
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.PublicURL = origin
	a.cfg.SSHLoopbackCheck = SSHLoopbackCheckPolicy{UserID: u.ID, Revision: 1, ServerID: id, Port: sshPort, Pin: ssh.FingerprintSHA256(host.PublicKey())}
	cert, roots := sshTrialHTTPSCert(t)
	server.Config.Handler = a.Handler()
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.Config.ReadHeaderTimeout = 3 * time.Second
	server.Config.ReadTimeout = 5 * time.Second
	server.Config.WriteTimeout = 8 * time.Second
	server.Config.IdleTimeout = 5 * time.Second
	server.Config.MaxHeaderBytes = 16 << 10
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	if server.URL != origin {
		t.Fatal("unexpected bound HTTPS origin")
	}

	makeClient := func(roots *x509.CertPool, verificationName string) *http.Client {
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: roots, ServerName: verificationName, MinVersion: tls.VersionTLS13,
		}, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 7 * time.Second}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	trusted := makeClient(roots, "") // standard verification uses the numeric URL host
	route := "/api/ssh-servers/" + id + "/verify-loopback"
	req := func(c *http.Client, authority, reqOrigin, token, body string) (*http.Response, error) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+route, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = authority
		r.Header.Set("Origin", reqOrigin)
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		}
		return c.Do(r)
	}
	for _, c := range []*http.Client{makeClient(x509.NewCertPool(), ""), makeClient(roots, "wrong.example.invalid")} {
		resp, err := req(c, "", origin, allowed, sshTrialBody)
		if resp != nil {
			resp.Body.Close()
		}
		var verification *tls.CertificateVerificationError
		if resp != nil || !errors.As(err, &verification) {
			t.Fatal("untrusted CA or invalid hostname unexpectedly reached the HTTP handler")
		}
	}

	check := func(authority, reqOrigin, token, body string, code int) []byte {
		t.Helper()
		resp, err := req(trusted, authority, reqOrigin, token, body)
		if err != nil {
			t.Fatal("verified HTTPS request failed:", err)
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
		if err != nil || len(got) > 4096 || resp.StatusCode != code || resp.TLS == nil || len(resp.TLS.VerifiedChains) != 1 ||
			bytes.Contains(got, raw) || bytes.Contains(got, []byte(sealed)) || bytes.Contains(got, []byte(allowed)) {
			t.Fatalf("unsafe or unexpected HTTPS response: status=%d want=%d", resp.StatusCode, code)
		}
		if code == http.StatusBadRequest && !resp.Close {
			t.Fatal("rejected real HTTP/1 body did not close the request connection")
		}
		return got
	}
	check("wrong.example.invalid", origin, allowed, sshTrialBody, http.StatusForbidden)
	check("", "https://wrong.example.invalid", allowed, sshTrialBody, http.StatusForbidden)
	check("", origin, "", sshTrialBody, http.StatusUnauthorized)
	check("", origin, unapprovedToken, sshTrialBody, http.StatusNotFound)
	check("", origin, allowed, strings.Repeat(" ", 513)+sshTrialBody, http.StatusBadRequest)

	done := make(chan bool, 1)
	go func() {
		// There is no provider, local system sshd, port forward or shell.
		done <- serveOneSSHTrial(ctx, sshListener, host, clientKey, func(context.Context) error { return nil })
	}()
	got := check("", origin, allowed, sshTrialBody, http.StatusOK)
	var result struct {
		Status   string `json:"status"`
		ServerID string `json:"server_id"`
		Revision int64  `json:"revision"`
	}
	if json.Unmarshal(got, &result) != nil || result.Status != "authenticated_then_closed" || result.ServerID != id || result.Revision != 1 {
		t.Fatal("HTTPS receipt mismatch")
	}
	select {
	case quiet := <-done:
		if !quiet {
			t.Fatal("SSH fixture did not see one authenticated close free of channels and global requests")
		}
	case <-ctx.Done():
		t.Fatal("SSH connection did not close within the fixture deadline")
	}
	check("", origin, allowed, sshTrialBody, http.StatusTooManyRequests)
	if err := a.store.DeleteSession(ctx, allowed); err != nil {
		t.Fatal(err)
	}
	check("", origin, allowed, sshTrialBody, http.StatusUnauthorized)
}
