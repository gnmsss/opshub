package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"opshub/internal/server/store"
)

// This fixture is a small, sequential ACME protocol peer, not a reusable
// authority or a conformance test. Every authorization still requires an
// actual plain-HTTP request and exact challenge bytes at the fixture origin.
const fixtureACMEHost = "acme-issuance.example.test"

var fixtureACME64 = base64.RawURLEncoding

func fixtureACMEClient(t *testing.T, origin string, roots *x509.CertPool) *http.Client {
	t.Helper()
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() != "127.0.0.1" || u.Port() == "" {
		t.Fatal("fixture must have a numeric loopback origin")
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != u.Host {
				return nil, errors.New("this transport is fixture-only")
			}
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirects are not allowed")
	}}
}

func fixtureACMEServer(t *testing.T, handler http.Handler, certificate *tls.Certificate) *httptest.Server {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("open isolated IPv4 fixture listener:", err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{
		Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second,
		WriteTimeout: 4 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 4096,
	}}
	if certificate == nil {
		server.Start()
	} else {
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*certificate}}
		server.StartTLS()
	}
	t.Cleanup(server.Close)
	return server
}

type fixtureACMEPeer struct {
	mu                            sync.Mutex
	origin, challenge             string
	client                        *http.Client
	accounts, orders, validations int
	accepted, issued              int
	nonce                         int
	pub                           *ecdsa.PublicKey
	thumb, token                  string
	status                        string
	cert                          []byte
	root                          *x509.Certificate
	rootKey                       *ecdsa.PrivateKey
	now                           time.Time
}

func (p *fixtureACMEPeer) signedPayload(r *http.Request) ([]byte, bool) {
	var frame struct{ Protected, Payload, Signature string }
	var protected struct {
		Alg, KID, Nonce, URL string
		JWK                  struct{ Crv, Kty, X, Y string }
	}
	if r.Method != http.MethodPost || json.NewDecoder(io.LimitReader(r.Body, 8193)).Decode(&frame) != nil ||
		len(frame.Protected)+len(frame.Payload)+len(frame.Signature) > 8192 {
		return nil, false
	}
	header, e1 := fixtureACME64.DecodeString(frame.Protected)
	payload, e2 := fixtureACME64.DecodeString(frame.Payload)
	sig, e3 := fixtureACME64.DecodeString(frame.Signature)
	if e1 != nil || e2 != nil || e3 != nil || json.Unmarshal(header, &protected) != nil ||
		protected.URL != p.origin+r.URL.Path || protected.Alg != "ES256" || protected.Nonce == "" || len(sig) != 64 {
		return nil, false
	}
	pub := p.pub
	thumb := ""
	if r.URL.Path == "/new-account" {
		x, ex := fixtureACME64.DecodeString(protected.JWK.X)
		y, ey := fixtureACME64.DecodeString(protected.JWK.Y)
		if p.pub != nil || ex != nil || ey != nil || len(x) != 32 || len(y) != 32 ||
			protected.JWK.Crv != "P-256" || protected.JWK.Kty != "EC" || protected.KID != "" {
			return nil, false
		}
		pub = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			return nil, false
		}
		digest := sha256.Sum256(fmt.Appendf(nil, `{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, protected.JWK.X, protected.JWK.Y))
		thumb = fixtureACME64.EncodeToString(digest[:])
	} else if pub == nil || protected.KID != p.origin+"/account" || protected.JWK.Kty != "" {
		return nil, false
	}
	digest := sha256.Sum256(fmt.Appendf(nil, "%s.%s", frame.Protected, frame.Payload))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, false
	}
	if r.URL.Path == "/new-account" {
		p.pub, p.thumb = pub, thumb
	}
	return payload, true
}

func (p *fixtureACMEPeer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.Host != strings.TrimPrefix(p.origin, "https://") || r.URL.IsAbs() || r.URL.RawQuery != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	p.nonce++
	w.Header().Set("Replay-Nonce", fixtureACME64.EncodeToString(fmt.Appendf(nil, "fixture-%d", p.nonce)))
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/directory" && r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": p.origin + "/nonce", "newAccount": p.origin + "/new-account", "newOrder": p.origin + "/new-order"})
		return
	}
	if r.URL.Path == "/nonce" && r.Method == http.MethodHead {
		return
	}
	raw, ok := p.signedPayload(r)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	account := p.origin + "/account"
	identifier := map[string]string{"type": "dns", "value": fixtureACMEHost}
	endpoint := func(name string) string { return fmt.Sprintf("/%s/%d", name, p.orders) }
	order := func(status string) map[string]any {
		return map[string]any{"status": status, "identifiers": []any{identifier},
			"authorizations": []string{p.origin + endpoint("authorization")}, "finalize": p.origin + endpoint("finalize"),
			"certificate": p.origin + endpoint("certificate")}
	}
	challenge := func() map[string]any {
		return map[string]any{"type": "http-01", "url": p.origin + endpoint("challenge"), "token": p.token, "status": p.status}
	}
	result := func(code int, body any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(body)
	}

	if r.URL.Path == "/new-account" {
		var accountInput struct{ Contact []string }
		if json.Unmarshal(raw, &accountInput) != nil || !reflect.DeepEqual(accountInput.Contact, []string{"mailto:fixture@example.invalid"}) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		p.accounts++
		w.Header().Set("Location", account)
		result(201, map[string]string{"status": "valid"})
		return
	}
	switch r.URL.Path {
	case "/new-order":
		var input struct{ Identifiers []map[string]string }
		if p.orders >= 3 || json.Unmarshal(raw, &input) != nil || !reflect.DeepEqual(input.Identifiers, []map[string]string{identifier}) {
			break
		}
		p.orders++
		p.token = fmt.Sprintf("fixed_challenge_token_%d", p.orders)
		p.status, p.cert = "pending", nil
		w.Header().Set("Location", p.origin+endpoint("order"))
		result(201, order("pending"))
		return
	case endpoint("authorization"):
		if len(raw) != 0 {
			break
		}
		result(200, map[string]any{"status": p.status, "identifier": identifier, "challenges": []any{challenge()}})
		return
	case endpoint("challenge"):
		if p.status != "pending" || string(raw) != "{}" {
			break
		}
		p.validations++
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, p.challenge+"/.well-known/acme-challenge/"+p.token, nil)
		if err != nil {
			break
		}
		req.Host = fixtureACMEHost
		resp, err := p.client.Do(req)
		if err != nil {
			break
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 513))
		_ = resp.Body.Close()
		if err == nil && resp.StatusCode == http.StatusOK && string(b) == p.token+"."+p.thumb {
			p.status = "valid"
			p.accepted++
		} else {
			p.status = "invalid"
		}
		result(200, challenge())
		return
	case endpoint("order"):
		if len(raw) == 0 && p.status == "valid" {
			result(200, order("ready"))
			return
		}
	case endpoint("finalize"):
		var v struct{ CSR string }
		if p.status != "valid" || json.Unmarshal(raw, &v) != nil {
			break
		}
		der, err := fixtureACME64.DecodeString(v.CSR)
		if err != nil {
			break
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || csr.CheckSignature() != nil || !reflect.DeepEqual(csr.DNSNames, []string{fixtureACMEHost}) {
			break
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(p.orders + 1)), NotBefore: p.now.Add(-time.Hour),
			NotAfter: p.now.Add(time.Duration(p.orders) * 24 * time.Hour), DNSNames: csr.DNSNames,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		cert, err := x509.CreateCertificate(rand.Reader, leaf, p.root, csr.PublicKey, p.rootKey)
		if err != nil {
			break
		}
		p.cert = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
		p.issued++
		result(200, order("valid"))
		return
	case endpoint("certificate"):
		if len(raw) == 0 && len(p.cert) != 0 {
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = w.Write(p.cert)
			return
		}
	}
	w.WriteHeader(http.StatusBadRequest)
}

func TestManagedACMEHTTP01IssueAndRenewFixture(t *testing.T) {
	if os.Getenv("OPSHUB_ACME_LOOPBACK_FIXTURE") != "1" {
		t.Skip("explicit loopback-only ACME fixture required")
	}
	now := time.Now().UTC().Truncate(time.Second)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic issuance fixture"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(45 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, issuer, issuer, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	leafRoots := x509.NewCertPool()
	leafRoots.AddCert(root)

	var mu sync.Mutex
	slots := map[string]string{}
	var presented, removed, requested []string
	challengeServer := fixtureACMEServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
		if r.Method != http.MethodGet || r.Host != fixtureACMEHost || token == r.URL.Path || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		requested = append(requested, token)
		if value, ok := slots[token]; ok {
			_, _ = io.WriteString(w, value)
			return
		}
		http.NotFound(w, r)
	}), nil)
	p := &fixtureACMEPeer{challenge: challengeServer.URL, client: fixtureACMEClient(t, challengeServer.URL, nil),
		root: root, rootKey: key, now: now}
	transportKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverCert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	transportDER, err := x509.CreateCertificate(rand.Reader, serverCert, serverCert, &transportKey.PublicKey, transportKey)
	if err != nil {
		t.Fatal(err)
	}
	ca := fixtureACMEServer(t, p, &tls.Certificate{Certificate: [][]byte{transportDER}, PrivateKey: transportKey})
	p.mu.Lock()
	p.origin = ca.URL // the peer is never used until after the client is initialized
	p.mu.Unlock()
	caPEM := filepath.Join(t.TempDir(), "fixture-transport-ca.pem")
	if err := os.WriteFile(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := NewACME(ca.URL+"/directory", caPEM, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	onlyFixture := x509.NewCertPool()
	onlyFixture.AddCert(ca.Certificate())
	a.http = fixtureACMEClient(t, ca.URL, onlyFixture)
	const email = "fixture@example.invalid"
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	obtain := func(ctx context.Context, contact string, domains []string, invalid bool) (*Cert, error) {
		return a.Obtain(ctx, contact, domains, func(token, body string) error {
			mu.Lock()
			defer mu.Unlock()
			presented = append(presented, token)
			if invalid {
				body += "-bad"
			}
			slots[token] = body
			return nil
		}, func(token string) {
			mu.Lock()
			defer mu.Unlock()
			removed = append(removed, token)
			delete(slots, token)
		}, func(string) {})
	}
	proveLeaf := func(c *Cert) *x509.Certificate {
		t.Helper()
		pair, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM))
		if err != nil || len(pair.Certificate) != 1 {
			t.Fatal("certificate and private key did not match")
		}
		leaf := pair.Leaf
		if leaf == nil || !reflect.DeepEqual(c.Domains, []string{fixtureACMEHost}) || !leaf.NotAfter.Equal(c.NotAfter) {
			t.Fatal("wrong leaf facts")
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: leafRoots, DNSName: fixtureACMEHost, CurrentTime: now}); err != nil {
			t.Fatal("leaf failed synthetic chain and name verification")
		}
		return leaf
	}
	first, err := obtain(ctx, email, []string{fixtureACMEHost}, false)
	if err != nil {
		t.Fatal("initial issuance:", err)
	}
	firstLeaf := proveLeaf(first)
	st, manager, env := setupFixture(t)
	if err := st.SetSetting(ctx, settingACMEEmail, email); err != nil {
		t.Fatal(err)
	}
	s := &store.Site{ServerID: env.ServerID, Name: fixtureACMEHost, Type: "static", Domains: []string{fixtureACMEHost},
		CertIssuer: "letsencrypt", CertAutoRenew: true, CertNotAfter: first.NotAfter.Unix()}
	if err := st.SaveSite(ctx, s); err != nil {
		t.Fatal(err)
	}
	// Exercise real queued eligibility and the client, not the unrelated
	// Agent/Nginx install/SaveSite call set after issuance.
	var renewal *Cert
	var renewErr error
	calls := 0
	manager.renewDue(ctx, func() time.Time { return now }, func(serverID string) bool { return serverID == s.ServerID },
		func(ctx context.Context, site *store.Site, contact string, _ func(string)) error {
			calls++
			if site.ID != s.ID {
				return errors.New("wrong scheduled fixture identity")
			}
			renewal, renewErr = obtain(ctx, contact, site.Domains, false)
			return renewErr
		})
	if calls != 1 || renewErr != nil || renewal == nil {
		t.Fatal("eligible renewal did not issue exactly once:", renewErr)
	}
	newLeaf := proveLeaf(renewal)
	if newLeaf.SerialNumber.Cmp(firstLeaf.SerialNumber) == 0 || string(newLeaf.RawSubjectPublicKeyInfo) == string(firstLeaf.RawSubjectPublicKeyInfo) ||
		!newLeaf.NotAfter.After(firstLeaf.NotAfter) {
		t.Fatal("renewal did not obtain a distinct leaf and key")
	}
	if r, err := obtain(ctx, email, s.Domains, true); err == nil || r != nil || !strings.Contains(err.Error(), "验证失败") {
		t.Fatal("invalid HTTP challenge did not fail closed")
	}
	p.mu.Lock()
	if p.accounts != 1 || p.orders != 3 || p.validations != 3 || p.accepted != 2 || p.issued != 2 {
		t.Error("incorrect fixture order/validation/issuance totals")
	}
	p.mu.Unlock()
	mu.Lock()
	defer mu.Unlock()
	if len(slots) != 0 || len(presented) != 3 || presented[0] == presented[1] ||
		!reflect.DeepEqual(presented, removed) || !reflect.DeepEqual(presented, requested) {
		t.Fatal("HTTP-01 validation and cleanup not bound to each exact attempt")
	}
}
