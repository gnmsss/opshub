package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sitedomain "opshub/internal/modules/site/domain"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func TestNginxAdvancedConfigRenderingAndValidation(t *testing.T) {
	env := testEnv()

	// 1. PHP site with FastCGI TCP upstream + wordpress rewrite + default_docs + gzip + rate_limit + hotlink.
	phpSite := &store.Site{
		Domains: []string{"blog.example.com"},
		Type:    "php",
		Config: store.SiteConfig{
			Root:          "/www/wwwroot/blog",
			Upstream:      "fastcgi://127.0.0.1:9083",
			RewritePreset: "wordpress",
			DefaultDocs:   "index.php index.html",
			Gzip:          true,
			RateLimit: &store.RateLimitConfig{
				Enabled:           true,
				RequestsPerSecond: 20,
				Burst:             40,
				NoDelay:           true,
			},
			HotlinkProtection: &store.HotlinkConfig{
				Enabled:           true,
				Extensions:        []string{"jpg", "png", "webp"},
				AllowedReferers:   []string{"*.example.com"},
				AllowEmptyReferer: true,
			},
		},
	}
	if err := Normalize(phpSite, env); err != nil {
		t.Fatalf("Normalize php site: %v", err)
	}
	conf := Render(phpSite, env)
	for _, want := range []string{
		"limit_req_zone $binary_remote_addr zone=opshub_rl_blog_example_com:10m rate=20r/s;",
		"limit_req zone=opshub_rl_blog_example_com burst=40 nodelay;",
		"index index.php index.html;",
		"try_files $uri $uri/ /index.php?$args;",
		"fastcgi_pass 127.0.0.1:9083;",
		"include fastcgi_params;",
		"location ~* \\.(jpg|png|webp)$",
		"valid_referers none blocked server_names *.example.com;",
		"return 403;",
		"gzip on;",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("php config missing %q:\n%s", want, conf)
		}
	}
	if err := ValidateRawSiteConfig(conf); err != nil {
		t.Fatalf("rendered PHP config must pass ValidateRawSiteConfig: %v", err)
	}

	// 2. PHP native unix socket upstream + thinkphp preset.
	unixPHP := &store.Site{
		Domains: []string{"tp.example.com"},
		Type:    "php",
		Config: store.SiteConfig{
			Upstream:      "fastcgi://unix:/run/php/php8.2-fpm.sock",
			RewritePreset: "thinkphp",
		},
	}
	if err := Normalize(unixPHP, env); err != nil {
		t.Fatalf("Normalize unix php: %v", err)
	}
	tpConf := Render(unixPHP, env)
	if !strings.Contains(tpConf, "fastcgi_pass unix:/run/php/php8.2-fpm.sock;") ||
		!strings.Contains(tpConf, "rewrite ^(.*)$ /index.php?s=/$1 last;") {
		t.Fatalf("unexpected thinkphp config:\n%s", tpConf)
	}

	// 3. Node/Python/Java app site with proxy_pass.
	appSite := &store.Site{
		Domains: []string{"app.example.com"},
		Type:    "app",
		Config: store.SiteConfig{
			Upstream: "http://127.0.0.1:3000",
		},
	}
	if err := Normalize(appSite, env); err != nil {
		t.Fatalf("Normalize app site: %v", err)
	}
	appConf := Render(appSite, env)
	if !strings.Contains(appConf, "proxy_pass http://127.0.0.1:3000;") ||
		!strings.Contains(appConf, "proxy_set_header Host $host;") {
		t.Fatalf("unexpected app config:\n%s", appConf)
	}

	// 4. Static site with vue-history / nextjs presets.
	vueSite := &store.Site{
		Domains: []string{"spa.example.com"},
		Type:    "static",
		Config:  store.SiteConfig{RewritePreset: "vue-history"},
	}
	if err := Normalize(vueSite, env); err != nil {
		t.Fatalf("Normalize vue site: %v", err)
	}
	if !strings.Contains(Render(vueSite, env), "try_files $uri $uri/ /index.html;") {
		t.Fatalf("vue-history rewrite missing")
	}

	// 5. Reject injection in default_docs, hotlink, rate_limit, unknown rewrite preset.
	badConfigs := []store.Site{
		{Domains: []string{"a.com"}, Type: "static", Config: store.SiteConfig{DefaultDocs: "index.html; include /etc/passwd"}},
		{Domains: []string{"a.com"}, Type: "static", Config: store.SiteConfig{RewritePreset: "does-not-exist"}},
		{Domains: []string{"a.com"}, Type: "static", Config: store.SiteConfig{RateLimit: &store.RateLimitConfig{Enabled: true, RequestsPerSecond: 0}}},
		{Domains: []string{"a.com"}, Type: "static", Config: store.SiteConfig{HotlinkProtection: &store.HotlinkConfig{Enabled: true, Extensions: []string{"png;return 200"}}}},
		{Domains: []string{"a.com"}, Type: "static", Config: store.SiteConfig{HotlinkProtection: &store.HotlinkConfig{Enabled: true, AllowedReferers: []string{"a.com; include /etc/passwd"}}}},
		{Domains: []string{"a.com"}, Type: "php", Config: store.SiteConfig{Upstream: "http://127.0.0.1:8080"}},
	}
	for i, bad := range badConfigs {
		cp := bad
		if err := Normalize(&cp, env); err == nil {
			t.Errorf("bad config %d should have been rejected: %+v", i, bad)
		}
	}
}

func TestApplyRawConfigRollbackRestoresDiskOnNginxTestFailure(t *testing.T) {
	env := ResolveEnv(&store.WebEnv{Mode: "native", HTTPPort: 80, HTTPSPort: 443})
	confPath := env.ConfPath("example.com")
	prior := managedSiteConfig("server { listen 80; server_name example.com; }\n")
	candidate := managedSiteConfig("server { listen 80; server_name example.com; unknown_opt 1; }\n")

	agent := &nginxErrorAgent{
		certificateAgent: certificateAgent{
			t:        t,
			files:    map[string]string{confPath: prior},
			conf:     confPath,
			certRoot: env.CertRoot,
		},
		nginxStderr: "nginx: [emerg] unknown directive \"unknown_opt\" in " + confPath + ":1\nnginx: configuration file /etc/nginx/nginx.conf test failed\n",
	}
	m := &Manager{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	site := &store.Site{ServerID: "srv-1", Name: "example.com"}

	err := m.applyRawConfigLocked(t.Context(), env, agent, site, candidate)
	var ne *NginxError
	if !errors.As(err, &ne) {
		t.Fatalf("expected *NginxError, got %v", err)
	}
	if !ne.DiskRestored || ne.Line != 1 {
		t.Fatalf("expected DiskRestored=true Line=1, got %+v", ne)
	}
	if agent.files[confPath] != prior {
		t.Fatalf("disk config was not restored: %q", agent.files[confPath])
	}

	// Dangerous directive in rollback payload must be rejected before touching disk.
	if err := m.applyRawConfigLocked(t.Context(), env, agent, site, "load_module evil.so;\nserver { listen 80; }\n"); err == nil {
		t.Fatal("expected ValidateRawSiteConfig to reject load_module")
	}
}

type mockDNS01Provider struct {
	mu       sync.Mutex
	records  map[string]string
	presents []string
	cleanups []string
}

func (m *mockDNS01Provider) Name() string { return "mock-dns" }

func (m *mockDNS01Provider) Present(_ context.Context, domain, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.records == nil {
		m.records = map[string]string{}
	}
	fqdn := sitedomain.ACMEChallengeFQDN(domain)
	m.records[fqdn] = value
	m.presents = append(m.presents, fqdn+"="+value)
	return nil
}

func (m *mockDNS01Provider) CleanUp(_ context.Context, domain, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	fqdn := sitedomain.ACMEChallengeFQDN(domain)
	delete(m.records, fqdn)
	m.cleanups = append(m.cleanups, fqdn+"="+value)
	return nil
}

// mockACMEServer implements a minimal RFC 8555 ACME v2 server supporting DNS-01 wildcard issuance.
func startMockACMEDNS01Server(t *testing.T, dnsProvider *mockDNS01Provider) (*httptest.Server, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OpsHub Test ACME CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu         sync.Mutex
		orderState = "pending"
		authzState = "pending"
		issuedDER  []byte
		baseURL    string
	)

	decodeJWS := func(r *http.Request, dst any) {
		var jws struct {
			Payload string `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&jws)
		if jws.Payload != "" && dst != nil {
			raw, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			_ = json.Unmarshal(raw, dst)
		}
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-123456")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/directory":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   baseURL + "/nonce",
				"newAccount": baseURL + "/account",
				"newOrder":   baseURL + "/order",
			})
		case "/nonce":
			w.WriteHeader(http.StatusOK)
		case "/account":
			w.Header().Set("Location", baseURL+"/account/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
		case "/order":
			w.Header().Set("Location", baseURL+"/order/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "pending",
				"identifiers":    []map[string]string{{"type": "dns", "value": "*.example.com"}},
				"authorizations": []string{baseURL + "/authz/1"},
				"finalize":       baseURL + "/finalize/1",
			})
		case "/authz/1":
			mu.Lock()
			st := authzState
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     st,
				"wildcard":   true,
				"identifier": map[string]string{"type": "dns", "value": "example.com"},
				"challenges": []map[string]any{
					{
						"type":   "dns-01",
						"url":    baseURL + "/chal/1",
						"token":  "dns01-challenge-token-xyz",
						"status": st,
					},
				},
			})
		case "/chal/1":
			// Verify DNS provider actually presented the TXT record before accepting.
			dnsProvider.mu.Lock()
			val := dnsProvider.records["_acme-challenge.example.com"]
			dnsProvider.mu.Unlock()
			if val == "" {
				http.Error(w, `{"type":"urn:ietf:params:acme:error:dns","detail":"missing TXT record"}`, http.StatusBadRequest)
				return
			}
			mu.Lock()
			authzState = "valid"
			orderState = "ready"
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":   "dns-01",
				"url":    baseURL + "/chal/1",
				"token":  "dns01-challenge-token-xyz",
				"status": "valid",
			})
		case "/order/1":
			mu.Lock()
			st := orderState
			mu.Unlock()
			resp := map[string]any{
				"status":         st,
				"identifiers":    []map[string]string{{"type": "dns", "value": "*.example.com"}},
				"authorizations": []string{baseURL + "/authz/1"},
				"finalize":       baseURL + "/finalize/1",
			}
			if st == "valid" {
				resp["certificate"] = baseURL + "/cert/1"
			}
			_ = json.NewEncoder(w).Encode(resp)
		case "/finalize/1":
			var req struct {
				CSR string `json:"csr"`
			}
			decodeJWS(r, &req)
			csrBytes, err := base64.RawURLEncoding.DecodeString(req.CSR)
			if err != nil {
				http.Error(w, "bad csr", http.StatusBadRequest)
				return
			}
			csr, err := x509.ParseCertificateRequest(csrBytes)
			if err != nil {
				http.Error(w, "bad csr parse", http.StatusBadRequest)
				return
			}
			leafTpl := &x509.Certificate{
				SerialNumber: big.NewInt(2),
				Subject:      csr.Subject,
				DNSNames:     csr.DNSNames,
				NotBefore:    time.Now().Add(-time.Minute),
				NotAfter:     time.Now().Add(90 * 24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, csr.PublicKey, caKey)
			if err != nil {
				http.Error(w, "sign failed", http.StatusInternalServerError)
				return
			}
			mu.Lock()
			issuedDER = der
			orderState = "valid"
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":      "valid",
				"certificate": baseURL + "/cert/1",
			})
		case "/cert/1":
			mu.Lock()
			der := issuedDER
			mu.Unlock()
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
			_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
		default:
			http.NotFound(w, r)
		}
	}))
	baseURL = srv.URL
	return srv, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

func TestACMEDNS01WildcardIssuanceCleanupAndEncryptedKey(t *testing.T) {
	if err := CanUseDNS01([]string{"*.example.com", "example.com"}); err != nil {
		t.Fatalf("CanUseDNS01 should allow wildcard: %v", err)
	}
	if err := CanUseDNS01([]string{"10.0.0.1"}); err == nil {
		t.Fatal("CanUseDNS01 must reject IP")
	}
	if err := CanUseDNS01([]string{"*.*.example.com"}); err == nil {
		t.Fatal("CanUseDNS01 must reject multi-level wildcard")
	}

	dnsProv := &mockDNS01Provider{}
	acmeSrv, _ := startMockACMEDNS01Server(t, dnsProv)
	defer acmeSrv.Close()

	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "opshub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, err := secret.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	st.SetSecretBox(box)

	issuer, err := NewACMEWithStore(acmeSrv.URL+"/directory", "", dataDir, st, box)
	if err != nil {
		t.Fatal(err)
	}
	issuer.http = acmeSrv.Client()

	// 1. Successful wildcard issuance: Present -> Poll -> Issue -> CleanUp via defer!
	polls := 0
	cert, err := issuer.ObtainDNS01(t.Context(), "admin@example.com", []string{"*.example.com"}, dnsProv, DNS01Options{
		PropagationTimeout: 5 * time.Second,
		PollInterval:       10 * time.Millisecond,
		CheckPropagation: func(_ context.Context, fqdn, expected string) (bool, error) {
			polls++
			dnsProv.mu.Lock()
			got := dnsProv.records[fqdn]
			dnsProv.mu.Unlock()
			return polls >= 2 && got == expected, nil
		},
	}, func(string) {})
	if err != nil {
		t.Fatalf("ObtainDNS01 wildcard failed: %v", err)
	}
	if len(cert.Domains) != 1 || cert.Domains[0] != "*.example.com" {
		t.Fatalf("unexpected issued SANs: %v", cert.Domains)
	}
	if _, err := tls.X509KeyPair([]byte(cert.CertPEM), []byte(cert.KeyPEM)); err != nil {
		t.Fatalf("issued cert/key pair invalid: %v", err)
	}
	dnsProv.mu.Lock()
	presents := len(dnsProv.presents)
	cleanups := len(dnsProv.cleanups)
	remaining := len(dnsProv.records)
	dnsProv.mu.Unlock()
	if presents != 1 || cleanups != 1 || remaining != 0 {
		t.Fatalf("expected 1 present, 1 defer cleanup, 0 remaining; got %d/%d/%d", presents, cleanups, remaining)
	}

	// Verify saving site encrypts the issued private key at rest!
	ctx := context.Background()
	u, _ := st.CreateUser(ctx, "admin", "hash")
	tok, _, _ := st.CreateEnrollToken(ctx, u.ID, time.Hour)
	srv, _, _ := st.RegisterServer(ctx, tok, store.HostInfo{Hostname: "h1"})
	site := &store.Site{
		ServerID:            srv.ID,
		Name:                "_wildcard.example.com",
		Domains:             []string{"*.example.com"},
		Type:                "proxy",
		Config:              store.SiteConfig{Upstream: "http://127.0.0.1:3000"},
		CertIssuer:          "letsencrypt_dns01",
		CertChallengeType:   "dns-01",
		CertDNSCredentialID: "dnsc_1",
		CertPEM:             cert.CertPEM,
		KeyPEM:              cert.KeyPEM,
		CertDomains:         cert.Domains,
		CertNotAfter:        cert.NotAfter.Unix(),
		CertAutoRenew:       true,
	}
	if err := st.SaveSite(ctx, site); err != nil {
		t.Fatalf("SaveSite: %v", err)
	}
	var rawKey string
	if err := st.DB().QueryRow(`SELECT key_pem FROM sites WHERE id = ?`, site.ID).Scan(&rawKey); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawKey, "enc:v1:") || strings.Contains(rawKey, "BEGIN") {
		t.Fatalf("issued wildcard key_pem was not encrypted at rest: %q", rawKey)
	}

	// 2. Propagation timeout must still execute deferred CleanUp!
	dnsProvFail := &mockDNS01Provider{}
	acmeSrvFail, _ := startMockACMEDNS01Server(t, dnsProvFail)
	defer acmeSrvFail.Close()
	issuerFail, err := NewACMEWithStore(acmeSrvFail.URL+"/directory", "", dataDir, st, box)
	if err != nil {
		t.Fatal(err)
	}
	issuerFail.http = acmeSrvFail.Client()

	_, err = issuerFail.ObtainDNS01(t.Context(), "admin@example.com", []string{"*.example.com"}, dnsProvFail, DNS01Options{
		PropagationTimeout: 40 * time.Millisecond,
		PollInterval:       10 * time.Millisecond,
		CheckPropagation: func(_ context.Context, _, _ string) (bool, error) {
			return false, nil
		},
	}, func(string) {})
	if err == nil {
		t.Fatal("expected propagation timeout error")
	}
	dnsProvFail.mu.Lock()
	deferCleanups := len(dnsProvFail.cleanups)
	deferRemaining := len(dnsProvFail.records)
	dnsProvFail.mu.Unlock()
	if deferCleanups != 1 || deferRemaining != 0 {
		t.Fatalf("deferred CleanUp did not run on failure: cleanups=%d remaining=%d", deferCleanups, deferRemaining)
	}
}
