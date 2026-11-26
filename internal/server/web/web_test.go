package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/store"
)

func testEnv() *Env {
	return ResolveEnv(&store.WebEnv{Mode: "docker", BaseDir: "/opt/opshub", HTTPPort: 80, HTTPSPort: 443, NginxVersion: "1.28.0"})
}

func TestNormalizeRejectsInjection(t *testing.T) {
	env := testEnv()
	bad := []store.Site{
		{Domains: []string{"evil.com; include /etc/passwd"}, Type: "static"},
		{Domains: []string{"a.com\nserver {"}, Type: "static"},
		{Domains: []string{"ok.com"}, Type: "proxy", Config: store.SiteConfig{Upstream: "http://127.0.0.1:80; return 200"}},
		{Domains: []string{"ok.com"}, Type: "proxy", Config: store.SiteConfig{Upstream: "http://x/}"}},
		{Domains: []string{"ok.com"}, Type: "proxy", Config: store.SiteConfig{Upstream: "ftp://x"}},
		{Domains: []string{"ok.com"}, Type: "proxy", Config: store.SiteConfig{Upstream: "http://user:pw@x"}},
		{Domains: []string{"ok.com"}, Type: "redirect", Config: store.SiteConfig{RedirectURL: "https://x.com\" ;"}},
		{Domains: []string{"ok.com"}, Type: "static", Config: store.SiteConfig{Root: "/var/www/a;b"}},
		{Domains: []string{"ok.com"}, Type: "static", Config: store.SiteConfig{Root: "relative/path"}},
		{Domains: []string{"ok.com"}, Type: "static", Config: store.SiteConfig{Root: "/"}},
		{Domains: []string{"ok.com"}, Type: "php"},
		{Domains: []string{}, Type: "static"},
	}
	for i := range bad {
		s := bad[i]
		if err := Normalize(&s, env); err == nil {
			t.Errorf("case %d should be rejected: %+v", i, bad[i])
		}
	}
}

func TestNormalizeDefaults(t *testing.T) {
	s := &store.Site{Domains: []string{" Example.COM ", "www.example.com", "example.com"}, Type: "static"}
	if err := Normalize(s, testEnv()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(s.Domains, ",") != "example.com,www.example.com" {
		t.Fatalf("domains not lowercased/deduped: %v", s.Domains)
	}
	if s.Name != "example.com" || s.Config.Root != "/opt/opshub/www/example.com" || s.Config.MaxBodyMB != 50 {
		t.Fatalf("defaults: %+v", s)
	}
	w := &store.Site{Domains: []string{"*.example.com"}, Type: "redirect", Config: store.SiteConfig{RedirectURL: "https://example.com"}}
	if err := Normalize(w, testEnv()); err != nil || w.Name != "_wildcard.example.com" || w.Config.RedirectCode != 301 {
		t.Fatalf("wildcard: %+v %v", w, err)
	}
	ip := &store.Site{Domains: []string{"10.0.0.5"}, Type: "proxy", Config: store.SiteConfig{Upstream: "http://127.0.0.1:3000"}}
	if err := Normalize(ip, testEnv()); err != nil {
		t.Fatalf("IP as server_name should be allowed: %v", err)
	}
}

func TestRender(t *testing.T) {
	env := testEnv()
	s := &store.Site{Domains: []string{"example.com", "www.example.com"}, Type: "proxy",
		Config: store.SiteConfig{Upstream: "http://127.0.0.1:3000", PreserveHost: true, ForceHTTPS: true, HSTS: true}}
	if err := Normalize(s, env); err != nil {
		t.Fatal(err)
	}
	// Without a certificate: no TLS server block, no redirect.
	conf := Render(s, env)
	if strings.Contains(conf, "ssl") || strings.Contains(conf, "return 301") {
		t.Fatalf("HTTP-only site must not have TLS or redirect:\n%s", conf)
	}
	if !strings.Contains(conf, "proxy_pass http://127.0.0.1:3000;") || !strings.Contains(conf, "server_name example.com www.example.com;") {
		t.Fatalf("missing proxy settings:\n%s", conf)
	}

	// Persisted site (ID > 0) automatically wires glob-safe WAF include.
	s.ID = 7
	confWithID := Render(s, env)
	if !strings.Contains(confWithID, "include /opt/opshub/nginx/opshub-waf/site-7*.conf;") {
		t.Fatalf("expected WAF include directive for persisted site, got:\n%s", confWithID)
	}
	s.ID = 0

	s.CertPEM, s.KeyPEM = "cert", "key"
	conf = Render(s, env)
	for _, want := range []string{
		"listen 443 ssl;", "http2 on;", "return 301 https://$host$request_uri;",
		"ssl_certificate /opt/opshub/nginx/certs/.opshub-tls-preview/fullchain.pem;",
		"Strict-Transport-Security", "location ^~ /.well-known/acme-challenge/",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in:\n%s", want, conf)
		}
	}
	if strings.Count(conf, "{") != strings.Count(conf, "}") {
		t.Fatal("unbalanced braces")
	}

	// Old nginx: http2 goes on the listen line; custom HTTPS port in redirect.
	old := ResolveEnv(&store.WebEnv{Mode: "native", HTTPPort: 8080, HTTPSPort: 8443, NginxVersion: "1.18.0"})
	conf = Render(s, old)
	if !strings.Contains(conf, "listen 8443 ssl http2;") || strings.Contains(conf, "http2 on;") ||
		!strings.Contains(conf, "https://$host:8443$request_uri") || !strings.Contains(conf, "/etc/nginx/opshub-certs/.opshub-tls-preview") {
		t.Fatalf("legacy/native rendering wrong:\n%s", conf)
	}
}

func TestNginxAtLeast(t *testing.T) {
	cases := map[string]bool{"1.25.1": true, "1.25.0": false, "1.30.6": true, "1.18.0": false, "2.0.0": true}
	for v, want := range cases {
		if got := nginxAtLeast(v, [3]int{1, 25, 1}); got != want {
			t.Errorf("nginxAtLeast(%s) = %v", v, got)
		}
	}
	if nginxVersion("nginx version: nginx/1.30.6\n") != "1.30.6" {
		t.Fatal("version parse")
	}
}

func selfSigned(t *testing.T, names []string, notAfter time.Time) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
}

func TestParseCertificate(t *testing.T) {
	c, k := selfSigned(t, []string{"*.example.com", "example.com"}, time.Now().Add(90*24*time.Hour))
	cert, err := ParseCertificate(c, k)
	if err != nil {
		t.Fatal(err)
	}
	missing := cert.Missing([]string{"example.com", "www.example.com", "a.b.example.com", "other.com"})
	if strings.Join(missing, ",") != "a.b.example.com,other.com" {
		t.Fatalf("wildcard coverage wrong: %v", missing)
	}

	_, otherKey := selfSigned(t, []string{"example.com"}, time.Now().Add(time.Hour))
	if _, err := ParseCertificate(c, otherKey); err == nil {
		t.Fatal("mismatched key must be rejected")
	}
	ec, ek := selfSigned(t, []string{"example.com"}, time.Now().Add(-time.Hour))
	if _, err := ParseCertificate(ec, ek); err == nil {
		t.Fatal("expired certificate must be rejected")
	}
}

func TestCanUseHTTP01(t *testing.T) {
	if CanUseHTTP01([]string{"example.com", "www.example.com"}) != nil {
		t.Fatal("plain domains should be fine")
	}
	for _, bad := range [][]string{{"*.example.com"}, {"10.0.0.1"}, {"localhost"}} {
		if CanUseHTTP01(bad) == nil {
			t.Errorf("%v should be rejected for HTTP-01", bad)
		}
	}
}
