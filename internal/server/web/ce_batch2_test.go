package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/store"
)

func TestCEBatch2_NativeCertRootUsesNginxDirectory(t *testing.T) {
	env := ResolveEnv(&store.WebEnv{Mode: "native", HTTPPort: 80, HTTPSPort: 443})
	if env.CertRoot != "/etc/nginx/opshub-certs" {
		t.Fatalf("native CertRoot = %q, want /etc/nginx/opshub-certs", env.CertRoot)
	}
	if strings.HasPrefix(env.CertRoot, "/etc/opshub") {
		t.Fatalf("native CertRoot %q must not live under protected /etc/opshub", env.CertRoot)
	}
}

func TestCEBatch2_HotlinkProtectionDeduplicatesServerNames(t *testing.T) {
	env := ResolveEnv(&store.WebEnv{Mode: "native", HTTPPort: 80, HTTPSPort: 443})
	s := &store.Site{
		ID:      5,
		Domains: []string{"demo.opshub.local"},
		Type:    "static",
		Config: store.SiteConfig{
			Root: "/var/www/demo",
			HotlinkProtection: &store.HotlinkConfig{
				Enabled:           true,
				Extensions:        []string{"jpg", "png"},
				AllowedReferers:   []string{"demo.opshub.local", "DEMO.OPSHUB.LOCAL", "none", "blocked", "server_names", "*.partner.local", "*.PARTNER.LOCAL"},
				AllowEmptyReferer: true,
			},
		},
	}
	if err := Normalize(s, env); err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}
	conf := Render(s, env)
	wantLine := "valid_referers none blocked server_names *.partner.local;"
	if !strings.Contains(conf, wantLine) {
		t.Fatalf("expected deduplicated valid_referers %q, got:\n%s", wantLine, conf)
	}
	if strings.Contains(conf, "valid_referers none blocked server_names demo.opshub.local") {
		t.Fatalf("valid_referers must not repeat site domain covered by server_names:\n%s", conf)
	}

	// Only site's own domain in allowed_referers -> valid_referers none blocked server_names;
	s.Config.HotlinkProtection.AllowedReferers = []string{"demo.opshub.local"}
	conf2 := Render(s, env)
	if !strings.Contains(conf2, "valid_referers none blocked server_names;") {
		t.Fatalf("expected clean valid_referers without duplicate site domain:\n%s", conf2)
	}
	if err := ValidateRawSiteConfig(conf2); err != nil {
		t.Fatalf("rendered native config with hotlink + WAF include must pass ValidateRawSiteConfig: %v", err)
	}
}

func TestCEBatch2_ValidateRawSiteConfigAllowsManagedWAFIncludeAndBlocksMalicious(t *testing.T) {
	env := ResolveEnv(&store.WebEnv{Mode: "native", HTTPPort: 80, HTTPSPort: 443})
	s := &store.Site{
		ID:      5,
		Domains: []string{"demo.opshub.local"},
		Type:    "static",
		Config:  store.SiteConfig{Root: "/var/www/demo"},
	}
	if err := Normalize(s, env); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	conf := Render(s, env)
	if !strings.Contains(conf, "include /etc/nginx/opshub-waf/site-5*.conf;") {
		t.Fatalf("expected managed native WAF include in rendered config:\n%s", conf)
	}
	if err := ValidateRawSiteConfig(conf); err != nil {
		t.Fatalf("CE-BUG-10 regression: rollback ValidateRawSiteConfig rejected OpsHub WAF include: %v", err)
	}

	// Malicious includes MUST remain strictly rejected with *ValidationError.
	malicious := []string{
		"server { include /etc/passwd; }",
		"server { include /etc/nginx/opshub-waf/../../etc/shadow; }",
		"server { include /etc/nginx/opshub-waf/*.conf; }",
		"server { include /etc/nginx/nginx.conf; }",
		"server { include /etc/nginx/opshub-waf/site-5.conf/../evil.conf; }",
	}
	for _, bad := range malicious {
		var ve *ValidationError
		if err := ValidateRawSiteConfig(bad); !errors.As(err, &ve) {
			t.Errorf("expected ValidationError for %q, got %v", bad, err)
		}
	}

	// User-supplied Extra block must still block /etc includes.
	var ve *ValidationError
	if err := ValidateExtraDirectives("include /etc/nginx/opshub-waf/site-5*.conf;"); !errors.As(err, &ve) {
		t.Fatalf("ValidateExtraDirectives should still reject /etc includes, got %v", err)
	}
}

func makeExplicitP256ParamsDER(t *testing.T) []byte {
	t.Helper()
	p := elliptic.P256().Params()
	a := new(big.Int).Sub(p.P, big.NewInt(3))
	base := elliptic.Marshal(elliptic.P256(), p.Gx, p.Gy)
	raw, err := asn1.Marshal(explicitECParameters{
		Version: 1,
		FieldID: explicitECFieldID{
			FieldType: oidPrimeField,
			Prime:     p.P,
		},
		Curve: explicitECCurve{
			A: a.Bytes(),
			B: p.B.Bytes(),
		},
		Base:     base,
		Order:    p.N,
		Cofactor: big.NewInt(1),
	})
	if err != nil {
		t.Fatalf("marshal explicit EC params: %v", err)
	}
	return raw
}

func TestCEBatch2_ParseCertificateSupportsOpenSSL3ECDSAFormats(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "demo.opshub.local"},
		DNSNames:     []string{"demo.opshub.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))

	// 1. Multi-block PEM: `EC PARAMETERS` block preceding `EC PRIVATE KEY` block (openssl ecparam -genkey).
	ecDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	oidBytes, _ := asn1.Marshal(oidNamedCurveP256)
	multiBlockKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: oidBytes})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}))

	parsed1, err := ParseCertificate(certPEM, multiBlockKeyPEM)
	if err != nil {
		t.Fatalf("ParseCertificate failed on EC PARAMETERS + EC PRIVATE KEY PEM: %v", err)
	}
	if strings.Contains(parsed1.KeyPEM, "BEGIN EC PARAMETERS") {
		t.Fatalf("expected stored KeyPEM to strip leading EC PARAMETERS block, got:\n%s", parsed1.KeyPEM)
	}
	if len(parsed1.Domains) != 1 || parsed1.Domains[0] != "demo.opshub.local" {
		t.Fatalf("unexpected parsed domains: %v", parsed1.Domains)
	}

	// 2. OpenSSL 3 explicit ECParameters in BOTH certificate SPKI and PKCS#8 PRIVATE KEY
	// (reproduces `x509: invalid ECDSA parameters` from `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes`).
	explicitParamsDER := makeExplicitP256ParamsDER(t)

	// Rewrite PKCS#8 private key to use explicit ECParameters.
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var pkcs8 struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(pkcs8DER, &pkcs8); err != nil {
		t.Fatal(err)
	}
	pkcs8.Algo.Parameters = asn1.RawValue{FullBytes: explicitParamsDER}
	explicitKeyDER, err := asn1.Marshal(pkcs8)
	if err != nil {
		t.Fatal(err)
	}
	explicitKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: explicitKeyDER}))

	// Rewrite cert SPKI to use explicit ECParameters.
	var rawCert struct {
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}
	if _, err := asn1.Unmarshal(certDER, &rawCert); err != nil {
		t.Fatal(err)
	}
	var tbs struct {
		Raw                asn1.RawContent
		Version            int `asn1:"optional,explicit,default:0,tag:0"`
		SerialNumber       *big.Int
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Issuer             asn1.RawValue
		Validity           asn1.RawValue
		Subject            asn1.RawValue
		PublicKey          struct {
			Raw       asn1.RawContent
			Algorithm pkix.AlgorithmIdentifier
			PublicKey asn1.BitString
		}
		UniqueId        asn1.BitString `asn1:"optional,tag:1"`
		SubjectUniqueId asn1.BitString `asn1:"optional,tag:2"`
		Extensions      []asn1.RawValue `asn1:"optional,explicit,tag:3"`
	}
	if _, err := asn1.Unmarshal(rawCert.TBSCertificate.FullBytes, &tbs); err != nil {
		t.Fatal(err)
	}
	tbs.Raw = nil
	tbs.PublicKey.Raw = nil
	tbs.PublicKey.Algorithm.Parameters = asn1.RawValue{FullBytes: explicitParamsDER}
	newTBS, err := asn1.Marshal(tbs)
	if err != nil {
		t.Fatal(err)
	}
	rawCert.TBSCertificate = asn1.RawValue{FullBytes: newTBS}
	explicitCertDER, err := asn1.Marshal(rawCert)
	if err != nil {
		t.Fatal(err)
	}
	explicitCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: explicitCertDER}))

	// Confirm Go's raw x509.ParseCertificate rejects this exact OpenSSL 3 format with `invalid ECDSA parameters`.
	if _, stdErr := x509.ParseCertificate(explicitCertDER); stdErr == nil || !strings.Contains(stdErr.Error(), "invalid ECDSA parameters") {
		t.Fatalf("expected fixture to trigger Go's x509 invalid ECDSA parameters, got %v", stdErr)
	}

	parsed2, err := ParseCertificate(explicitCertPEM, explicitKeyPEM)
	if err != nil {
		t.Fatalf("CE-BUG-11 regression: ParseCertificate failed on OpenSSL 3 explicit ECDSA cert+key: %v", err)
	}
	if len(parsed2.Domains) != 1 || parsed2.Domains[0] != "demo.opshub.local" {
		t.Fatalf("unexpected domains from explicit EC cert: %v", parsed2.Domains)
	}

	// Mismatched explicit key MUST still be rejected!
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherPKCS8, _ := x509.MarshalPKCS8PrivateKey(otherKey)
	otherKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: otherPKCS8}))
	if _, err := ParseCertificate(explicitCertPEM, otherKeyPEM); err == nil {
		t.Fatal("mismatched key against explicit EC cert must be rejected")
	}
}
