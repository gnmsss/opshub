package web

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	sitedomain "opshub/internal/modules/site/domain"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

// LetsEncrypt is the production ACME directory.
const LetsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

const acmeAccountKeyPurpose = "acme_account_key"

// ACME obtains certificates with the HTTP-01 challenge. When configured with a
// Store and secret.Box, the account private key is persisted encrypted in the
// acme_accounts table (auto-importing and securely removing any legacy
// plaintext <dataDir>/acme/account.key on first load).
type ACME struct {
	directory string
	keyPath   string
	http      *http.Client
	store     *store.Store
	box       *secret.Box

	mu         sync.Mutex
	client     *acme.Client
	registered string // email the account was registered with this run
}

// NewACME creates an issuer. caCertFile optionally adds a trusted root for
// the ACME server's TLS (only needed for test CAs such as Pebble).
func NewACME(directory, caCertFile, dataDir string) (*ACME, error) {
	return NewACMEWithStore(directory, caCertFile, dataDir, nil, nil)
}

// NewACMEWithStore creates an issuer backed by encrypted database persistence
// in acme_accounts. legacyDataDir is inspected once to import and securely
// delete any pre-existing plaintext <dataDir>/acme/account.key.
func NewACMEWithStore(directory, caCertFile, dataDir string, st *store.Store, box *secret.Box) (*ACME, error) {
	hc := &http.Client{Timeout: 60 * time.Second}
	if caCertFile != "" {
		pemBytes, err := os.ReadFile(caCertFile)
		if err != nil {
			return nil, err
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no certificates in %s", caCertFile)
		}
		hc.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	}
	var keyPath string
	if dataDir != "" {
		keyPath = filepath.Join(dataDir, "acme", "account.key")
	}
	return &ACME{
		directory: directory,
		keyPath:   keyPath,
		http:      hc,
		store:     st,
		box:       box,
	}, nil
}

func parseACMEPrivateKey(pemBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("invalid ACME account key PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if signer, ok := k.(crypto.Signer); ok {
			return signer, nil
		}
		return nil, errors.New("unsupported PKCS#8 ACME account key type")
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, errors.New("unable to parse ACME account private key")
}

func encodeACMEPrivateKeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func secureRemoveFile(p string) {
	if p == "" {
		return
	}
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	if f, err := os.OpenFile(p, os.O_WRONLY, 0); err == nil {
		if size := fi.Size(); size > 0 && size <= 1<<20 {
			zeros := make([]byte, size)
			_, _ = f.WriteAt(zeros, 0)
			_ = f.Sync()
		}
		_ = f.Close()
	}
	_ = os.Remove(p)
}

func (a *ACME) accountKey(ctx context.Context, email string) (crypto.Signer, error) {
	if a.store != nil {
		return a.accountKeyFromStore(ctx, email)
	}
	if b, err := os.ReadFile(a.keyPath); err == nil {
		key, err := parseACMEPrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("invalid ACME account key %s: %w", a.keyPath, err)
		}
		return key, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, _ := x509.MarshalECPrivateKey(key)
	if err := os.MkdirAll(filepath.Dir(a.keyPath), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(a.keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func (a *ACME) accountKeyFromStore(ctx context.Context, email string) (crypto.Signer, error) {
	if a.box == nil {
		return nil, errors.New("secret box required for encrypted ACME account storage")
	}
	acct, err := a.store.GetACMEAccount(ctx, "default", a.directory)
	if err == nil {
		plain, decErr := a.box.DecryptBound(secret.Binding{
			Purpose:  acmeAccountKeyPurpose,
			ServerID: acct.ID,
			Revision: acct.Revision,
		}, acct.AccountKeyEnc)
		if decErr != nil {
			// Fallback if encrypted with unbound Box.Encrypt.
			if s, fallbackErr := a.box.Decrypt(acct.AccountKeyEnc); fallbackErr == nil {
				plain = []byte(s)
				decErr = nil
			}
		}
		if decErr != nil {
			return nil, fmt.Errorf("decrypt ACME account key: %w", decErr)
		}
		key, err := parseACMEPrivateKey(plain)
		if err != nil {
			return nil, err
		}
		// Clean up any lingering legacy plaintext account.key once DB copy is verified.
		secureRemoveFile(a.keyPath)
		return key, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}

	var key crypto.Signer
	importedLegacy := false
	if a.keyPath != "" {
		if b, readErr := os.ReadFile(a.keyPath); readErr == nil {
			parsed, parseErr := parseACMEPrivateKey(b)
			if parseErr != nil {
				return nil, fmt.Errorf("invalid legacy ACME account key %s: %w", a.keyPath, parseErr)
			}
			key = parsed
			importedLegacy = true
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return nil, readErr
		}
	}
	if key == nil {
		gen, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			return nil, genErr
		}
		key = gen
	}
	pemBytes, err := encodeACMEPrivateKeyPEM(key)
	if err != nil {
		return nil, err
	}
	rec := &store.ACMEAccount{
		ID:           store.RandomToken(16),
		OrgID:        "default",
		DirectoryURL: a.directory,
		Email:        email,
		Revision:     1,
		KeyVersion:   1,
	}
	enc, err := a.box.EncryptBound(secret.Binding{
		Purpose:  acmeAccountKeyPurpose,
		ServerID: rec.ID,
		Revision: rec.Revision,
	}, pemBytes)
	if err != nil {
		return nil, fmt.Errorf("encrypt ACME account key: %w", err)
	}
	rec.AccountKeyEnc = enc
	if err := a.store.SaveACMEAccount(ctx, rec); err != nil {
		return nil, err
	}
	if importedLegacy {
		secureRemoveFile(a.keyPath)
	}
	return key, nil
}

// account returns a client with a registered account for email.
func (a *ACME) account(ctx context.Context, email string) (*acme.Client, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.client == nil {
		key, err := a.accountKey(ctx, email)
		if err != nil {
			return nil, err
		}
		a.client = &acme.Client{Key: key, DirectoryURL: a.directory, HTTPClient: a.http, UserAgent: "opshub"}
	}
	if a.registered != email {
		acct := &acme.Account{Contact: []string{"mailto:" + email}}
		reg, err := a.client.Register(ctx, acct, acme.AcceptTOS)
		if errors.Is(err, acme.ErrAccountAlreadyExists) {
			// Same key, possibly a different contact: update it.
			var uerr error
			if reg, uerr = a.client.UpdateReg(ctx, acct); uerr != nil {
				return nil, fmt.Errorf("更新 ACME 账号失败：%w", uerr)
			}
		} else if err != nil {
			return nil, fmt.Errorf("注册 ACME 账号失败：%w", err)
		}
		a.registered = email
		if a.store != nil {
			uri := ""
			if reg != nil {
				uri = reg.URI
			}
			_ = a.store.UpdateACMEAccountMeta(ctx, "default", a.directory, email, uri)
		}
	}
	return a.client, nil
}

// Cert is an issued certificate.
type Cert struct {
	CertPEM  string
	KeyPEM   string
	Domains  []string
	NotAfter time.Time
}

// CanUseHTTP01 reports why domains can't be validated over HTTP, if so.
func CanUseHTTP01(domains []string) error {
	for _, d := range domains {
		if strings.HasPrefix(d, "*.") {
			return fmt.Errorf("通配符域名 %s 需要 DNS-01 验证，请选择 DNS-01 方式并配置 DNS 凭据", d)
		}
		if net.ParseIP(d) != nil {
			return fmt.Errorf("%s 是 IP 地址，Let's Encrypt 只为域名签发证书", d)
		}
		if !strings.Contains(d, ".") {
			return fmt.Errorf("%s 不是公网域名", d)
		}
	}
	return nil
}

// CanUseDNS01 reports whether domains are eligible for ACME DNS-01 validation
// (including wildcard domains such as *.example.com).
func CanUseDNS01(domains []string) error {
	if len(domains) == 0 {
		return errors.New("至少需要一个域名")
	}
	for _, d := range domains {
		if net.ParseIP(d) != nil {
			return fmt.Errorf("%s 是 IP 地址，Let's Encrypt 只为域名签发证书", d)
		}
		base := strings.TrimPrefix(d, "*.")
		if strings.Contains(base, "*") {
			return fmt.Errorf("不支持多级通配符域名 %s", d)
		}
		if !strings.Contains(base, ".") {
			return fmt.Errorf("%s 不是公网域名", d)
		}
	}
	return nil
}

// DNS01Options configures TXT record propagation polling for ACME DNS-01.
type DNS01Options struct {
	PropagationTimeout time.Duration
	PollInterval       time.Duration
	CheckPropagation   func(ctx context.Context, fqdn, expected string) (bool, error)
}

func defaultCheckTXTPropagation(ctx context.Context, fqdn, expected string) (bool, error) {
	txts, err := net.DefaultResolver.LookupTXT(ctx, fqdn)
	if err != nil {
		return false, err
	}
	for _, t := range txts {
		if strings.TrimSpace(t) == expected {
			return true, nil
		}
	}
	return false, nil
}

func waitDNSPropagation(ctx context.Context, fqdn, expected string, opts DNS01Options) error {
	timeout := opts.PropagationTimeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	interval := opts.PollInterval
	if interval <= 0 {
		interval = 3 * time.Second
	}
	check := opts.CheckPropagation
	if check == nil {
		check = defaultCheckTXTPropagation
	}
	deadlineCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var lastErr error
	for {
		ok, err := check(deadlineCtx, fqdn, expected)
		if ok {
			return nil
		}
		if err != nil {
			lastErr = err
		}
		select {
		case <-deadlineCtx.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if lastErr != nil {
				return fmt.Errorf("等待 DNS TXT 记录 %s 生效超时：%v", fqdn, lastErr)
			}
			return fmt.Errorf("等待 DNS TXT 记录 %s 生效超时", fqdn)
		case <-time.After(interval):
		}
	}
}

// ObtainDNS01 runs a full ACME order using DNS-01 challenges (supporting *.domain.com wildcards).
// Every presented TXT record is cleaned up via defer even on validation failure or cancellation.
func (a *ACME) ObtainDNS01(ctx context.Context, email string, domains []string,
	provider sitedomain.DNSProvider, opts DNS01Options, logf func(string)) (*Cert, error) {
	if err := CanUseDNS01(domains); err != nil {
		return nil, err
	}
	if provider == nil {
		return nil, errors.New("DNS-01 验证需要有效的 DNS 服务商凭据")
	}
	if logf == nil {
		logf = func(string) {}
	}
	client, err := a.account(ctx, email)
	if err != nil {
		return nil, err
	}
	logf("创建 DNS-01 证书订单（" + provider.Name() + "）：" + strings.Join(domains, ", "))
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domains...))
	if err != nil {
		return nil, fmt.Errorf("创建订单失败：%w", err)
	}

	// Clean up all presented TXT records on function exit regardless of outcome.
	type presentedRecord struct {
		domain string
		value  string
	}
	var presented []presentedRecord
	defer func() {
		for _, rec := range presented {
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			_ = provider.CleanUp(cleanCtx, rec.domain, rec.value)
			cancel()
		}
	}()

	for _, u := range order.AuthzURLs {
		z, err := client.GetAuthorization(ctx, u)
		if err != nil {
			return nil, err
		}
		if z.Status == acme.StatusValid {
			logf(z.Identifier.Value + "：此前已验证")
			continue
		}
		var chal *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == "dns-01" {
				chal = c
				break
			}
		}
		if chal == nil {
			return nil, fmt.Errorf("%s 不支持 DNS-01 验证", z.Identifier.Value)
		}
		txtVal, err := client.DNS01ChallengeRecord(chal.Token)
		if err != nil {
			return nil, err
		}
		targetDomain := z.Identifier.Value
		fqdn := sitedomain.ACMEChallengeFQDN(targetDomain)
		logf(targetDomain + "：正在通过 " + provider.Name() + " 写入 TXT 记录 " + fqdn)
		if err := provider.Present(ctx, targetDomain, txtVal); err != nil {
			return nil, fmt.Errorf("写入 DNS TXT 记录失败：%w", err)
		}
		presented = append(presented, presentedRecord{domain: targetDomain, value: txtVal})

		logf(targetDomain + "：等待 DNS TXT 记录生效…")
		if err := waitDNSPropagation(ctx, fqdn, txtVal, opts); err != nil {
			return nil, err
		}
		logf(targetDomain + "：提交 ACME DNS-01 验证…")
		if _, err := client.Accept(ctx, chal); err != nil {
			return nil, fmt.Errorf("%s DNS-01 接受挑战失败：%s", targetDomain, acmeDetail(err))
		}
		if _, err := client.WaitAuthorization(ctx, z.URI); err != nil {
			return nil, fmt.Errorf("%s DNS-01 验证失败：%s", targetDomain, acmeDetail(err))
		}
		logf(targetDomain + "：DNS-01 验证通过")
	}

	return a.finalizeOrder(ctx, client, order, domains, logf)
}

func (a *ACME) finalizeOrder(ctx context.Context, client *acme.Client, order *acme.Order, domains []string, logf func(string)) (*Cert, error) {
	var err error
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return nil, fmt.Errorf("订单未就绪：%s", acmeDetail(err))
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: domains[0]}, DNSNames: domains,
	}, key)
	if err != nil {
		return nil, err
	}
	logf("签发证书…")
	// CreateCertFromOrder (not CreateOrderCert) keeps the order URL, which is
	// needed when the CA answers finalize with "processing".
	der, _, err := client.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return nil, fmt.Errorf("签发失败：%s", acmeDetail(err))
	}
	var chain strings.Builder
	for _, d := range der {
		chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d}))
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return nil, err
	}
	return &Cert{
		CertPEM:  chain.String(),
		KeyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		Domains:  leaf.DNSNames,
		NotAfter: leaf.NotAfter,
	}, nil
}

// Obtain runs a full ACME order. present must make keyAuth reachable at
// http://<domain>/.well-known/acme-challenge/<token>; cleanup removes it.
func (a *ACME) Obtain(ctx context.Context, email string, domains []string,
	present func(token, keyAuth string) error, cleanup func(token string), logf func(string)) (*Cert, error) {
	if err := CanUseHTTP01(domains); err != nil {
		return nil, err
	}
	client, err := a.account(ctx, email)
	if err != nil {
		return nil, err
	}
	logf("创建证书订单：" + strings.Join(domains, ", "))
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domains...))
	if err != nil {
		return nil, fmt.Errorf("创建订单失败：%w", err)
	}
	for _, u := range order.AuthzURLs {
		z, err := client.GetAuthorization(ctx, u)
		if err != nil {
			return nil, err
		}
		if z.Status == acme.StatusValid {
			logf(z.Identifier.Value + "：此前已验证")
			continue
		}
		var chal *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == "http-01" {
				chal = c
			}
		}
		if chal == nil {
			return nil, fmt.Errorf("%s 不支持 HTTP 验证", z.Identifier.Value)
		}
		keyAuth, err := client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return nil, err
		}
		if err := present(chal.Token, keyAuth); err != nil {
			return nil, fmt.Errorf("写入验证文件失败：%w", err)
		}
		logf(z.Identifier.Value + "：验证中（CA 将访问 http://" + z.Identifier.Value + "/.well-known/acme-challenge/…）")
		_, err = client.Accept(ctx, chal)
		if err == nil {
			_, err = client.WaitAuthorization(ctx, z.URI)
		}
		cleanup(chal.Token)
		if err != nil {
			return nil, fmt.Errorf("%s 验证失败：%s。请确认域名已解析到这台服务器，且 80 端口可以从公网访问", z.Identifier.Value, acmeDetail(err))
		}
		logf(z.Identifier.Value + "：验证通过")
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return nil, fmt.Errorf("订单未就绪：%s", acmeDetail(err))
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: domains[0]}, DNSNames: domains,
	}, key)
	if err != nil {
		return nil, err
	}
	logf("签发证书…")
	// CreateCertFromOrder (not CreateOrderCert) keeps the order URL, which is
	// needed when the CA answers finalize with "processing".
	der, _, err := client.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return nil, fmt.Errorf("签发失败：%s", acmeDetail(err))
	}
	var chain strings.Builder
	for _, d := range der {
		chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d}))
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return nil, err
	}
	return &Cert{
		CertPEM:  chain.String(),
		KeyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		Domains:  leaf.DNSNames,
		NotAfter: leaf.NotAfter,
	}, nil
}

func acmeDetail(err error) string {
	var ae *acme.Error
	if errors.As(err, &ae) && ae.Detail != "" {
		return ae.Detail
	}
	var oe *acme.OrderError
	if errors.As(err, &oe) {
		return "订单状态 " + oe.Status
	}
	var ze *acme.AuthorizationError
	if errors.As(err, &ze) {
		var parts []string
		for _, e := range ze.Errors {
			parts = append(parts, e.Error())
		}
		return strings.Join(parts, "; ")
	}
	return err.Error()
}

// ParseCertificate validates an uploaded certificate chain and key: they
// must parse, match each other, and the leaf must not be expired.
// Supports RSA, Ed25519, and OpenSSL 3 ECDSA keys (including multi-block PEM
// with leading EC PARAMETERS and explicit NIST curve parameters).
func ParseCertificate(certPEM, keyPEM string) (*Cert, error) {
	return parseCertificateWithECCompat(certPEM, keyPEM)
}

// Missing returns the domains the certificate does not cover.
func (c *Cert) Missing(domains []string) []string {
	var missing []string
	for _, d := range domains {
		ok := false
		for _, n := range c.Domains {
			if n == d || (strings.HasPrefix(n, "*.") && strings.Count(d, ".") == strings.Count(n, ".") && strings.HasSuffix(d, n[1:])) {
				ok = true
				break
			}
		}
		if !ok {
			missing = append(missing, d)
		}
	}
	return missing
}
