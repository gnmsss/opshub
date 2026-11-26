// Package mtls provides reusable Ed25519 CA management, certificate issuance,
// CSR signing, zero-downtime leaf pin rotation, revocation, and strict TLS 1.3
// mTLS configuration helpers for OpsHub agent/server communication.
package mtls

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalidConfig        = errors.New("mtls: invalid configuration")
	ErrCSRTooLarge          = errors.New("mtls: CSR exceeds maximum size")
	ErrRotationInProgress   = errors.New("mtls: certificate rotation already in progress")
	ErrCertificateUntrusted = errors.New("mtls: certificate untrusted")
	ErrCertificateExpired   = errors.New("mtls: certificate expired")
	ErrCertificateRevoked   = errors.New("mtls: certificate revoked")
	ErrAuthenticationDenied = errors.New("mtls: authentication denied")
	ErrPinMismatch          = errors.New("mtls: leaf certificate pin mismatch")
)

const (
	maxCertDERBytes = 64 << 10
	maxCSRPEMBytes  = 64 << 10
	maxChainLen     = 8
	spiffePrefix    = "spiffe://opshub/agent/"
)

// CA holds an Ed25519 Certificate Authority certificate and private key.
type CA struct {
	Cert *x509.Certificate
	Key  ed25519.PrivateKey
}

// IssuedCert represents a newly issued leaf certificate and optional private key.
type IssuedCert struct {
	Cert           *x509.Certificate
	CertPEM        []byte
	KeyPEM         []byte
	LeafSHA256     [32]byte
	FingerprintHex string
	Serial         string
	NotBefore      time.Time
	NotAfter       time.Time
}

// ServerCertOptions configures a server leaf certificate.
type ServerCertOptions struct {
	CommonName  string
	DNSNames    []string
	IPAddresses []net.IP
	Validity    time.Duration
}

// PeerIdentity summarizes a verified mTLS client peer.
type PeerIdentity struct {
	AgentID        string
	LeafSHA256     [32]byte
	FingerprintHex string
	Serial         string
	ExpiresAt      time.Time
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		n = big.NewInt(1)
	}
	return n, nil
}

// GenerateCA creates a new self-signed Ed25519 Root CA.
func GenerateCA(commonName string, validity time.Duration) (*CA, error) {
	if strings.TrimSpace(commonName) == "" || validity <= 0 {
		return nil, ErrInvalidConfig
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("mtls: generate ca key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, fmt.Errorf("mtls: generate serial: %w", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"OpsHub"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("mtls: create ca cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("mtls: parse ca cert: %w", err)
	}
	return &CA{Cert: cert, Key: priv}, nil
}

// ParseCA loads an Ed25519 Root CA from PEM-encoded certificate and PKCS#8 private key.
func ParseCA(certPEM, keyPEM []byte) (*CA, error) {
	certBlock, rest := pem.Decode(bytes.TrimSpace(certPEM))
	if certBlock == nil || certBlock.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalidConfig
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil || !cert.IsCA || !cert.BasicConstraintsValid {
		return nil, ErrInvalidConfig
	}
	keyBlock, rest := pem.Decode(bytes.TrimSpace(keyPEM))
	if keyBlock == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalidConfig
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	priv, ok := parsedKey.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidConfig
	}
	if !publicKeysEqual(priv.Public(), cert.PublicKey) {
		return nil, ErrInvalidConfig
	}
	return &CA{Cert: cert, Key: priv}, nil
}

// MarshalPEM encodes the CA certificate and PKCS#8 private key to PEM.
func (ca *CA) MarshalPEM() (certPEM, keyPEM []byte, err error) {
	if ca == nil || ca.Cert == nil || len(ca.Key) != ed25519.PrivateKeySize {
		return nil, nil, ErrInvalidConfig
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(ca.Key)
	if err != nil {
		return nil, nil, err
	}
	defer clear(keyDER)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// CertPool returns an x509.CertPool containing this CA certificate.
func (ca *CA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	if ca != nil && ca.Cert != nil {
		pool.AddCert(ca.Cert)
	}
	return pool
}

// Fingerprint returns the lowercase hex SHA-256 fingerprint of the CA DER bytes.
func (ca *CA) Fingerprint() string {
	if ca == nil || ca.Cert == nil {
		return ""
	}
	sum := sha256.Sum256(ca.Cert.Raw)
	return hex.EncodeToString(sum[:])
}

// IssueServerCert signs a new Ed25519 server leaf certificate.
func (ca *CA) IssueServerCert(opts ServerCertOptions) (*IssuedCert, error) {
	if ca == nil || ca.Cert == nil || len(ca.Key) != ed25519.PrivateKeySize || opts.Validity <= 0 {
		return nil, ErrInvalidConfig
	}
	if opts.CommonName == "" && len(opts.DNSNames) == 0 && len(opts.IPAddresses) == 0 {
		return nil, ErrInvalidConfig
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: opts.CommonName, Organization: []string{"OpsHub"}},
		DNSNames:     append([]string(nil), opts.DNSNames...),
		IPAddresses:  append([]net.IP(nil), opts.IPAddresses...),
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(opts.Validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	return ca.signLeaf(tmpl, pub, priv)
}

// IssueAgentCert generates a new Ed25519 keypair and client certificate bound to agentID.
func (ca *CA) IssueAgentCert(agentID string, validity time.Duration) (*IssuedCert, error) {
	if !validAgentID(agentID) || validity <= 0 {
		return nil, ErrInvalidConfig
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return ca.issueAgentWithPub(agentID, validity, pub, priv)
}

// GenerateAgentCSR generates a fresh Ed25519 private key and PKCS#10 CSR for agentID.
func GenerateAgentCSR(agentID string) (csrPEM, keyPEM []byte, err error) {
	if !validAgentID(agentID) {
		return nil, nil, ErrInvalidConfig
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	uri, err := url.Parse(spiffePrefix + agentID)
	if err != nil {
		return nil, nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: agentID, Organization: []string{"OpsHub Agent"}},
		URIs:    []*url.URL{uri},
	}, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	defer clear(keyDER)
	csrPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return csrPEM, keyPEM, nil
}

// SignAgentCSR validates an Ed25519 PKCS#10 CSR and signs an agent client certificate.
func (ca *CA) SignAgentCSR(csrPEM []byte, agentID string, validity time.Duration) (*IssuedCert, error) {
	if !validAgentID(agentID) || validity <= 0 {
		return nil, ErrInvalidConfig
	}
	if len(csrPEM) > maxCSRPEMBytes {
		return nil, ErrCSRTooLarge
	}
	trimmed := bytes.TrimSpace(csrPEM)
	if len(trimmed) == 0 {
		return nil, ErrInvalidConfig
	}
	block, rest := pem.Decode(trimmed)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalidConfig
	}
	if len(block.Bytes) > maxCertDERBytes {
		return nil, ErrCSRTooLarge
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, ErrInvalidConfig
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, ErrInvalidConfig
	}
	return ca.issueAgentWithPub(agentID, validity, pub, nil)
}

func (ca *CA) issueAgentWithPub(agentID string, validity time.Duration, pub ed25519.PublicKey, priv ed25519.PrivateKey) (*IssuedCert, error) {
	if ca == nil || ca.Cert == nil || len(ca.Key) != ed25519.PrivateKeySize {
		return nil, ErrInvalidConfig
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	uri, err := url.Parse(spiffePrefix + agentID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: agentID, Organization: []string{"OpsHub Agent"}},
		URIs:         []*url.URL{uri},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	return ca.signLeaf(tmpl, pub, priv)
}

func (ca *CA) signLeaf(tmpl *x509.Certificate, pub ed25519.PublicKey, priv ed25519.PrivateKey) (*IssuedCert, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(cert.Raw)
	out := &IssuedCert{
		Cert:           cert,
		CertPEM:        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
		LeafSHA256:     sum,
		FingerprintHex: hex.EncodeToString(sum[:]),
		Serial:         cert.SerialNumber.Text(16),
		NotBefore:      cert.NotBefore,
		NotAfter:       cert.NotAfter,
	}
	if len(priv) == ed25519.PrivateKeySize {
		keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, err
		}
		defer clear(keyDER)
		out.KeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	}
	return out, nil
}

// TLSCertificate builds a tls.Certificate from an IssuedCert that includes KeyPEM.
func (c *IssuedCert) TLSCertificate() (tls.Certificate, error) {
	if c == nil || len(c.CertPEM) == 0 || len(c.KeyPEM) == 0 {
		return tls.Certificate{}, ErrInvalidConfig
	}
	return tls.X509KeyPair(c.CertPEM, c.KeyPEM)
}

// RevocationEntry records a revoked leaf certificate fingerprint.
type RevocationEntry struct {
	Fingerprint [32]byte
	Reason      string
	RevokedAt   time.Time
	ExpiresAt   time.Time
}

// RevocationList tracks revoked leaf certificates by SHA-256 fingerprint.
type RevocationList struct {
	mu      sync.RWMutex
	entries map[[32]byte]RevocationEntry
}

// NewRevocationList creates an empty revocation list.
func NewRevocationList() *RevocationList {
	return &RevocationList{entries: make(map[[32]byte]RevocationEntry)}
}

// Revoke adds a leaf certificate SHA-256 fingerprint to the revocation list
// without an expiry bound.
func (r *RevocationList) Revoke(fingerprint [32]byte, reason string) {
	r.RevokeWithExpiry(fingerprint, reason, time.Time{})
}

// RevokeWithExpiry adds a leaf certificate SHA-256 fingerprint to the revocation
// list with the revoked certificate's NotAfter timestamp so PruneExpired can
// reclaim memory once the certificate can no longer pass expiry checks.
func (r *RevocationList) RevokeWithExpiry(fingerprint [32]byte, reason string, expiresAt time.Time) {
	if r == nil || fingerprint == ([32]byte{}) {
		return
	}
	if !expiresAt.IsZero() {
		expiresAt = expiresAt.UTC()
	}
	r.mu.Lock()
	r.entries[fingerprint] = RevocationEntry{
		Fingerprint: fingerprint,
		Reason:      reason,
		RevokedAt:   time.Now().UTC(),
		ExpiresAt:   expiresAt,
	}
	r.mu.Unlock()
}

// PruneExpired removes revocation entries whose certificate ExpiresAt is at or
// before now. Entries without an ExpiresAt timestamp are preserved.
func (r *RevocationList) PruneExpired(now time.Time) int {
	if r == nil {
		return 0
	}
	now = now.UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	pruned := 0
	for fp, entry := range r.entries {
		if !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now) {
			delete(r.entries, fp)
			pruned++
		}
	}
	return pruned
}

// IsRevoked reports whether the given leaf SHA-256 fingerprint is revoked.
func (r *RevocationList) IsRevoked(fingerprint [32]byte) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	_, ok := r.entries[fingerprint]
	r.mu.RUnlock()
	return ok
}

// Snapshot returns a copy of all revocation entries.
func (r *RevocationList) Snapshot() []RevocationEntry {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]RevocationEntry, 0, len(r.entries))
	for _, e := range r.entries {
		out = append(out, e)
	}
	return out
}

// Sync atomically replaces the in-memory revocation map with entries.
func (r *RevocationList) Sync(entries []RevocationEntry) {
	if r == nil {
		return
	}
	next := make(map[[32]byte]RevocationEntry, len(entries))
	for _, e := range entries {
		if e.Fingerprint == ([32]byte{}) {
			continue
		}
		next[e.Fingerprint] = e
	}
	r.mu.Lock()
	r.entries = next
	r.mu.Unlock()
}

// agentPins holds an agent's active leaf pin and optional rotating next pin.
type agentPins struct {
	active [32]byte
	next   [32]byte
	hasNew bool
}

// PinRegistry tracks per-agent leaf certificate SHA-256 pins with zero-downtime rotation.
type PinRegistry struct {
	mu   sync.RWMutex
	pins map[string]agentPins
}

// NewPinRegistry constructs an empty PinRegistry.
func NewPinRegistry() *PinRegistry {
	return &PinRegistry{pins: make(map[string]agentPins)}
}

// Bind associates agentID with a single active leaf certificate fingerprint.
func (p *PinRegistry) Bind(agentID string, leafSHA256 [32]byte) error {
	if p == nil || !validAgentID(agentID) || leafSHA256 == ([32]byte{}) {
		return ErrInvalidConfig
	}
	p.mu.Lock()
	p.pins[agentID] = agentPins{active: leafSHA256}
	p.mu.Unlock()
	return nil
}

// BeginRotation adds a staged replacement pin so both old and new certificates
// are accepted during certificate rollover. It refuses to silently overwrite an
// already pending rotation and returns ErrRotationInProgress instead; callers
// that intentionally want to supersede a pending rotation must use
// ForceBeginRotation.
func (p *PinRegistry) BeginRotation(agentID string, nextLeafSHA256 [32]byte) error {
	if p == nil || !validAgentID(agentID) || nextLeafSHA256 == ([32]byte{}) {
		return ErrInvalidConfig
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	cur, ok := p.pins[agentID]
	if !ok {
		return ErrPinMismatch
	}
	if cur.active == nextLeafSHA256 {
		return ErrInvalidConfig
	}
	if cur.hasNew {
		return ErrRotationInProgress
	}
	cur.next = nextLeafSHA256
	cur.hasNew = true
	p.pins[agentID] = cur
	return nil
}

// ForceBeginRotation stages nextLeafSHA256 for agentID, explicitly superseding
// any existing pending rotation pin and returning the superseded fingerprint if
// one was present so callers can revoke it.
func (p *PinRegistry) ForceBeginRotation(agentID string, nextLeafSHA256 [32]byte) (superseded [32]byte, hadPending bool, err error) {
	if p == nil || !validAgentID(agentID) || nextLeafSHA256 == ([32]byte{}) {
		return [32]byte{}, false, ErrInvalidConfig
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	cur, ok := p.pins[agentID]
	if !ok {
		return [32]byte{}, false, ErrPinMismatch
	}
	if cur.active == nextLeafSHA256 {
		return [32]byte{}, false, ErrInvalidConfig
	}
	if cur.hasNew {
		superseded = cur.next
		hadPending = true
	}
	cur.next = nextLeafSHA256
	cur.hasNew = true
	p.pins[agentID] = cur
	return superseded, hadPending, nil
}

// CommitRotation promotes the staged pin to active and drops the previous pin,
// returning the retired fingerprint so callers can add it to a RevocationList.
func (p *PinRegistry) CommitRotation(agentID string) (retired [32]byte, err error) {
	if p == nil || !validAgentID(agentID) {
		return [32]byte{}, ErrInvalidConfig
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	cur, ok := p.pins[agentID]
	if !ok || !cur.hasNew {
		return [32]byte{}, ErrPinMismatch
	}
	retired = cur.active
	p.pins[agentID] = agentPins{active: cur.next}
	return retired, nil
}

// Active returns the currently active leaf fingerprint for agentID, if bound.
func (p *PinRegistry) Active(agentID string) ([32]byte, bool) {
	if p == nil {
		return [32]byte{}, false
	}
	p.mu.RLock()
	cur, ok := p.pins[agentID]
	p.mu.RUnlock()
	if !ok {
		return [32]byte{}, false
	}
	return cur.active, true
}

// Pending returns the staged rotation fingerprint for agentID, if a rotation is in progress.
func (p *PinRegistry) Pending(agentID string) ([32]byte, bool) {
	if p == nil {
		return [32]byte{}, false
	}
	p.mu.RLock()
	cur, ok := p.pins[agentID]
	p.mu.RUnlock()
	if !ok || !cur.hasNew {
		return [32]byte{}, false
	}
	return cur.next, true
}

// IsPending reports whether leafSHA256 matches the staged rotation pin for agentID.
func (p *PinRegistry) IsPending(agentID string, leafSHA256 [32]byte) bool {
	if p == nil || leafSHA256 == ([32]byte{}) {
		return false
	}
	p.mu.RLock()
	cur, ok := p.pins[agentID]
	p.mu.RUnlock()
	return ok && cur.hasNew && cur.next == leafSHA256
}

// Remove deletes all pins for agentID (e.g., when a host is removed or disabled).
func (p *PinRegistry) Remove(agentID string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	delete(p.pins, agentID)
	p.mu.Unlock()
}

// Sync atomically replaces all bound active and rotating leaf pins from an authoritative snapshot.
func (p *PinRegistry) Sync(active map[string][32]byte, rotating map[string][32]byte) {
	if p == nil {
		return
	}
	next := make(map[string]agentPins, len(active)+len(rotating))
	for agentID, fp := range active {
		if !validAgentID(agentID) || fp == ([32]byte{}) {
			continue
		}
		next[agentID] = agentPins{active: fp}
	}
	for agentID, fp := range rotating {
		if !validAgentID(agentID) || fp == ([32]byte{}) {
			continue
		}
		cur, ok := next[agentID]
		if !ok {
			next[agentID] = agentPins{active: fp}
		} else if cur.active != fp {
			cur.next = fp
			cur.hasNew = true
			next[agentID] = cur
		}
	}
	p.mu.Lock()
	p.pins = next
	p.mu.Unlock()
}

// Match reports whether leafSHA256 is an active or rotating pin for agentID.
func (p *PinRegistry) Match(agentID string, leafSHA256 [32]byte) bool {
	if p == nil || leafSHA256 == ([32]byte{}) {
		return false
	}
	p.mu.RLock()
	cur, ok := p.pins[agentID]
	p.mu.RUnlock()
	if !ok {
		return false
	}
	if cur.active == leafSHA256 {
		return true
	}
	return cur.hasNew && cur.next == leafSHA256
}

// ServerTLSConfig builds a strict TLS 1.3 mTLS server configuration using
// tls.VerifyClientCertIfGiven so a single gRPC/HTTPS listener can accept both
// unauthenticated bootstrap RPCs (e.g. AgentService.Register) and authenticated
// mTLS agent connections, while delegating per-RPC client-certificate
// enforcement to application-layer gRPC interceptors via VerifyPeerState.
// The server certificate must use an Ed25519 key matching its leaf certificate.
func ServerTLSConfig(serverCert tls.Certificate, clientCAs *x509.CertPool) (*tls.Config, error) {
	if clientCAs == nil || len(serverCert.Certificate) == 0 || len(serverCert.Certificate) > maxChainLen {
		return nil, ErrInvalidConfig
	}
	priv, ok := serverCert.PrivateKey.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidConfig
	}
	keyBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	clonedKey, err := x509.ParsePKCS8PrivateKey(keyBytes)
	clear(keyBytes)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	certCopy := tls.Certificate{PrivateKey: clonedKey}
	for _, der := range serverCert.Certificate {
		if len(der) == 0 || len(der) > maxCertDERBytes {
			return nil, ErrInvalidConfig
		}
		certCopy.Certificate = append(certCopy.Certificate, append([]byte(nil), der...))
	}
	leaf, err := x509.ParseCertificate(certCopy.Certificate[0])
	if err != nil {
		return nil, ErrInvalidConfig
	}
	signer, ok := clonedKey.(crypto.Signer)
	if !ok || !publicKeysEqual(signer.Public(), leaf.PublicKey) {
		return nil, ErrInvalidConfig
	}
	certCopy.Leaf = leaf
	return &tls.Config{
		Certificates:           []tls.Certificate{certCopy},
		ClientCAs:              clientCAs,
		ClientAuth:             tls.VerifyClientCertIfGiven,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}, nil
}

// ClientTLSConfig builds a strict TLS 1.3 mTLS client configuration for an agent.
func ClientTLSConfig(clientCert tls.Certificate, rootCAs *x509.CertPool, serverName string) (*tls.Config, error) {
	if rootCAs == nil || len(clientCert.Certificate) == 0 || serverName == "" {
		return nil, ErrInvalidConfig
	}
	return &tls.Config{
		Certificates:           []tls.Certificate{clientCert},
		RootCAs:                rootCAs,
		ServerName:             serverName,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}, nil
}

// VerifyPeerState re-verifies a completed mTLS client handshake against roots,
// optional revocation list, and optional pin registry at time now.
func VerifyPeerState(state tls.ConnectionState, roots *x509.CertPool, now time.Time, revocations *RevocationList, pins *PinRegistry) (*PeerIdentity, error) {
	if roots == nil || !state.HandshakeComplete || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || len(state.PeerCertificates) > maxChainLen {
		return nil, ErrAuthenticationDenied
	}
	leaf := state.PeerCertificates[0]
	if len(state.VerifiedChains[0]) == 0 || !bytes.Equal(state.VerifiedChains[0][0].Raw, leaf.Raw) {
		return nil, ErrAuthenticationDenied
	}
	sum := sha256.Sum256(leaf.Raw)
	if revocations != nil && revocations.IsRevoked(sum) {
		return nil, ErrCertificateRevoked
	}
	intermediates := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return nil, ClassifyTLSError(err)
	}
	agentID := extractAgentID(leaf)
	if !validAgentID(agentID) {
		return nil, ErrAuthenticationDenied
	}
	if pins != nil && !pins.Match(agentID, sum) {
		return nil, ErrPinMismatch
	}
	expiry := chains[0][0].NotAfter
	for _, c := range chains[0] {
		if c.NotAfter.Before(expiry) {
			expiry = c.NotAfter
		}
	}
	return &PeerIdentity{
		AgentID:        agentID,
		LeafSHA256:     sum,
		FingerprintHex: hex.EncodeToString(sum[:]),
		Serial:         leaf.SerialNumber.Text(16),
		ExpiresAt:      expiry,
	}, nil
}

// ClassifyTLSError maps x509/TLS verification errors to finite sentinel errors.
func ClassifyTLSError(err error) error {
	if err == nil {
		return nil
	}
	var unknownCA x509.UnknownAuthorityError
	if errors.As(err, &unknownCA) {
		return ErrCertificateUntrusted
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		return ErrCertificateExpired
	}
	return ErrAuthenticationDenied
}

func extractAgentID(leaf *x509.Certificate) string {
	for _, u := range leaf.URIs {
		if s := u.String(); strings.HasPrefix(s, spiffePrefix) {
			return strings.TrimPrefix(s, spiffePrefix)
		}
	}
	return leaf.Subject.CommonName
}

func validAgentID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	ab, err := x509.MarshalPKIXPublicKey(a)
	if err != nil {
		return false
	}
	bb, err := x509.MarshalPKIXPublicKey(b)
	if err != nil {
		return false
	}
	return bytes.Equal(ab, bb)
}
