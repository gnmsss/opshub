// Package domain provides reusable TLS certificate inspection and endpoint
// verification helpers for OpsHub's site & SSL management bounded context.
package domain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"regexp"
	"strconv"
	"time"
)

const (
	maxRootsPEMBytes = 64 << 10
	maxRootCerts     = 8
)

var (
	ErrInvalidPEM   = errors.New("site: invalid certificate PEM")
	ErrInvalidInput = errors.New("site: invalid TLS verification input")

	dnsNameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	sha256Re  = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// TLSVerifyStatus classifies a TLS endpoint verification attempt.
type TLSVerifyStatus string

const (
	TLSVerified         TLSVerifyStatus = "expected_leaf_verified"
	TLSLeafMismatch     TLSVerifyStatus = "verified_tls_leaf_mismatch"
	TLSHandshakeFailed  TLSVerifyStatus = "tls_handshake_unverified"
	TLSConnectionFailed TLSVerifyStatus = "local_connection_unverified"
	TLSInvalidInput     TLSVerifyStatus = "invalid_input"
)

// CertMetadata summarizes a parsed X.509 leaf certificate.
type CertMetadata struct {
	CommonName     string    `json:"common_name"`
	DNSNames       []string  `json:"dns_names"`
	Issuer         string    `json:"issuer"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
	LeafSHA256     string    `json:"leaf_sha256"`
	SerialHex      string    `json:"serial_hex"`
	DaysRemaining  int       `json:"days_remaining"`
	IsSelfSignedCA bool      `json:"is_self_signed_ca"`
}

// TLSVerifyRequest specifies a fresh, explicitly trusted TLS verification check.
type TLSVerifyRequest struct {
	ServerName         string
	DialHost           string // defaults to "127.0.0.1"
	Port               int
	RootCAs            *x509.CertPool
	ExpectedLeafSHA256 string // optional lowercase 64-hex SHA-256 leaf pin
}

// TLSVerifyResult captures the outcome of a TLS verification handshake.
type TLSVerifyResult struct {
	Status             TLSVerifyStatus `json:"status"`
	ObservedLeafSHA256 string          `json:"observed_leaf_sha256,omitempty"`
	NotBefore          time.Time       `json:"not_before,omitempty"`
	NotAfter           time.Time       `json:"not_after,omitempty"`
	DNSNames           []string        `json:"dns_names,omitempty"`
}

// OK reports whether the endpoint presented a verified certificate matching the expected leaf (if set).
func (r TLSVerifyResult) OK() bool {
	return r.Status == TLSVerified
}

// TLSVerifier abstracts live TLS verification against a target endpoint.
type TLSVerifier interface {
	VerifyEndpoint(ctx context.Context, req TLSVerifyRequest) TLSVerifyResult
}

// DefaultTLSVerifier performs fresh, non-resumed TLS 1.2+ handshakes.
type DefaultTLSVerifier struct{}

// ParseStrictCAPEM parses one or more self-signed root CA certificates from PEM,
// rejecting malformed blocks, extraneous headers, non-CA certs, or oversized input.
func ParseStrictCAPEM(input []byte) (*x509.CertPool, error) {
	if len(input) == 0 || len(input) > maxRootsPEMBytes {
		return nil, ErrInvalidPEM
	}
	const begin = "-----BEGIN CERTIFICATE-----"
	const end = "-----END CERTIFICATE-----"
	pool := x509.NewCertPool()
	count := 0
	for input = bytes.TrimSpace(input); len(input) > 0; input = bytes.TrimSpace(input) {
		if count >= maxRootCerts || !bytes.HasPrefix(input, []byte(begin)) {
			return nil, ErrInvalidPEM
		}
		firstEnd := bytes.Index(input, []byte(end))
		if firstEnd < len(begin) || bytes.Contains(input[len(begin):firstEnd], []byte("-----BEGIN ")) {
			return nil, ErrInvalidPEM
		}
		boundary := firstEnd + len(end)
		if boundary < len(input) && input[boundary] != '\r' && input[boundary] != '\n' {
			return nil, ErrInvalidPEM
		}
		block, rest := pem.Decode(input[:boundary])
		if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || len(block.Headers) != 0 {
			return nil, ErrInvalidPEM
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid ||
			!bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignatureFrom(cert) != nil {
			return nil, ErrInvalidPEM
		}
		pool.AddCert(cert)
		count++
		input = input[boundary:]
	}
	if count == 0 {
		return nil, ErrInvalidPEM
	}
	return pool, nil
}

// InspectCertificatePEM parses the first leaf certificate in certPEM and extracts metadata.
func InspectCertificatePEM(certPEM []byte, now time.Time) (*CertMetadata, error) {
	block, _ := pem.Decode(bytes.TrimSpace(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, ErrInvalidPEM
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, ErrInvalidPEM
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	sum := sha256.Sum256(cert.Raw)
	days := int(cert.NotAfter.Sub(now).Hours() / 24)
	names := append([]string(nil), cert.DNSNames...)
	if names == nil {
		names = []string{}
	}
	return &CertMetadata{
		CommonName:     cert.Subject.CommonName,
		DNSNames:       names,
		Issuer:         cert.Issuer.CommonName,
		NotBefore:      cert.NotBefore.UTC(),
		NotAfter:       cert.NotAfter.UTC(),
		LeafSHA256:     hex.EncodeToString(sum[:]),
		SerialHex:      cert.SerialNumber.Text(16),
		DaysRemaining:  days,
		IsSelfSignedCA: cert.IsCA && bytes.Equal(cert.RawIssuer, cert.RawSubject),
	}, nil
}

// VerifyEndpoint dials req.DialHost:req.Port (defaulting to 127.0.0.1) and performs
// a fresh TLS 1.2+ handshake validated against req.RootCAs and optional leaf pin.
func (DefaultTLSVerifier) VerifyEndpoint(ctx context.Context, req TLSVerifyRequest) TLSVerifyResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(req.ServerName) == 0 || len(req.ServerName) > 253 || !dnsNameRe.MatchString(req.ServerName) ||
		net.ParseIP(req.ServerName) != nil || req.Port < 1 || req.Port > 65535 || req.RootCAs == nil {
		return TLSVerifyResult{Status: TLSInvalidInput}
	}
	if req.ExpectedLeafSHA256 != "" && !sha256Re.MatchString(req.ExpectedLeafSHA256) {
		return TLSVerifyResult{Status: TLSInvalidInput}
	}
	host := req.DialHost
	if host == "" {
		host = "127.0.0.1"
	}
	address := net.JoinHostPort(host, strconv.Itoa(req.Port))
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp4", address)
	if err != nil {
		return TLSVerifyResult{Status: TLSConnectionFailed}
	}
	defer raw.Close()

	conn := tls.Client(raw, &tls.Config{
		ServerName: req.ServerName,
		RootCAs:    req.RootCAs,
		MinVersion: tls.VersionTLS12,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return TLSVerifyResult{Status: TLSHandshakeFailed}
	}
	state := conn.ConnectionState()
	if !state.HandshakeComplete || state.DidResume || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return TLSVerifyResult{Status: TLSHandshakeFailed}
	}
	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	got := hex.EncodeToString(sum[:])
	res := TLSVerifyResult{
		ObservedLeafSHA256: got,
		NotBefore:          leaf.NotBefore.UTC(),
		NotAfter:           leaf.NotAfter.UTC(),
		DNSNames:           append([]string(nil), leaf.DNSNames...),
	}
	if req.ExpectedLeafSHA256 != "" && got != req.ExpectedLeafSHA256 {
		res.Status = TLSLeafMismatch
		return res
	}
	res.Status = TLSVerified
	return res
}
