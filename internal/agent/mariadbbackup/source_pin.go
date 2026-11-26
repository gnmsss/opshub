package mariadbbackup

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"time"
)

const maxCABytes = 16 << 10

// Qualified from the signed Debian 13 amd64 mariadb-client package
// 1:11.8.6-0+deb13u1. SHA-256 --ssl-fp and refusal of the wrong leaf were
// measured in the vendor client before admitting this exact build. A matching
// semantic version or arbitrary administrator hash is not interoperability.
const qualifiedDumpSHA256 = "d58590dc92566a137a5d3f889a3b4214319d4997190215511e54a672d7dce504"

func qualifyBackupProfile(p profile, operatingSystem, architecture string) Status {
	if p.version != 3 || p.serverLeaf == "" || p.serverHash == ([sha256.Size]byte{}) {
		return SourcePinRequired
	}
	if operatingSystem != "linux" || architecture != "amd64" || hex.EncodeToString(p.binaryHash[:]) != qualifiedDumpSHA256 {
		return VendorUnqualified
	}
	return Ready
}

// Verify an independently approved exact public leaf before passing its pin
// to the vendor client. The supported client can prioritize the leaf pin over
// its CA flags, so chain and IP SAN are enforced here, not assumed there.
type sourceTLSIdentity struct {
	option             string
	until              time.Time
	key                [sha256.Size]byte
	explicitServerAuth bool
}

func validCurrentRoot(root *x509.Certificate, now time.Time) bool {
	return root != nil && root.BasicConstraintsValid && root.IsCA && root.KeyUsage&x509.KeyUsageCertSign != 0 &&
		!now.Before(root.NotBefore) && now.Before(root.NotAfter) &&
		bytes.Equal(root.RawIssuer, root.RawSubject) && root.CheckSignatureFrom(root) == nil
}

func verifiedSourceLeaf(raw []byte, root *x509.Certificate, expected [sha256.Size]byte, now time.Time) (sourceTLSIdentity, bool) {
	const marker = "-----BEGIN CERTIFICATE-----"
	if len(raw) == 0 || len(raw) > maxCABytes || !bytes.HasPrefix(raw, []byte(marker)) ||
		bytes.Count(raw, []byte("-----BEGIN ")) != 1 || !validCurrentRoot(root, now) || expected == ([sha256.Size]byte{}) {
		return sourceTLSIdentity{}, false
	}
	block, remaining := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(remaining)) != 0 ||
		sha256.Sum256(block.Bytes) != expected {
		return sourceTLSIdentity{}, false
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.IsCA || !now.Before(leaf.NotAfter) {
		return sourceTLSIdentity{}, false
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName: "127.0.0.1", Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return sourceTLSIdentity{}, false
	}
	// The qualified client accepts this exact colon-separated SHA-256 form.
	rawHex := strings.ToUpper(hex.EncodeToString(expected[:]))
	parts := make([]string, sha256.Size)
	for i := range parts {
		parts[i] = rawHex[2*i : 2*i+2]
	}
	explicit := false
	for _, use := range leaf.ExtKeyUsage {
		if use == x509.ExtKeyUsageServerAuth {
			explicit = true
		}
	}
	return sourceTLSIdentity{option: "--ssl-fp=" + strings.Join(parts, ":"),
		until: earlierCertExpiry(root.NotAfter, leaf.NotAfter), key: canonicalPublicKeyHash(leaf), explicitServerAuth: explicit}, true
}

func earlierCertExpiry(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func canonicalPublicKeyHash(cert *x509.Certificate) [sha256.Size]byte {
	if cert == nil {
		return [sha256.Size]byte{}
	}
	raw, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256(raw)
}
