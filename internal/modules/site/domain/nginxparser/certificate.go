package nginxparser

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"strings"

	agentv1 "opshub/gen/opshub/agent/v1"
)

const CertificateLimit = 256 << 10

// PublicCertificate returns only leaf metadata from an admitted certificate
// file. The caller must reject key paths before opening the file.
func PublicCertificate(path string, data []byte) *agentv1.NginxInventoryCertificate {
	out := &agentv1.NginxInventoryCertificate{Path: path, Status: "unknown"}
	if len(data) > CertificateLimit || bytes.Contains(data, []byte("PRIVATE KEY-----")) {
		return out
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return out
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return out
	}
	fingerprint := sha256.Sum256(cert.Raw)
	out.Status, out.NotAfterUnix = "observed", cert.NotAfter.Unix()
	out.CommonName, out.Issuer = label(cert.Subject.CommonName), label(cert.Issuer.String())
	out.FingerprintSha256 = hex.EncodeToString(fingerprint[:])
	for _, name := range cert.DNSNames {
		if len(out.DnsNames) == 16 {
			break
		}
		if len(name) <= 253 && !strings.ContainsAny(name, "\r\n\t") {
			out.DnsNames = append(out.DnsNames, label(name))
		}
	}
	return out
}
