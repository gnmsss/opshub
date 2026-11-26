package web

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

var (
	oidPublicKeyECDSA = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidPrimeField     = asn1.ObjectIdentifier{1, 2, 840, 10045, 1, 1}
	oidNamedCurveP256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidNamedCurveP384 = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidNamedCurveP521 = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
)

type explicitECFieldID struct {
	FieldType asn1.ObjectIdentifier
	Prime     *big.Int
}

type explicitECCurve struct {
	A    []byte
	B    []byte
	Seed asn1.BitString `asn1:"optional"`
}

type explicitECParameters struct {
	Version  int
	FieldID  explicitECFieldID
	Curve    explicitECCurve
	Base     []byte
	Order    *big.Int
	Cofactor *big.Int `asn1:"optional"`
}

func matchExplicitECCurveOID(raw []byte) (asn1.ObjectIdentifier, bool) {
	var p explicitECParameters
	rest, err := asn1.Unmarshal(raw, &p)
	if err != nil || len(rest) != 0 || !p.FieldID.FieldType.Equal(oidPrimeField) || p.FieldID.Prime == nil || p.Order == nil {
		return nil, false
	}
	bInt := new(big.Int).SetBytes(p.Curve.B)
	for _, cand := range []struct {
		curve elliptic.Curve
		oid   asn1.ObjectIdentifier
	}{
		{elliptic.P256(), oidNamedCurveP256},
		{elliptic.P384(), oidNamedCurveP384},
		{elliptic.P521(), oidNamedCurveP521},
	} {
		cp := cand.curve.Params()
		if p.FieldID.Prime.Cmp(cp.P) == 0 && p.Order.Cmp(cp.N) == 0 && bInt.Cmp(cp.B) == 0 {
			return cand.oid, true
		}
	}
	return nil, false
}

// extractPrivateKeyPEM loops over all PEM blocks in keyPEM, skipping non-key
// blocks such as OpenSSL 3's leading `EC PARAMETERS` block, and returns the
// first private key block.
func extractPrivateKeyPEM(keyPEM string) (*pem.Block, error) {
	rest := []byte(keyPEM)
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if strings.EqualFold(blk.Type, "EC PARAMETERS") {
			continue
		}
		if strings.Contains(blk.Type, "PRIVATE KEY") {
			return blk, nil
		}
	}
	return nil, errors.New("未找到有效的私钥 PEM 块")
}

// normalizeECPrivateKeyDER converts OpenSSL 3 explicit ECParameters inside a
// PKCS#8 or SEC1 EC private key DER into standard RFC 5480 named-curve OID
// encoding so Go's crypto/x509 and crypto/tls can parse it.
func normalizeECPrivateKeyDER(blk *pem.Block) ([]byte, bool) {
	switch blk.Type {
	case "PRIVATE KEY":
		var pkcs8 struct {
			Version    int
			Algo       pkix.AlgorithmIdentifier
			PrivateKey []byte
			Attributes asn1.RawValue `asn1:"optional,tag:0"`
		}
		if rest, err := asn1.Unmarshal(blk.Bytes, &pkcs8); err == nil && len(rest) == 0 &&
			pkcs8.Algo.Algorithm.Equal(oidPublicKeyECDSA) && len(pkcs8.Algo.Parameters.FullBytes) > 0 {
			if curveOID, ok := matchExplicitECCurveOID(pkcs8.Algo.Parameters.FullBytes); ok {
				if oidBytes, err := asn1.Marshal(curveOID); err == nil {
					pkcs8.Algo.Parameters = asn1.RawValue{FullBytes: oidBytes}
					if normalized, err := asn1.Marshal(pkcs8); err == nil {
						return normalized, true
					}
				}
			}
		}
	case "EC PRIVATE KEY":
		var sec1 struct {
			Version       int
			PrivateKey    []byte
			NamedCurveOID asn1.RawValue `asn1:"optional,explicit,tag:0"`
			PublicKey     asn1.BitString `asn1:"optional,explicit,tag:1"`
		}
		if rest, err := asn1.Unmarshal(blk.Bytes, &sec1); err == nil && len(rest) == 0 && len(sec1.NamedCurveOID.Bytes) > 0 {
			if curveOID, ok := matchExplicitECCurveOID(sec1.NamedCurveOID.Bytes); ok {
				if oidBytes, err := asn1.Marshal(curveOID); err == nil {
					sec1.NamedCurveOID = asn1.RawValue{
						Class:      asn1.ClassContextSpecific,
						Tag:        0,
						IsCompound: true,
						Bytes:      oidBytes,
					}
					if normalized, err := asn1.Marshal(sec1); err == nil {
						return normalized, true
					}
				}
			}
		}
	}
	return blk.Bytes, false
}

// normalizeCertSPKIForParse rewrites explicit ECParameters in a certificate's
// SubjectPublicKeyInfo to its equivalent named curve OID on an in-memory copy
// strictly for x509.ParseCertificate inspection; the original certPEM is never
// altered so the certificate signature remains untouched.
func normalizeCertSPKIForParse(certDER []byte) ([]byte, bool) {
	var rawCert struct {
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}
	if rest, err := asn1.Unmarshal(certDER, &rawCert); err != nil || len(rest) != 0 {
		return certDER, false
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
	if rest, err := asn1.Unmarshal(rawCert.TBSCertificate.FullBytes, &tbs); err != nil || len(rest) != 0 {
		return certDER, false
	}
	if !tbs.PublicKey.Algorithm.Algorithm.Equal(oidPublicKeyECDSA) || len(tbs.PublicKey.Algorithm.Parameters.FullBytes) == 0 {
		return certDER, false
	}
	curveOID, ok := matchExplicitECCurveOID(tbs.PublicKey.Algorithm.Parameters.FullBytes)
	if !ok {
		return certDER, false
	}
	oidBytes, err := asn1.Marshal(curveOID)
	if err != nil {
		return certDER, false
	}
	tbs.Raw = nil
	tbs.PublicKey.Raw = nil
	tbs.PublicKey.Algorithm.Parameters = asn1.RawValue{FullBytes: oidBytes}
	newTBS, err := asn1.Marshal(tbs)
	if err != nil {
		return certDER, false
	}
	rawCert.TBSCertificate = asn1.RawValue{FullBytes: newTBS}
	rebuilt, err := asn1.Marshal(rawCert)
	if err != nil {
		return certDER, false
	}
	return rebuilt, true
}

func parsePrivateKeyBlock(blk *pem.Block) (crypto.Signer, error) {
	der, _ := normalizeECPrivateKeyDER(blk)
	switch blk.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(der)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(der)
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, err
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, errors.New("unsupported PKCS#8 private key type")
		}
		return s, nil
	default:
		if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
			if s, ok := k.(crypto.Signer); ok {
				return s, nil
			}
		}
		if k, err := x509.ParseECPrivateKey(der); err == nil {
			return k, nil
		}
		if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
			return k, nil
		}
		return nil, fmt.Errorf("unsupported private key PEM type %q", blk.Type)
	}
}

func publicKeysMatch(certPub, keyPub crypto.PublicKey) bool {
	type equaler interface {
		Equal(crypto.PublicKey) bool
	}
	if eq, ok := certPub.(equaler); ok {
		return eq.Equal(keyPub)
	}
	if a, ok := certPub.(*ecdsa.PublicKey); ok {
		if b, ok := keyPub.(*ecdsa.PublicKey); ok {
			return a.Equal(b)
		}
	}
	return false
}

func parseCertificateWithECCompat(certPEM, keyPEM string) (*Cert, error) {
	keyBlk, err := extractPrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("证书或私钥无效，或两者不匹配：%v", err)
	}
	normKeyDER, rewroteKey := normalizeECPrivateKeyDER(keyBlk)
	cleanKeyBlk := &pem.Block{Type: keyBlk.Type, Bytes: normKeyDER}
	cleanKeyPEM := string(pem.EncodeToMemory(cleanKeyBlk))

	// Fast path: standard Go TLS keypair validation (handles RSA, named-curve ECDSA, Ed25519,
	// and PEM files whose leading `EC PARAMETERS` block has just been stripped).
	if pair, err := tls.X509KeyPair([]byte(certPEM), []byte(cleanKeyPEM)); err == nil {
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, err
		}
		return buildParsedCert(certPEM, cleanKeyPEM, keyPEM, rewroteKey, leaf)
	} else {
		// Fallback for OpenSSL 3 ECDSA certificates generated with explicit curve parameters
		// (e.g. `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes`).
		priv, keyErr := parsePrivateKeyBlock(keyBlk)
		if keyErr != nil {
			return nil, fmt.Errorf("证书或私钥无效，或两者不匹配：%v", err)
		}
		var leafBlock *pem.Block
		for rest := []byte(certPEM); len(rest) > 0; {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if blk.Type == "CERTIFICATE" {
				leafBlock = blk
				break
			}
		}
		if leafBlock == nil {
			return nil, fmt.Errorf("证书或私钥无效，或两者不匹配：%v", err)
		}
		normCertDER, rewroteCert := normalizeCertSPKIForParse(leafBlock.Bytes)
		if !rewroteCert {
			return nil, fmt.Errorf("证书或私钥无效，或两者不匹配：%v", err)
		}
		leaf, certErr := x509.ParseCertificate(normCertDER)
		if certErr != nil {
			return nil, fmt.Errorf("证书或私钥无效，或两者不匹配：%v", certErr)
		}
		if !publicKeysMatch(leaf.PublicKey, priv.Public()) {
			return nil, fmt.Errorf("证书或私钥无效，或两者不匹配：private key does not match public key")
		}
		return buildParsedCert(certPEM, cleanKeyPEM, keyPEM, true, leaf)
	}
}

func buildParsedCert(certPEM, cleanKeyPEM, origKeyPEM string, useCleanKey bool, leaf *x509.Certificate) (*Cert, error) {
	if time.Now().After(leaf.NotAfter) {
		return nil, fmt.Errorf("证书已于 %s 过期", leaf.NotAfter.Format("2006-01-02"))
	}
	domains := leaf.DNSNames
	if len(domains) == 0 && leaf.Subject.CommonName != "" {
		domains = []string{leaf.Subject.CommonName}
	}
	storedKey := strings.TrimSpace(origKeyPEM) + "\n"
	if useCleanKey || strings.Contains(origKeyPEM, "BEGIN EC PARAMETERS") {
		storedKey = strings.TrimSpace(cleanKeyPEM) + "\n"
	}
	return &Cert{
		CertPEM:  strings.TrimSpace(certPEM) + "\n",
		KeyPEM:   storedKey,
		Domains:  domains,
		NotAfter: leaf.NotAfter,
	}, nil
}
