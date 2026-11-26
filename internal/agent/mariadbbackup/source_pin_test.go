package mariadbbackup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func pinnedFixtureProfile() string {
	const prefix = "opshub-mariadb-manual-v3\nbinary=/usr/bin/mariadb-dump\nsha256="
	return prefix + qualifiedDumpSHA256 + "\nport=3326\ndatabase=source_name\narchive_dir=/fixture/archive\n" +
		"username=dump_only\ntls_ca=/trusted/certs/source.pem\ntls_server_leaf=/trusted/certs/server.pem\ntls_server_der_sha256=" +
		strings.Repeat("f", 64) + "\n"
}

func TestMariaDBRuntimeRequiresPinnedProfileAndQualifiedBuild(t *testing.T) {
	raw := pinnedFixtureProfile()
	qualified, ok := parseProfile([]byte(raw))
	if !ok || qualifyBackupProfile(qualified, "linux", "amd64") != Ready {
		t.Fatal("exact intended fixture is not admitted")
	}
	legacy, ok := parseProfile([]byte(validFixturesForRestore))
	if !ok || qualifyBackupProfile(legacy, "linux", "amd64") != SourcePinRequired {
		t.Fatal("historical profile fallback not blocked for backup")
	}
	for _, platform := range [][2]string{{"darwin", "amd64"}, {"linux", "arm64"}, {"linux", "386"}} {
		if qualifyBackupProfile(qualified, platform[0], platform[1]) != VendorUnqualified {
			t.Fatal("unqualified vendor architecture became runnable")
		}
	}
	unqualified := qualified
	unqualified.binaryHash[0] ^= 1
	if qualifyBackupProfile(unqualified, "linux", "amd64") != VendorUnqualified {
		t.Fatal("administrator digest alone widened qualified builds")
	}
	for _, bad := range []string{
		strings.Replace(raw, "manual-v3", "manual-v2", 1),
		strings.Replace(raw, "/trusted/certs/server.pem", "/trusted/certs/source.pem", 1),
		strings.Replace(raw, "tls_server_leaf", "tls_server_url", 1),
		strings.Replace(raw, strings.Repeat("f", 64), strings.Repeat("0", 64), 1),
		strings.Replace(raw, strings.Repeat("f", 64), strings.Repeat("F", 64), 1),
		strings.Replace(raw, strings.Repeat("f", 64), strings.Repeat("f", 40), 1),
	} {
		if _, ok := parseProfile([]byte(bad)); ok {
			t.Fatal("unsupported profile or fingerprint admitted")
		}
	}
	r, _, _ := evidenceFixture(t)
	for _, version := range []int{receiptVersion, pinnedReceiptVersion} {
		r.Version = version
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, '\n')
		_, oldOK := readReceipt(data, r.Scope, legacy.receiptVersion())
		_, newOK := readReceipt(data, r.Scope, qualified.receiptVersion())
		if oldOK != (version == receiptVersion) || newOK != (version == pinnedReceiptVersion) {
			t.Fatal("receipt version crossed historical/pinned profiles")
		}
	}
}

func TestMariaDBSourceHasExactLeafPinAndTrustedIPBeforeVendorUse(t *testing.T) {
	now := time.Date(2032, 4, 6, 10, 0, 0, 0, time.UTC)
	makeKey := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pub, key
	}
	makeCert := func(tmpl, issuer *x509.Certificate, pub ed25519.PublicKey, key ed25519.PrivateKey) *x509.Certificate {
		t.Helper()
		raw, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	rootPub, rootKey := makeKey()
	rootTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fixture only"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root := makeCert(rootTmpl, rootTmpl, rootPub, rootKey)
	extraPub, extraKey := makeKey()
	other := makeCert(rootTmpl, rootTmpl, extraPub, extraKey)
	makeLeaf := func(ip, cn string, usage x509.ExtKeyUsage, expiry time.Time) *x509.Certificate {
		pub, _ := makeKey()
		leaf := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-2 * time.Hour), NotAfter: expiry, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		if ip != "" {
			leaf.IPAddresses = []net.IP{net.ParseIP(ip)}
		}
		return makeCert(leaf, root, pub, rootKey)
	}
	valid := makeLeaf("127.0.0.1", "not-a-substitute-for-SAN", x509.ExtKeyUsageServerAuth, now.Add(2*time.Hour))
	otherIP := makeLeaf("127.0.0.2", "127.0.0.1", x509.ExtKeyUsageServerAuth, now.Add(time.Hour))
	cnOnly := makeLeaf("", "127.0.0.1", x509.ExtKeyUsageServerAuth, now.Add(time.Hour))
	clientOnly := makeLeaf("127.0.0.1", "", x509.ExtKeyUsageClientAuth, now.Add(time.Hour))
	expired := makeLeaf("127.0.0.1", "", x509.ExtKeyUsageServerAuth, now)
	pemFor := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	pin := sha256.Sum256(valid.Raw)
	source, ok := verifiedSourceLeaf(pemFor(valid), root, pin, now)
	if !ok || !source.until.Equal(root.NotAfter) || len(strings.Split(source.option, ":")) != sha256.Size ||
		strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(source.option, "--ssl-fp="), ":", "")) != hex.EncodeToString(pin[:]) {
		t.Fatal("expected SHA-256 pin or bounded lifetime not authorized")
	}
	for _, v := range []struct {
		raw  []byte
		root *x509.Certificate
		pin  [sha256.Size]byte
		time time.Time
	}{
		{pemFor(valid), other, pin, now}, {pemFor(valid), valid, pin, now}, {pemFor(valid), root, pin, root.NotAfter},
		{pemFor(otherIP), root, sha256.Sum256(otherIP.Raw), now}, {pemFor(cnOnly), root, sha256.Sum256(cnOnly.Raw), now},
		{pemFor(clientOnly), root, sha256.Sum256(clientOnly.Raw), now}, {pemFor(expired), root, sha256.Sum256(expired.Raw), now},
		{pemFor(valid), root, sha256.Sum256(otherIP.Raw), now},
		{bytes.Join([][]byte{pemFor(valid), pemFor(otherIP)}, nil), root, pin, now},
		{append(pemFor(valid), []byte("-----BEGIN PRIVATE KEY-----\n")...), root, pin, now},
	} {
		if got, ok := verifiedSourceLeaf(v.raw, v.root, v.pin, v.time); ok || got.option != "" {
			t.Fatal("unqualified TLS proof emits a vendor pin")
		}
	}
	// Different issuers and certificate DER are not enough if the same
	// public key was reissued into both leaves.
	targetPub, _ := makeKey()
	makeTarget := func(pub ed25519.PublicKey, serial int64, usage ...x509.ExtKeyUsage) *x509.Certificate {
		return makeCert(&x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Target fixture"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			ExtKeyUsage: usage,
		}, other, pub, extraKey)
	}
	target := makeTarget(targetPub, 17, x509.ExtKeyUsageServerAuth)
	targetPin := sha256.Sum256(target.Raw)
	admitted, good := verifiedSourceLeaf(pemFor(target), other, targetPin, now)
	sourceCAKey := canonicalPublicKeyHash(root)
	targetCAKey := canonicalPublicKeyHash(other)
	if !good || !pinnedRestoreIdentitiesIndependent(sourceCAKey, targetCAKey, source, admitted, now) {
		t.Fatal("separate protected identity inputs should qualify offline")
	}
	wrong := makeTarget(targetPub, 18, x509.ExtKeyUsageServerAuth) // same CA and key, different DER
	if _, ok := verifiedSourceLeaf(pemFor(wrong), other, targetPin, now); ok {
		t.Fatal("same-CA substituted leaf accepted for the original target pin")
	}
	shared := makeTarget(valid.PublicKey.(ed25519.PublicKey), 19, x509.ExtKeyUsageServerAuth)
	sameKey, ok := verifiedSourceLeaf(pemFor(shared), other, sha256.Sum256(shared.Raw), now)
	if !ok || pinnedRestoreIdentitiesIndependent(sourceCAKey, targetCAKey, source, sameKey, now) ||
		pinnedRestoreIdentitiesIndependent(sourceCAKey, sourceCAKey, source, admitted, now) ||
		pinnedRestoreIdentitiesIndependent(sourceCAKey, targetCAKey, source, admitted, admitted.until) {
		t.Fatal("reissued shared source leaf/root key or elapsed validity accepted")
	}

	noEKU := makeTarget(targetPub, 20)
	implicit, ok := verifiedSourceLeaf(pemFor(noEKU), other, sha256.Sum256(noEKU.Raw), now)
	if !ok || pinnedRestoreIdentitiesIndependent(sourceCAKey, targetCAKey, source, implicit, now) {
		t.Fatal("implicit all-usages must not qualify for pinned restore")
	}

}
