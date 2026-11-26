package domain

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"opshub/internal/platform/mtls"
)

func TestParseStrictCAPEMAndVerifyEndpoint(t *testing.T) {
	ca, err := mtls.GenerateCA("Site Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	caPEM, _, err := ca.MarshalPEM()
	if err != nil {
		t.Fatalf("MarshalPEM: %v", err)
	}
	pool, err := ParseStrictCAPEM(caPEM)
	if err != nil {
		t.Fatalf("ParseStrictCAPEM: %v", err)
	}
	// Reject trailing garbage or non-CA PEM
	if _, err := ParseStrictCAPEM(append(caPEM, []byte("garbage")...)); err == nil {
		t.Fatalf("expected error on malformed PEM")
	}

	leaf, err := ca.IssueServerCert(mtls.ServerCertOptions{
		CommonName: "app.example.test",
		DNSNames:   []string{"app.example.test"},
		Validity:   10 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}
	meta, err := InspectCertificatePEM(leaf.CertPEM, time.Now().UTC())
	if err != nil {
		t.Fatalf("InspectCertificatePEM: %v", err)
	}
	if meta.LeafSHA256 != leaf.FingerprintHex || meta.DaysRemaining < 9 {
		t.Fatalf("unexpected metadata: %+v", meta)
	}

	tlsCert, err := leaf.TLSCertificate()
	if err != nil {
		t.Fatalf("TLSCertificate: %v", err)
	}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	verifier := DefaultTLSVerifier{}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	okRes := verifier.VerifyEndpoint(ctx, TLSVerifyRequest{
		ServerName:         "app.example.test",
		Port:               port,
		RootCAs:            pool,
		ExpectedLeafSHA256: leaf.FingerprintHex,
	})
	if !okRes.OK() || okRes.ObservedLeafSHA256 != leaf.FingerprintHex {
		t.Fatalf("expected verified TLS endpoint, got %+v", okRes)
	}

	mismatch := verifier.VerifyEndpoint(ctx, TLSVerifyRequest{
		ServerName:         "app.example.test",
		Port:               port,
		RootCAs:            pool,
		ExpectedLeafSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	})
	if mismatch.Status != TLSLeafMismatch {
		t.Fatalf("expected TLSLeafMismatch, got %+v", mismatch)
	}
}
