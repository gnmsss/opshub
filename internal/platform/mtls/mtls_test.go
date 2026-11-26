package mtls

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"
)

func TestCAIssueParseAndHandshake(t *testing.T) {
	ca, err := GenerateCA("OpsHub Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	certPEM, keyPEM, err := ca.MarshalPEM()
	if err != nil {
		t.Fatalf("MarshalPEM: %v", err)
	}
	reloaded, err := ParseCA(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("ParseCA: %v", err)
	}
	if reloaded.Fingerprint() != ca.Fingerprint() {
		t.Fatalf("fingerprint mismatch after PEM round-trip")
	}

	srvIssued, err := reloaded.IssueServerCert(ServerCertOptions{
		CommonName:  "opshub.local",
		DNSNames:    []string{"opshub.local"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		Validity:    time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}
	srvTLS, err := srvIssued.TLSCertificate()
	if err != nil {
		t.Fatalf("server TLSCertificate: %v", err)
	}

	csrPEM, agentKeyPEM, err := GenerateAgentCSR("agent-01")
	if err != nil {
		t.Fatalf("GenerateAgentCSR: %v", err)
	}
	agentIssued, err := reloaded.SignAgentCSR(csrPEM, "agent-01", time.Hour)
	if err != nil {
		t.Fatalf("SignAgentCSR: %v", err)
	}
	agentTLS, err := tls.X509KeyPair(agentIssued.CertPEM, agentKeyPEM)
	if err != nil {
		t.Fatalf("agent X509KeyPair: %v", err)
	}

	srvCfg, err := ServerTLSConfig(srvTLS, reloaded.CertPool())
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	cliCfg, err := ClientTLSConfig(agentTLS, reloaded.CertPool(), "opshub.local")
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}

	pins := NewPinRegistry()
	if err := pins.Bind("agent-01", agentIssued.LeafSHA256); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	revocations := NewRevocationList()

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srvConn := tls.Server(c1, srvCfg)
	cliConn := tls.Client(c2, cliCfg)

	errCh := make(chan error, 1)
	go func() {
		errCh <- cliConn.Handshake()
	}()
	if err := srvConn.Handshake(); err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client handshake: %v", err)
	}

	id, err := VerifyPeerState(srvConn.ConnectionState(), reloaded.CertPool(), time.Now().UTC(), revocations, pins)
	if err != nil {
		t.Fatalf("VerifyPeerState: %v", err)
	}
	if id.AgentID != "agent-01" || id.LeafSHA256 != agentIssued.LeafSHA256 {
		t.Fatalf("unexpected identity: %+v", id)
	}

	// Expired check
	if _, err := VerifyPeerState(srvConn.ConnectionState(), reloaded.CertPool(), time.Now().UTC().Add(2*time.Hour), revocations, pins); !errors.Is(err, ErrCertificateExpired) {
		t.Fatalf("expected ErrCertificateExpired, got %v", err)
	}

	// Untrusted CA check
	otherCA, err := GenerateCA("Other CA", time.Hour)
	if err != nil {
		t.Fatalf("other CA: %v", err)
	}
	if _, err := VerifyPeerState(srvConn.ConnectionState(), otherCA.CertPool(), time.Now().UTC(), revocations, pins); !errors.Is(err, ErrCertificateUntrusted) {
		t.Fatalf("expected ErrCertificateUntrusted, got %v", err)
	}

	// Rotation check: issue second cert, stage rotation, verify both match, commit rotation
	agentNext, err := reloaded.IssueAgentCert("agent-01", time.Hour)
	if err != nil {
		t.Fatalf("IssueAgentCert: %v", err)
	}
	if err := pins.BeginRotation("agent-01", agentNext.LeafSHA256); err != nil {
		t.Fatalf("BeginRotation: %v", err)
	}
	if !pins.Match("agent-01", agentIssued.LeafSHA256) || !pins.Match("agent-01", agentNext.LeafSHA256) {
		t.Fatalf("expected both old and new pins to match during rotation")
	}
	retired, err := pins.CommitRotation("agent-01")
	if err != nil {
		t.Fatalf("CommitRotation: %v", err)
	}
	if retired != agentIssued.LeafSHA256 {
		t.Fatalf("unexpected retired pin")
	}
	if _, err := VerifyPeerState(srvConn.ConnectionState(), reloaded.CertPool(), time.Now().UTC(), revocations, pins); !errors.Is(err, ErrPinMismatch) {
		t.Fatalf("expected ErrPinMismatch after rotation commit, got %v", err)
	}

	// Revocation check
	revocations.Revoke(agentIssued.LeafSHA256, "rotated")
	if len(revocations.Snapshot()) != 1 {
		t.Fatalf("expected 1 revocation entry")
	}
	if _, err := VerifyPeerState(srvConn.ConnectionState(), reloaded.CertPool(), time.Now().UTC(), revocations, nil); !errors.Is(err, ErrCertificateRevoked) {
		t.Fatalf("expected ErrCertificateRevoked, got %v", err)
	}
}

func TestVerifyClientCertIfGivenSinglePortHandshake(t *testing.T) {
	ca, err := GenerateCA("OpsHub Single-Port CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	srvIssued, err := ca.IssueServerCert(ServerCertOptions{
		CommonName: "opshub.local",
		DNSNames:   []string{"opshub.local"},
		Validity:   time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}
	srvTLS, err := srvIssued.TLSCertificate()
	if err != nil {
		t.Fatalf("TLSCertificate: %v", err)
	}
	srvCfg, err := ServerTLSConfig(srvTLS, ca.CertPool())
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	if srvCfg.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Fatalf("expected tls.VerifyClientCertIfGiven, got %v", srvCfg.ClientAuth)
	}

	// 1. Client without client certificate completes TLS 1.3 handshake (for Register / legacy transition),
	//    while VerifyPeerState denies protected RPCs.
	c1, c2 := net.Pipe()
	srvConn := tls.Server(c1, srvCfg)
	cliConn := tls.Client(c2, &tls.Config{
		RootCAs:    ca.CertPool(),
		ServerName: "opshub.local",
		MinVersion: tls.VersionTLS13,
	})
	errCh := make(chan error, 1)
	go func() { errCh <- cliConn.Handshake() }()
	if err := srvConn.Handshake(); err != nil {
		t.Fatalf("expected cert-less bootstrap handshake to succeed, got %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}
	if _, err := VerifyPeerState(srvConn.ConnectionState(), ca.CertPool(), time.Now().UTC(), nil, nil); !errors.Is(err, ErrAuthenticationDenied) {
		t.Fatalf("expected VerifyPeerState to deny cert-less peer, got %v", err)
	}
	_ = srvConn.Close()
	_ = cliConn.Close()

	// 2. Client presenting an untrusted-CA client certificate is rejected at TLS handshake.
	rogueCA, err := GenerateCA("Rogue CA", time.Hour)
	if err != nil {
		t.Fatalf("rogue CA: %v", err)
	}
	rogueLeaf, err := rogueCA.IssueAgentCert("agent-rogue", time.Hour)
	if err != nil {
		t.Fatalf("rogue leaf: %v", err)
	}
	rogueTLS, err := rogueLeaf.TLSCertificate()
	if err != nil {
		t.Fatalf("rogue TLS cert: %v", err)
	}
	r1, r2 := net.Pipe()
	rSrv := tls.Server(r1, srvCfg)
	rCli := tls.Client(r2, &tls.Config{
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &rogueTLS, nil
		},
		RootCAs:    ca.CertPool(),
		ServerName: "opshub.local",
		MinVersion: tls.VersionTLS13,
	})
	cliDone := make(chan struct{})
	go func() {
		defer close(cliDone)
		_ = rCli.Handshake()
		_, _ = rCli.Read(make([]byte, 1))
	}()
	if err := rSrv.Handshake(); err == nil {
		t.Fatalf("expected untrusted client certificate handshake to fail")
	}
	_ = rSrv.Close()
	_ = rCli.Close()
	<-cliDone
}

func TestSignAgentCSRSizeLimit(t *testing.T) {
	ca, err := GenerateCA("OpsHub CSR Limit CA", time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	oversize := make([]byte, maxCSRPEMBytes+1)
	for i := range oversize {
		oversize[i] = 'A'
	}
	if _, err := ca.SignAgentCSR(oversize, "agent-01", time.Hour); !errors.Is(err, ErrCSRTooLarge) {
		t.Fatalf("expected ErrCSRTooLarge for >64KiB CSR, got %v", err)
	}
	if _, err := ca.SignAgentCSR(nil, "agent-01", time.Hour); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for empty CSR, got %v", err)
	}
}

func TestRevocationListPruneExpired(t *testing.T) {
	rl := NewRevocationList()
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

	fpExpired := [32]byte{1}
	fpBoundary := [32]byte{2}
	fpActive := [32]byte{3}
	fpPermanent := [32]byte{4}

	rl.RevokeWithExpiry(fpExpired, "rotated", now.Add(-time.Minute))
	rl.RevokeWithExpiry(fpBoundary, "rotated", now)
	rl.RevokeWithExpiry(fpActive, "compromised", now.Add(time.Hour))
	rl.Revoke(fpPermanent, "manual")

	pruned := rl.PruneExpired(now)
	if pruned != 2 {
		t.Fatalf("expected 2 expired revocations pruned, got %d", pruned)
	}
	if rl.IsRevoked(fpExpired) || rl.IsRevoked(fpBoundary) {
		t.Fatalf("expired revocations should be pruned")
	}
	if !rl.IsRevoked(fpActive) || !rl.IsRevoked(fpPermanent) {
		t.Fatalf("active and permanent revocations must remain")
	}
}

func TestBeginRotationPreventsSilentOverwriteAndSupportsForceSupersede(t *testing.T) {
	pins := NewPinRegistry()
	fp1 := [32]byte{1}
	fp2 := [32]byte{2}
	fp3 := [32]byte{3}

	if err := pins.Bind("agent-rot", fp1); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := pins.BeginRotation("agent-rot", fp1); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("rotating to active pin should fail with ErrInvalidConfig, got %v", err)
	}
	if err := pins.BeginRotation("agent-rot", fp2); err != nil {
		t.Fatalf("BeginRotation fp2: %v", err)
	}
	if err := pins.BeginRotation("agent-rot", fp3); !errors.Is(err, ErrRotationInProgress) {
		t.Fatalf("second BeginRotation without force must return ErrRotationInProgress, got %v", err)
	}
	if !pins.IsPending("agent-rot", fp2) || pins.IsPending("agent-rot", fp3) {
		t.Fatalf("original pending pin fp2 must remain intact after rejected overwrite")
	}

	superseded, hadPending, err := pins.ForceBeginRotation("agent-rot", fp3)
	if err != nil {
		t.Fatalf("ForceBeginRotation: %v", err)
	}
	if !hadPending || superseded != fp2 {
		t.Fatalf("expected superseded=fp2 hadPending=true, got %x %v", superseded, hadPending)
	}
	if !pins.Match("agent-rot", fp1) || pins.Match("agent-rot", fp2) || !pins.Match("agent-rot", fp3) {
		t.Fatalf("expected active=fp1 and pending=fp3 after ForceBeginRotation")
	}
}
