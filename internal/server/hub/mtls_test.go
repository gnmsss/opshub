package hub_test

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/agent"
	nodeapp "opshub/internal/modules/node/app"
	nodeinfra "opshub/internal/modules/node/infra"
	"opshub/internal/platform/mtls"
	"opshub/internal/server"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

type mtlsTestEnv struct {
	store  *store.Store
	box    *secret.Box
	caMgr  *nodeapp.CAManager
	hub    *hub.Hub
	addr   string
	url    string
	srvTLS tls.Certificate
}

func startMTLSEnv(t *testing.T, disableLegacy bool) *mtlsTestEnv {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "mtls.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	box, err := secret.Open(dir)
	if err != nil {
		t.Fatalf("secret.Open: %v", err)
	}
	caMgr, err := nodeapp.InitCAManager(context.Background(), nodeinfra.NewStoreAdapter(st, box), "default")
	if err != nil {
		t.Fatalf("InitCAManager: %v", err)
	}

	srvIssued, err := caMgr.CA().IssueServerCert(mtls.ServerCertOptions{
		CommonName:  "127.0.0.1",
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		Validity:    time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}
	srvTLS, err := srvIssued.TLSCertificate()
	if err != nil {
		t.Fatalf("TLSCertificate: %v", err)
	}
	tlsCfg, err := mtls.ServerTLSConfig(srvTLS, caMgr.CertPool())
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	tlsCfg.NextProtos = []string{"h2", "http/1.1"}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	h.SetMTLS(caMgr.HubConfig(disableLegacy))

	grpcSrv := grpc.NewServer(
		grpc.UnaryInterceptor(h.UnaryAuthInterceptor()),
		grpc.StreamInterceptor(h.StreamAuthInterceptor()),
	)
	agentv1.RegisterAgentServiceServer(grpcSrv, h)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	tlsLn := tls.NewListener(rawLn, tlsCfg)
	httpSrv := &http.Server{
		Handler:   server.Handler(grpcSrv, http.NotFoundHandler()),
		TLSConfig: tlsCfg,
	}
	go func() { _ = httpSrv.Serve(tlsLn) }()
	t.Cleanup(func() {
		_ = httpSrv.Close()
		grpcSrv.Stop()
	})

	addr := rawLn.Addr().String()
	return &mtlsTestEnv{
		store:  st,
		box:    box,
		caMgr:  caMgr,
		hub:    h,
		addr:   addr,
		url:    "https://" + addr,
		srvTLS: srvTLS,
	}
}

func dialTLSClient(t *testing.T, addr string, rootCAs *mtls.CA, clientCert *tls.Certificate) (*grpc.ClientConn, agentv1.AgentServiceClient) {
	t.Helper()
	cfg := &tls.Config{
		RootCAs:    rootCAs.CertPool(),
		ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS13,
	}
	if clientCert != nil {
		cfg.Certificates = []tls.Certificate{*clientCert}
	}
	cc, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return cc, agentv1.NewAgentServiceClient(cc)
}

func TestSinglePortMTLSRegisterConnectRotateAndRevoke(t *testing.T) {
	env := startMTLSEnv(t, false)
	ctx := context.Background()

	u, err := env.store.CreateUser(ctx, "admin", "hash")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Fresh TLS Register without CSR must be rejected (and must not consume token).
	tok1, _, err := env.store.CreateEnrollToken(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, unauthClient := dialTLSClient(t, env.addr, env.caMgr.CA(), nil)
	if _, err := unauthClient.Register(ctx, &agentv1.RegisterRequest{
		Token: tok1,
		Host:  &agentv1.HostInfo{Hostname: "no-csr-host"},
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument when CSR omitted on TLS Register, got %v", err)
	}

	// 2. Oversized CSR (>64 KiB) must be rejected and leave token intact.
	bigCSR := make([]byte, (64<<10)+10)
	if _, err := unauthClient.Register(ctx, &agentv1.RegisterRequest{
		Token:  tok1,
		Host:   &agentv1.HostInfo{Hostname: "big-csr"},
		CsrPem: bigCSR,
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for oversized CSR, got %v", err)
	}

	// 3. Valid agent.RegisterWithOptions enrolls with Ed25519 CSR over single VerifyClientCertIfGiven port.
	opts := &agent.DialOptions{RootCAs: env.caMgr.CertPool(), ServerName: "127.0.0.1"}
	cfg, err := agent.RegisterWithOptions(ctx, env.url, tok1, opts)
	if err != nil {
		t.Fatalf("RegisterWithOptions: %v", err)
	}
	if !cfg.HasMTLS() || cfg.Secret != "" {
		t.Fatalf("expected mTLS credentials and empty legacy secret, got hasMTLS=%v secret=%q", cfg.HasMTLS(), cfg.Secret)
	}
	srv, err := env.store.GetServer(ctx, cfg.AgentID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if !srv.MTLSEnabled || srv.SecretHash != "" || srv.ActiveCertSHA256 != cfg.CertFingerprint {
		t.Fatalf("unexpected server mTLS state: %+v", srv)
	}

	// 4. Attempting Connect without client cert on mtls_enabled=1 host must be rejected.
	legacyCtx := metadata.AppendToOutgoingContext(ctx, "x-agent-id", cfg.AgentID, "x-agent-secret", "anything")
	badStream, err := unauthClient.Connect(legacyCtx)
	if err == nil {
		_, err = badStream.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for cert-less Connect on mTLS host, got %v", err)
	}

	// 5. Real agent connects over mTLS, establishes reverse tunnel, and advertises capabilities.
	runCtx, cancelRun := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = agent.NewWithOptions(cfg, opts, slog.New(slog.NewTextHandler(io.Discard, nil))).Run(runCtx)
	}()
	t.Cleanup(func() { cancelRun(); <-done })

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := env.hub.Control(cfg.AgentID); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := env.hub.Control(cfg.AgentID); err != nil {
		t.Fatalf("mTLS agent tunnel did not come up: %v", err)
	}
	srv, _ = env.store.GetServer(ctx, cfg.AgentID)
	foundMTLS := false
	for _, cap := range srv.Host.Capabilities {
		if cap == "mtls" {
			foundMTLS = true
		}
	}
	if !foundMTLS {
		t.Fatalf("expected HostInfo.Capabilities to include mtls, got %v", srv.Host.Capabilities)
	}

	// 6. Dual-pin RotateCertificate: stage rotation, reject duplicate rotation, reconnect with new cert -> commits and revokes old cert.
	oldTLS, err := tls.X509KeyPair([]byte(cfg.ClientCertPEM), []byte(cfg.ClientKeyPEM))
	if err != nil {
		t.Fatalf("old X509KeyPair: %v", err)
	}
	_, oldClient := dialTLSClient(t, env.addr, env.caMgr.CA(), &oldTLS)

	csr2, key2, err := mtls.GenerateAgentCSR(cfg.AgentID)
	if err != nil {
		t.Fatalf("GenerateAgentCSR #2: %v", err)
	}
	rotResp, err := oldClient.RotateCertificate(ctx, &agentv1.RotateCertificateRequest{
		CsrPem:             csr2,
		CurrentFingerprint: cfg.CertFingerprint,
	})
	if err != nil {
		t.Fatalf("RotateCertificate: %v", err)
	}
	if rotResp.GetCertFingerprint() == "" || rotResp.GetCertFingerprint() == cfg.CertFingerprint {
		t.Fatalf("expected distinct new fingerprint")
	}

	// Second RotateCertificate while rotation is pending must be rejected (no silent overwrite).
	csr3, _, _ := mtls.GenerateAgentCSR(cfg.AgentID)
	if _, err := oldClient.RotateCertificate(ctx, &agentv1.RotateCertificateRequest{CsrPem: csr3}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition for concurrent rotation, got %v", err)
	}

	// Reconnect using new certificate -> commits rotation and revokes old cert!
	newTLS, err := tls.X509KeyPair(rotResp.GetClientCertPem(), key2)
	if err != nil {
		t.Fatalf("new X509KeyPair: %v", err)
	}
	_, newClient := dialTLSClient(t, env.addr, env.caMgr.CA(), &newTLS)
	cancelRun()
	<-done

	connStream, err := newClient.Connect(ctx)
	if err != nil {
		t.Fatalf("Connect with rotated cert: %v", err)
	}
	if err := connStream.Send(&agentv1.ConnectRequest{
		Payload: &agentv1.ConnectRequest_Hello{Hello: &agentv1.Hello{Host: &agentv1.HostInfo{Hostname: "rotated-host"}}},
	}); err != nil {
		t.Fatalf("Send Hello: %v", err)
	}
	welcome, err := connStream.Recv()
	if err != nil || welcome.GetWelcome().GetServerId() != cfg.AgentID {
		t.Fatalf("expected Welcome after rotation commit, got %+v err=%v", welcome, err)
	}
	_ = connStream.CloseSend()

	// Verify old certificate is now revoked and rejected on reconnect!
	revokedStream, err := oldClient.Connect(ctx)
	if err == nil {
		_, err = revokedStream.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for retired/revoked cert, got %v", err)
	}

	// Verify CA persistence & hydration across restart.
	reloadedCA, err := nodeapp.InitCAManager(ctx, nodeinfra.NewStoreAdapter(env.store, env.box), "default")
	if err != nil {
		t.Fatalf("reload CAManager: %v", err)
	}
	if reloadedCA.CA().Fingerprint() != env.caMgr.CA().Fingerprint() {
		t.Fatalf("CA fingerprint changed across reload")
	}
	oldFP, _ := hub.ParseFingerprintHex(cfg.CertFingerprint)
	newFP, _ := hub.ParseFingerprintHex(rotResp.GetCertFingerprint())
	if !reloadedCA.Revocations().IsRevoked(oldFP) {
		t.Fatalf("reloaded CA missing revoked old fingerprint")
	}
	if !reloadedCA.Pins().Match(cfg.AgentID, newFP) {
		t.Fatalf("reloaded CA missing active new fingerprint pin")
	}
}

func TestLegacyHostOneWayRotateLockAndDisableLegacyFlag(t *testing.T) {
	env := startMTLSEnv(t, false)
	ctx := context.Background()

	u, err := env.store.CreateUser(ctx, "admin", "hash")
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an upgraded pre-v1 host with mtls_enabled = 0 and a static secret.
	tok, _, err := env.store.CreateEnrollToken(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	legacySrv, legacySecret, err := env.store.RegisterServer(ctx, tok, store.HostInfo{Hostname: "legacy-node"})
	if err != nil {
		t.Fatal(err)
	}

	_, client := dialTLSClient(t, env.addr, env.caMgr.CA(), nil)
	legacyCtx := metadata.AppendToOutgoingContext(ctx, "x-agent-id", legacySrv.ID, "x-agent-secret", legacySecret)

	// 1. Legacy host is permitted during transition when --disable-legacy-agent-auth is false.
	s1, err := client.Connect(legacyCtx)
	if err != nil {
		t.Fatalf("legacy Connect failed during transition: %v", err)
	}
	if err := s1.Send(&agentv1.ConnectRequest{
		Payload: &agentv1.ConnectRequest_Hello{Hello: &agentv1.Hello{Host: &agentv1.HostInfo{Hostname: "legacy-node"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.Recv(); err != nil {
		t.Fatalf("legacy Welcome failed: %v", err)
	}
	_ = s1.CloseSend()

	// 2. Enabling --disable-legacy-agent-auth immediately blocks legacy auth globally.
	env.hub.SetDisableLegacyAgentAuth(true)
	blockedStream, err := client.Connect(legacyCtx)
	if err == nil {
		_, err = blockedStream.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated when --disable-legacy-agent-auth=true, got %v", err)
	}
	env.hub.SetDisableLegacyAgentAuth(false)

	// 3. First RotateCertificate on legacy host atomically and irreversibly flips mtls_enabled=1 and clears secret_hash.
	csrPEM, keyPEM, err := mtls.GenerateAgentCSR(legacySrv.ID)
	if err != nil {
		t.Fatal(err)
	}
	rotResp, err := client.RotateCertificate(legacyCtx, &agentv1.RotateCertificateRequest{CsrPem: csrPEM})
	if err != nil {
		t.Fatalf("legacy RotateCertificate: %v", err)
	}

	reloadedSrv, err := env.store.GetServer(ctx, legacySrv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reloadedSrv.MTLSEnabled || reloadedSrv.SecretHash != "" || reloadedSrv.ActiveCertSHA256 != rotResp.GetCertFingerprint() {
		t.Fatalf("expected irreversible mTLS cutover, got %+v", reloadedSrv)
	}

	// 4. Static secret can NEVER authenticate this host again!
	retryStream, err := client.Connect(legacyCtx)
	if err == nil {
		_, err = retryStream.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("legacy secret must be permanently rejected after RotateCertificate, got %v", err)
	}

	// 5. Reconnect with the newly issued mTLS cert succeeds.
	upgradedTLS, err := tls.X509KeyPair(rotResp.GetClientCertPem(), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	_, mtlsClient := dialTLSClient(t, env.addr, env.caMgr.CA(), &upgradedTLS)
	s2, err := mtlsClient.Connect(ctx)
	if err != nil {
		t.Fatalf("mTLS Connect after upgrade: %v", err)
	}
	if err := s2.Send(&agentv1.ConnectRequest{
		Payload: &agentv1.ConnectRequest_Hello{Hello: &agentv1.Hello{Host: &agentv1.HostInfo{Hostname: "legacy-node"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if msg, err := s2.Recv(); err != nil || msg.GetWelcome().GetServerId() != legacySrv.ID {
		t.Fatalf("expected Welcome over mTLS after upgrade, got %+v err=%v", msg, err)
	}
	_ = s2.CloseSend()
}
