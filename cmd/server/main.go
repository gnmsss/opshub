// Command opshub-server is the OpsHub control plane: web UI, API and the
// endpoint agents connect to. Everything is served on a single port.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/app"
	"opshub/internal/common/version"
	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	nodeapp "opshub/internal/modules/node/app"
	nodeinfra "opshub/internal/modules/node/infra"
	platformdb "opshub/internal/platform/db"
	"opshub/internal/platform/eventbus"
	"opshub/internal/platform/ha"
	"opshub/internal/server"
	"opshub/internal/server/api"
	"opshub/internal/server/backup"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
	webui "opshub/web"
)

// metricsRetention is how long per-minute metrics history is kept.
const metricsRetention = 30 * 24 * time.Hour

func usage() {
	fmt.Fprintf(os.Stderr, `opshub-server %s

Usage:
  opshub-server [serve] [flags]        start the server (default)
  opshub-server reset-password [flags] reset a user's password and print it
  opshub-server migrate-db [flags]     migrate SQLite database to PostgreSQL 16

Run "opshub-server <command> -h" for flags.
`, version.Version)
}

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(args)
	case "reset-password":
		err = resetPassword(args)
	case "migrate-db":
		err = migrateDB(args)
	case "version":
		fmt.Println(version.Version, version.Commit)
	case "help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func openStore(dataDir, dbDriver, dbDSN string) (*store.Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		return nil, err
	}
	driver := platformdb.Dialect(strings.ToLower(strings.TrimSpace(dbDriver)))
	if driver == "" {
		driver = platformdb.DialectSQLite
	}
	dsn := strings.TrimSpace(dbDSN)
	if driver == platformdb.DialectSQLite {
		if dsn == "" {
			dsn = filepath.Join(dataDir, "opshub.db")
		}
		return store.Open(dsn)
	}
	return store.OpenWithConfig(store.Config{
		Driver: driver,
		DSN:    dsn,
	})
}

func randomPassword(n int) string {
	const chars = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	for i := range b {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		if err != nil {
			panic(err)
		}
		b[i] = chars[idx.Int64()]
	}
	return string(b)
}

func printCredentials(username, password string) {
	fmt.Println()
	fmt.Println("==================================================")
	fmt.Println("  OpsHub admin credentials")
	fmt.Println("  username:", username)
	fmt.Println("  password:", password)
	fmt.Println("  (change it after first login; reset anytime with")
	fmt.Println("   `opshub-server reset-password`)")
	fmt.Println("==================================================")
	fmt.Println()
}

func ensureAdmin(ctx context.Context, st *store.Store) error {
	n, err := st.CountUsers(ctx)
	if err != nil || n > 0 {
		return err
	}
	pw := os.Getenv("OPSHUB_ADMIN_PASSWORD")
	generated := pw == ""
	if generated {
		pw = randomPassword(16)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	if _, err := st.CreateUser(ctx, "admin", string(hash)); err != nil {
		if platformdb.IsUniqueViolation(err) {
			return nil
		}
		return err
	}
	if generated {
		printCredentials("admin", pw)
	}
	return nil
}

func resetPassword(args []string) error {
	fs := flag.NewFlagSet("reset-password", flag.ExitOnError)
	dataDir := fs.String("data", envOr("OPSHUB_DATA", "./data"), "data directory")
	dbDriver := fs.String("db-driver", envOr("OPSHUB_DB_DRIVER", "sqlite"), "database driver: sqlite (default) or postgres")
	dbDSN := fs.String("db-dsn", envOr("OPSHUB_DB_DSN", ""), "database DSN (default: <data>/opshub.db for sqlite; required for postgres)")
	username := fs.String("username", "admin", "user to reset")
	_ = fs.Parse(args)

	st, err := openStore(*dataDir, *dbDriver, *dbDSN)
	if err != nil {
		return err
	}
	defer st.Close()
	pw := randomPassword(16)
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	if err := st.SetPassword(context.Background(), *username, string(hash)); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("user %q not found", *username)
		}
		return err
	}
	printCredentials(*username, pw)
	return nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// Validate only explicit trial settings, before opening data or starting loops.
func validateSSHLoopbackStartup(trial api.SSHLoopbackCheckPolicy, listen, publicURL, domain, tlsCert, tlsKey string) bool {
	panel, err := netip.ParseAddrPort(listen)
	origin, originErr := url.Parse(publicURL)
	return trial.Enabled() && err == nil && originErr == nil &&
		panel.Addr().String() == "127.0.0.1" && panel.Port() >= 1024 &&
		panel.Port() != uint16(trial.Port) && origin.Port() == strconv.Itoa(int(panel.Port())) &&
		domain == "" && tlsCert != "" && tlsKey != "" && api.ValidSSHLoopbackCheckOrigin(publicURL)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", envOr("OPSHUB_LISTEN", ""), `listen address (default ":8080", or ":443" with --domain)`)
	dataDir := fs.String("data", envOr("OPSHUB_DATA", "./data"), "data directory")
	dbDriver := fs.String("db-driver", envOr("OPSHUB_DB_DRIVER", "sqlite"), "database driver: sqlite (default) or postgres")
	dbDSN := fs.String("db-dsn", envOr("OPSHUB_DB_DSN", ""), "database DSN (default: <data>/opshub.db for sqlite; required for postgres)")
	haNodeID := fs.String("ha-node-id", envOr("OPSHUB_NODE_ID", ""), "unique control-plane node ID for HA leader election (default: auto-generated)")
	haAdvertiseAddr := fs.String("ha-advertise-addr", envOr("OPSHUB_HA_ADVERTISE_ADDR", ""), "peer-reachable address advertised in ha_cluster_nodes")
	peerListen := fs.String("peer-listen", envOr("OPSHUB_PEER_LISTEN", ""), "internal peer mTLS gRPC listen address for HA forwarding (optional; default :8443 in HA mode)")
	peerAdvertise := fs.String("peer-advertise", envOr("OPSHUB_PEER_ADVERTISE", ""), "peer-reachable mTLS address advertised for HA forwarding (defaults to --peer-listen / --ha-advertise-addr)")
	domain := fs.String("domain", envOr("OPSHUB_DOMAIN", ""), "domain for automatic HTTPS via Let's Encrypt (also listens on :80)")
	tlsCert := fs.String("tls-cert", envOr("OPSHUB_TLS_CERT", ""), "TLS certificate file (alternative to --domain)")
	tlsKey := fs.String("tls-key", envOr("OPSHUB_TLS_KEY", ""), "TLS key file")
	publicURL := fs.String("public-url", envOr("OPSHUB_PUBLIC_URL", ""), "externally reachable URL used in agent install commands (default: derived from request)")
	appsDir := fs.String("apps-dir", envOr("OPSHUB_APPS_DIR", "/opt/opshub/apps"), "directory on managed servers where app-store apps are deployed")
	acmeDir := fs.String("acme-directory", envOr("OPSHUB_ACME_DIRECTORY", web.LetsEncrypt), "ACME directory URL for certificates")
	acmeCA := fs.String("acme-ca-cert", envOr("OPSHUB_ACME_CA_CERT", ""), "extra trusted CA for the ACME server's TLS (test CAs only)")
	agentDir := fs.String("agent-dir", envOr("OPSHUB_AGENT_DIR", ""), "directory with agent binaries opshub-agent-<os>-<arch> (default: <data>/agents)")
	trustedProxiesRaw := fs.String("trusted-proxies", envOr("OPSHUB_TRUSTED_PROXIES", ""), "comma-separated trusted reverse proxy CIDRs or IPs for X-Forwarded-For rate limiting (default: empty, trust RemoteAddr only)")
	maxUploadDefault := int64(512 << 20)
	if v := strings.TrimSpace(os.Getenv("OPSHUB_MAX_UPLOAD_BYTES")); v != "" {
		if parsed, perr := strconv.ParseInt(v, 10, 64); perr == nil && parsed > 0 {
			maxUploadDefault = parsed
		}
	}
	maxUploadBytes := fs.Int64("max-upload-bytes", maxUploadDefault, "maximum allowed file upload size in bytes (default: 536870912 / 512 MiB)")
	testProvider := fs.String("notification-test-provider", "", "notification test provider: wecom (default), feishu, dingtalk, telegram, smtp, aliyun_sms, or tencent_sms")
	testSMTPHost := fs.String("notification-test-smtp-host", "", "trusted exact SMTP DNS host for single-recipient test delivery")
	testSMSSign := fs.String("notification-test-sms-sign-name", "", "approved non-sensitive SMS sign name")
	testSMSTemplate := fs.String("notification-test-sms-template-code", "", "approved SMS template code")
	testSMSParams := fs.String("notification-test-sms-template-params-json", "", "approved SMS template parameters as JSON with non-sensitive string constants only")
	testSMSApp := fs.String("notification-test-sms-sdk-app-id", "", "approved Tencent SMS SDK application ID")
	testSMSReceipts := fs.Bool("notification-test-sms-receipts", false, "enable manual read-only receipt lookup and limited sealed evidence for the approved single SMS test channel")
	testSMSRegion := fs.String("notification-test-sms-region", "", "approved Tencent SMS region")
	var sshTrial api.SSHLoopbackCheckPolicy
	fs.Int64Var(&sshTrial.UserID, "ssh-loopback-test-user-id", 0, "exact trial operator account ID")
	fs.StringVar(&sshTrial.ServerID, "ssh-loopback-test-server-id", "", "exact already saved SSH trial target ID")
	fs.Int64Var(&sshTrial.Revision, "ssh-loopback-test-revision", 0, "exact saved SSH trial target revision")
	fs.IntVar(&sshTrial.Port, "ssh-loopback-test-port", 0, "approved 127.0.0.1 unprivileged SSH trial port")
	fs.StringVar(&sshTrial.Pin, "ssh-loopback-test-host-pin", "", "independently verified Ed25519 SHA256 trial fingerprint")
	composeHealthScope := fs.String("compose-health-scope", "", "allow a one-project read-only Compose health sample for exact USER_ID@SERVER_ID/PROJECT")
	composeTicketPreview := fs.Bool("compose-ticket-preview", false, "enable the isolated v1 Compose ticket API; not a production rollout")
	testEnabled := fs.Bool("notification-test-enabled", false, "explicitly allow confirmed single-channel WeCom, Feishu, DingTalk, Telegram, SMTP, Aliyun SMS, or Tencent SMS tests; default off")
	testUser := fs.Int64("notification-test-user-id", 0, "deployment-designated notification test operator user ID, not a global role")
	testChannel := fs.String("notification-test-channel-id", "", "exact saved channel ID for the selected test provider")
	testRevision := fs.Int64("notification-test-channel-revision", 0, "exact authorized channel revision")
	testLabel := fs.String("notification-test-target-label", "", "trusted non-secret target description")
	testHint := fs.String("notification-test-target-hint", "", "trusted masked target identifier, never a webhook or key")
	disableLegacyAgentAuth := fs.Bool("disable-legacy-agent-auth", strings.EqualFold(os.Getenv("OPSHUB_DISABLE_LEGACY_AGENT_AUTH"), "true") || os.Getenv("OPSHUB_DISABLE_LEGACY_AGENT_AUTH") == "1", "hard-disable legacy static secret agent authentication globally (require mTLS)")
	_ = fs.Parse(args)
	trustedProxies, err := api.ParseTrustedProxies(*trustedProxiesRaw)
	if err != nil {
		return err
	}
	if *maxUploadBytes <= 0 {
		return fmt.Errorf("invalid --max-upload-bytes: must be > 0")
	}
	composeHealth, err := api.ParseComposeHealthPolicy(*composeHealthScope)
	if err != nil {
		return err
	}
	sshTrialConfigured := false
	fs.Visit(func(f *flag.Flag) {
		sshTrialConfigured = sshTrialConfigured || strings.HasPrefix(f.Name, "ssh-loopback-test-")
	})
	if sshTrialConfigured && !validateSSHLoopbackStartup(sshTrial, *listen, *publicURL, *domain, *tlsCert, *tlsKey) {
		return fmt.Errorf("SSH loopback preview requires all five exact selectors, a separate 127.0.0.1 high panel port, local TLS material and exact HTTPS origin")
	}
	if *testSMSParams != "" {
		normalize := store.NormalizeNotificationTestSMSParams
		if *testProvider == "tencent_sms" {
			normalize = store.NormalizeNotificationTestTencentSMSParams
		}
		canonical, err := normalize(*testSMSParams)
		if err != nil {
			return fmt.Errorf("invalid approved notification test SMS parameters")
		}
		*testSMSParams = canonical
	}
	testPolicy := store.NotificationTestPolicy{Provider: *testProvider, SMTPAllowedHost: *testSMTPHost, SMSApprovedSignName: *testSMSSign, SMSApprovedTemplateCode: *testSMSTemplate, SMSApprovedParamsJSON: *testSMSParams, SMSApprovedSDKAppID: *testSMSApp, SMSApprovedRegion: *testSMSRegion, Enabled: *testEnabled, UserID: *testUser, ChannelID: *testChannel, ChannelRevision: *testRevision, TargetLabel: *testLabel, TargetHint: *testHint}
	if *testSMSReceipts {
		switch store.NotificationTestProvider(testPolicy) {
		case "tencent_sms":
			testPolicy.RecordTencentReceiptIdentity = true
		case "aliyun_sms":
			testPolicy.RecordAliyunReceiptIdentity = true
		default:
			return fmt.Errorf("SMS receipt lookup requires an approved SMS test provider")
		}
	}
	if err := store.ValidateNotificationTestPolicy(testPolicy); err != nil {
		return fmt.Errorf("invalid notification test deployment policy")
	}

	log := slog.New(slog.NewTextHandler(os.Stdout, nil))

	if *listen == "" {
		*listen = ":8080"
		if *domain != "" {
			*listen = ":443"
		}
	}
	if *agentDir == "" {
		*agentDir = filepath.Join(*dataDir, "agents")
	}
	if *publicURL == "" && *domain != "" {
		*publicURL = "https://" + *domain
	}

	st, err := openStore(*dataDir, *dbDriver, *dbDSN)
	if err != nil {
		return err
	}
	defer st.Close()
	log.Info("database initialized", "driver", st.Dialect(), "dsn", platformdb.RedactDSN(*dbDSN), "edition_build", app.BuildEdition)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := ensureAdmin(ctx, st); err != nil {
		return fmt.Errorf("bootstrap admin: %w", err)
	}

	if err := st.RecoverNotificationTests(ctx); err != nil {
		return fmt.Errorf("notification test recovery failed")
	}
	if st.PurgeExpiredSMSReceiptIdentities(ctx, time.Now()) != nil {
		log.Warn("SMS receipt evidence cleanup unconfirmed")
	}

	box, err := secret.Open(*dataDir)
	if err != nil {
		return fmt.Errorf("secret key: %w", err)
	}
	st.SetSecretBox(box)
	if n, merr := st.MigratePlaintextSiteKeys(ctx); merr != nil {
		return fmt.Errorf("encrypt legacy site keys: %w", merr)
	} else if n > 0 {
		log.Info("encrypted legacy site private keys at rest", "count", n)
	}

	caMgr, err := nodeapp.InitCAManager(ctx, nodeinfra.NewStoreAdapter(st, box), "default")
	if err != nil {
		return fmt.Errorf("init agent mTLS CA: %w", err)
	}

	nodeID := strings.TrimSpace(*haNodeID)
	if nodeID == "" {
		nodeID = ha.DefaultNodeID()
	}
	var (
		elector    ha.LeaderElector
		clusterReg ha.ClusterRegistry
		routeReg   ha.AgentRouteRegistry
		clusterBus ha.ClusterBus
	)
	if st.Dialect() == platformdb.DialectPostgres {
		dbEl := ha.NewDBElector(st.PlatformDB(), ha.DBConfig{
			NodeID: nodeID,
			Logger: log,
		})
		elector = dbEl
		clusterReg = dbEl
		routeReg = dbEl
		clusterBus = ha.NewPostgresClusterBus(st.PlatformDB(), *dbDSN, 30*time.Second, log)
	} else {
		locEl := ha.NewLocalElector(nodeID)
		elector = locEl
		clusterReg = locEl
		routeReg = locEl
		clusterBus = ha.NewLocalClusterBus()
	}
	hostname, _ := os.Hostname()
	peerListenAddr := strings.TrimSpace(*peerListen)
	peerAdvAddr := strings.TrimSpace(*peerAdvertise)
	if peerAdvAddr == "" {
		peerAdvAddr = strings.TrimSpace(*haAdvertiseAddr)
	}
	if peerAdvAddr == "" {
		peerAdvAddr = peerListenAddr
	}
	advAddr := peerAdvAddr
	if advAddr == "" {
		advAddr = *listen
	}
	go clusterReg.StartHeartbeatLoop(ctx, ha.ClusterNode{
		NodeID:        nodeID,
		Hostname:      hostname,
		AdvertiseAddr: advAddr,
		Version:       version.Version,
	}, 10*time.Second, ha.LeaseCronScheduler)

	entAdapter := entitlementinfra.NewStoreAdapter(st)
	entSvc := entitlementapp.NewService(entitlementapp.Config{Version: version.Version}, nil, entAdapter, entAdapter)

	bus := eventbus.New(256, 2, log)

	h := hub.New(st, log)
	h.SetQuotaGuard(entSvc)
	h.SetEventBus(bus)
	h.SetMTLS(caMgr.HubConfig(*disableLegacyAgentAuth))
	h.SetRouteRegistry(routeReg, nodeID, advAddr)

	extReg, err := app.AssembleExtensions(ctx, app.ExtensionDeps{
		Store:             st,
		DB:                st.PlatformDB(),
		Hub:               h,
		Elector:           elector,
		ClusterRegistry:   clusterReg,
		AgentRoutes:       routeReg,
		ClusterBus:        clusterBus,
		CAManager:         caMgr,
		EventBus:          bus,
		Entitlement:       entSvc,
		SecretBox:         box,
		Logger:            log,
		NodeID:            nodeID,
		PeerListenAddr:    peerListenAddr,
		PeerAdvertiseAddr: peerAdvAddr,
	})
	if err != nil {
		return fmt.Errorf("assemble extensions: %w", err)
	}
	entSvc.SetExtensions(extReg)

	grpcSrv := grpc.NewServer(
		grpc.UnaryInterceptor(h.UnaryAuthInterceptor()),
		grpc.StreamInterceptor(h.StreamAuthInterceptor()),
	)
	agentv1.RegisterAgentServiceServer(grpcSrv, h)

	issuer, err := web.NewACMEWithStore(*acmeDir, *acmeCA, *dataDir, st, box)
	if err != nil {
		return fmt.Errorf("acme: %w", err)
	}
	wm := web.NewManager(st, h, issuer, log)
	go elector.RunAsLeader(ctx, ha.LeaseACMERenewal, func(leaderCtx context.Context) {
		wm.RenewLoop(leaderCtx)
	})

	bk := backup.NewManager(st, h, box, log)
	bk.SetEventBus(bus)
	go elector.RunAsLeader(ctx, ha.LeaseBackupLoop, func(leaderCtx context.Context) {
		bk.Loop(leaderCtx)
	})

	a := api.New(api.Config{
		SSHLoopbackCheck:     sshTrial,
		ComposeTicketPreview: *composeTicketPreview,
		ComposeHealth:        composeHealth,
		NotificationTests:    testPolicy,
		PublicURL:            *publicURL,
		AgentDir:             *agentDir,
		AppsDir:              *appsDir,
		WebFS:                webui.FS(),
		Entitlement:          entSvc,
		Extensions:           extReg,
		EventBus:             bus,
		TrustedProxies:       trustedProxies,
		MaxUploadBytes:       *maxUploadBytes,
	}, st, h, wm, bk, box, log)
	httpHandler := a.Handler()
	go elector.RunAsLeader(ctx, ha.LeaseAlertEvaluator, func(leaderCtx context.Context) {
		a.StartAlertingLoop(leaderCtx, 15*time.Second)
	})
	go elector.RunAsLeader(ctx, ha.LeaseCronScheduler, func(leaderCtx context.Context) {
		a.StartCronScheduler(leaderCtx)
	})

	srv := &http.Server{
		Addr:              *listen,
		Handler:           server.Handler(grpcSrv, httpHandler),
		Protocols:         server.Protocols(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No WriteTimeout: agent streams and terminals are long-lived.
	}

	go elector.RunAsLeader(ctx, ha.LeaseMetricsPruner, func(leaderCtx context.Context) {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-leaderCtx.Done():
				return
			case <-t.C:
				now := time.Now().UTC()
				cutoff := now.Add(-metricsRetention)
				_ = st.PurgeExpired(leaderCtx)
				if st.PurgeExpiredSMSReceiptIdentities(leaderCtx, now) != nil {
					log.Warn("SMS receipt evidence cleanup unconfirmed")
				}
				_ = st.PurgeMetrics(leaderCtx, cutoff)
				_ = st.PurgeDiskMetrics(leaderCtx, cutoff)
				if routeReg != nil {
					_ = routeReg.PruneExpiredRoutes(leaderCtx, now)
				}
				if ms := extReg.MetricStore(); ms != nil {
					_ = ms.PruneBefore(leaderCtx, cutoff)
				}
				caMgr.PruneExpiredRevocations(now)
			}
		}
	})

	errCh := make(chan error, 2)
	switch {
	case *domain != "":
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(*domain),
			Cache:      autocert.DirCache(filepath.Join(*dataDir, "certs")),
		}
		tlsCfg := m.TLSConfig()
		tlsCfg.ClientCAs = caMgr.CertPool()
		tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		srv.TLSConfig = tlsCfg
		// :80 serves ACME HTTP-01 challenges and redirects everything else to HTTPS.
		go func() { errCh <- http.ListenAndServe(":80", m.HTTPHandler(nil)) }()
		log.Info("opshub-server listening", "addr", *listen, "url", *publicURL, "version", version.Version)
		go func() { errCh <- srv.ListenAndServeTLS("", "") }()
	case *tlsCert != "":
		srv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ClientCAs:  caMgr.CertPool(),
			ClientAuth: tls.VerifyClientCertIfGiven,
		}
		log.Info("opshub-server listening (TLS)", "addr", *listen, "version", version.Version)
		go func() { errCh <- srv.ListenAndServeTLS(*tlsCert, *tlsKey) }()
	default:
		log.Info("opshub-server listening (plain HTTP — use --domain or --tls-cert in production)", "addr", *listen, "version", version.Version)
		go func() { errCh <- srv.ListenAndServe() }()
	}

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Terminate long-lived agent Connect/Tunnel streams first so gRPC and HTTP/2
	// drain promptly without waiting for the shutdown deadline.
	h.DisconnectAll()
	grpcDone := make(chan struct{})
	go func() {
		defer close(grpcDone)
		grpcSrv.GracefulStop()
	}()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		_ = srv.Close()
	}
	select {
	case <-grpcDone:
	case <-time.After(2 * time.Second):
		grpcSrv.Stop()
		<-grpcDone
	}
	busCtx, busCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer busCancel()
	_ = extReg.Shutdown(busCtx)
	_ = bus.Shutdown(busCtx)
	return nil
}
