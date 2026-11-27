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
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	setupapp "opshub/internal/modules/setup/app"
	setupdomain "opshub/internal/modules/setup/domain"
	setuphttp "opshub/internal/modules/setup/http"
	upgradeapp "opshub/internal/modules/sysupgrade/app"
	platformconfig "opshub/internal/platform/config"
	platformdb "opshub/internal/platform/db"
	"opshub/internal/platform/eventbus"
	"opshub/internal/platform/extension"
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
const (
	metricsRetention      = 30 * 24 * time.Hour
	defaultPeerListenAddr = ":9443"
)

func normalizeBindHost(host string) string {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	switch h {
	case "", "0.0.0.0", "::", "*":
		return ""
	default:
		return h
	}
}

// validatePeerListenConflict rejects configurations where the HA peer mTLS listener
// (--peer-listen / OPSHUB_PEER_LISTEN, defaulting to :9443 in EE PostgreSQL HA mode)
// binds the same port as the primary server --listen address ([BUG-V21-09]).
func validatePeerListenConflict(listenAddr, peerListenAddr string, autoDefaultPeer bool) error {
	effPeer := strings.TrimSpace(peerListenAddr)
	if effPeer == "" {
		if !autoDefaultPeer {
			return nil
		}
		effPeer = defaultPeerListenAddr
	}
	lHost, lPort, lErr := net.SplitHostPort(strings.TrimSpace(listenAddr))
	pHost, pPort, pErr := net.SplitHostPort(effPeer)
	if lErr != nil || pErr != nil || lPort == "" || lPort != pPort {
		return nil
	}
	lh := normalizeBindHost(lHost)
	ph := normalizeBindHost(pHost)
	if lh == "" || ph == "" || lh == ph {
		return &setupdomain.ValidationError{
			Field: "peer_listen",
			Message: fmt.Sprintf(
				"port conflict: --peer-listen (%s) binds the same port (%s) as --listen (%s); configure a distinct --peer-listen / OPSHUB_PEER_LISTEN address (default %s)",
				effPeer, lPort, strings.TrimSpace(listenAddr), defaultPeerListenAddr,
			),
		}
	}
	return nil
}

func usage() {
	fmt.Fprintf(os.Stderr, `opshub-server %s

Usage:
  opshub-server [serve] [flags]            start the server (default)
  opshub-server migrate [flags]            run database migrations and exit
  opshub-server upgrade-supervisor [flags] execute staged control-plane upgrade & rollback watchdog
  opshub-server reset-password [flags]     reset a user's password and print it
  opshub-server migrate-db [flags]         migrate SQLite database to PostgreSQL 16
  opshub-server version [--json]           print server version metadata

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
	case "migrate":
		err = runMigrate(args)
	case "upgrade-supervisor":
		err = runUpgradeSupervisor(args)
	case "reset-password":
		err = resetPassword(args)
	case "migrate-db":
		err = migrateDB(args)
	case "version":
		err = runVersion(args, os.Stdout)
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

func printSetupBanner(listenAddr, domain, tokenPath, token string) {
	setupURL := fmt.Sprintf("http://<this-server-ip>%s/setup", listenAddr)
	if domain != "" {
		setupURL = fmt.Sprintf("https://%s/setup", domain)
	} else if !strings.HasPrefix(listenAddr, ":") {
		setupURL = fmt.Sprintf("http://%s/setup", listenAddr)
	}
	fmt.Println()
	fmt.Println("==================================================")
	fmt.Println("  OpsHub is running in Setup Mode")
	fmt.Println("  Setup URL:   ", setupURL)
	fmt.Println("  Setup Token: ", token)
	fmt.Println("  Token File:  ", tokenPath)
	fmt.Println("  Open the Setup URL and enter the one-time Setup Token")
	fmt.Println("  to configure the database and create the owner account.")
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

	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	effDataDir := *dataDir
	if !explicit["data"] {
		if env := os.Getenv("OPSHUB_DATA"); env != "" {
			effDataDir = env
		}
	}
	var box *secret.Box
	if _, err := os.Stat(platformconfig.ConfigPath(effDataDir)); err == nil {
		box, err = secret.Open(effDataDir)
		if err != nil {
			return fmt.Errorf("secret key: %w", err)
		}
	}
	resolved, err := platformconfig.Resolve(platformconfig.CLIInput{
		DataDir:       effDataDir,
		DBDriver:      *dbDriver,
		DBDSN:         *dbDSN,
		ExplicitFlags: explicit,
	}, box, os.Getenv)
	if err != nil {
		return err
	}

	st, err := openStore(resolved.DataDir, resolved.DBDriver, resolved.DBDSN)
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

type normalRuntimeOpts struct {
	haNodeID               string
	haAdvertiseAddr        string
	peerListen             string
	peerAdvertise          string
	publicURL              string
	appsDir                string
	acmeDir                string
	acmeCA                 string
	agentDir               string
	trustedProxies         []netip.Prefix
	maxUploadBytes         int64
	sshTrial               api.SSHLoopbackCheckPolicy
	composeHealth          api.ComposeHealthPolicy
	composeTicketPreview   bool
	testPolicy             store.NotificationTestPolicy
	disableLegacyAgentAuth bool
	ensureDefaultAdmin     bool
	log                    *slog.Logger
}

type normalRuntime struct {
	store   *store.Store
	hub     *hub.Hub
	grpcSrv *grpc.Server
	extReg  *extension.Registry
	bus     *eventbus.Bus
	caMgr   *nodeapp.CAManager
	handler http.Handler
}

func (rt *normalRuntime) Shutdown() {
	if rt == nil {
		return
	}
	if rt.hub != nil {
		rt.hub.DisconnectAll()
	}
	if rt.grpcSrv != nil {
		grpcDone := make(chan struct{})
		go func() {
			defer close(grpcDone)
			rt.grpcSrv.GracefulStop()
		}()
		select {
		case <-grpcDone:
		case <-time.After(2 * time.Second):
			rt.grpcSrv.Stop()
			<-grpcDone
		}
	}
	busCtx, busCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer busCancel()
	if rt.extReg != nil {
		_ = rt.extReg.Shutdown(busCtx)
	}
	if rt.bus != nil {
		_ = rt.bus.Shutdown(busCtx)
	}
	if rt.store != nil {
		_ = rt.store.Close()
	}
}

func bootNormalRuntime(ctx context.Context, resolved *platformconfig.ResolvedConfig, box *secret.Box, opts normalRuntimeOpts) (*normalRuntime, error) {
	log := opts.log
	st, err := openStore(resolved.DataDir, resolved.DBDriver, resolved.DBDSN)
	if err != nil {
		return nil, err
	}
	closeOnErr := true
	defer func() {
		if closeOnErr {
			_ = st.Close()
		}
	}()
	log.Info("database initialized", "driver", st.Dialect(), "dsn", platformdb.RedactDSN(resolved.DBDSN), "edition_build", app.BuildEdition)

	if opts.ensureDefaultAdmin {
		if err := ensureAdmin(ctx, st); err != nil {
			return nil, fmt.Errorf("bootstrap admin: %w", err)
		}
	}

	if err := st.RecoverNotificationTests(ctx); err != nil {
		return nil, fmt.Errorf("notification test recovery failed")
	}
	if st.PurgeExpiredSMSReceiptIdentities(ctx, time.Now()) != nil {
		log.Warn("SMS receipt evidence cleanup unconfirmed")
	}

	st.SetSecretBox(box)
	if n, merr := st.MigratePlaintextSiteKeys(ctx); merr != nil {
		return nil, fmt.Errorf("encrypt legacy site keys: %w", merr)
	} else if n > 0 {
		log.Info("encrypted legacy site private keys at rest", "count", n)
	}

	caMgr, err := nodeapp.InitCAManager(ctx, nodeinfra.NewStoreAdapter(st, box), "default")
	if err != nil {
		return nil, fmt.Errorf("init agent mTLS CA: %w", err)
	}

	nodeID, err := ha.LoadOrCreateNodeID(resolved.DataDir, opts.haNodeID)
	if err != nil {
		return nil, fmt.Errorf("resolve stable HA node ID: %w", err)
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
		clusterBus = ha.NewPostgresClusterBus(st.PlatformDB(), resolved.DBDSN, 30*time.Second, log)
	} else {
		locEl := ha.NewLocalElector(nodeID)
		elector = locEl
		clusterReg = locEl
		routeReg = locEl
		clusterBus = ha.NewLocalClusterBus()
	}
	hostname, _ := os.Hostname()
	autoPeerListen := st.Dialect() == platformdb.DialectPostgres && app.BuildEdition == "ee"
	if err := validatePeerListenConflict(resolved.Listen, opts.peerListen, autoPeerListen); err != nil {
		return nil, err
	}
	peerListenAddr := strings.TrimSpace(opts.peerListen)
	peerAdvAddr := strings.TrimSpace(opts.peerAdvertise)
	if peerAdvAddr == "" {
		peerAdvAddr = strings.TrimSpace(opts.haAdvertiseAddr)
	}
	if peerAdvAddr == "" {
		peerAdvAddr = peerListenAddr
	}
	advAddr := peerAdvAddr
	if advAddr == "" {
		advAddr = resolved.Listen
	}
	go clusterReg.StartHeartbeatLoop(ctx, ha.ClusterNode{
		NodeID:        nodeID,
		Hostname:      hostname,
		AdvertiseAddr: advAddr,
		Version:       version.Version,
	}, 10*time.Second, ha.LeaseCronScheduler)

	entAdapter := entitlementinfra.NewStoreAdapter(st)
	entSvc := entitlementapp.NewService(entitlementapp.Config{Version: version.Version, BuildEdition: app.BuildEdition}, nil, entAdapter, entAdapter)

	bus := eventbus.New(256, 2, log)

	h := hub.New(st, log)
	h.SetTrustedProxies(opts.trustedProxies)
	h.SetQuotaGuard(entSvc)
	h.SetEventBus(bus)
	h.SetMTLS(caMgr.HubConfig(opts.disableLegacyAgentAuth))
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
		return nil, fmt.Errorf("assemble extensions: %w", err)
	}
	entSvc.SetExtensions(extReg)

	grpcSrv := grpc.NewServer(
		grpc.UnaryInterceptor(h.UnaryAuthInterceptor()),
		grpc.StreamInterceptor(h.StreamAuthInterceptor()),
	)
	agentv1.RegisterAgentServiceServer(grpcSrv, h)

	issuer, err := web.NewACMEWithStore(opts.acmeDir, opts.acmeCA, resolved.DataDir, st, box)
	if err != nil {
		return nil, fmt.Errorf("acme: %w", err)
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

	agentDir := opts.agentDir
	if agentDir == "" {
		agentDir = filepath.Join(resolved.DataDir, "agents")
	}
	pubURL := opts.publicURL
	if pubURL == "" && resolved.Domain != "" {
		pubURL = "https://" + resolved.Domain
	}

	barrier := upgradeapp.NewMaintenanceBarrier(h, extReg.ClusterUpgradeCoordinator())
	var apiRef *api.API
	sysUpgradeSvc := upgradeapp.NewService(upgradeapp.ServiceConfig{
		DataDir:        resolved.DataDir,
		AgentsDir:      agentDir,
		NodeID:         nodeID,
		DBDriver:       resolved.DBDriver,
		DBDSN:          resolved.DBDSN,
		DB:             st.PlatformDB(),
		CurrentVersion: version.Version,
		CurrentCommit:  version.Commit,
		CurrentEdition: app.BuildEdition,
		Policy:         extReg.UpgradePolicy(),
		ClusterCoord:   extReg.ClusterUpgradeCoordinator(),
		Barrier:        barrier,
		CheckUpdatesEnabledFn: func(cctx context.Context) bool {
			gs, gerr := st.GetGeneralSettings(cctx, "default")
			return gerr == nil && gs != nil && gs.CheckUpdatesEnabled
		},
		RecordAuditFn: func(actx context.Context, actor, action, target string, meta map[string]any) {
			if apiRef != nil {
				apiRef.RecordSystemAudit(actx, actor, action, target, meta)
			}
		},
		Logger: log,
	})

	a := api.New(api.Config{
		SSHLoopbackCheck:     opts.sshTrial,
		ComposeTicketPreview: opts.composeTicketPreview,
		ComposeHealth:        opts.composeHealth,
		NotificationTests:    opts.testPolicy,
		PublicURL:            pubURL,
		AgentDir:             agentDir,
		AppsDir:              opts.appsDir,
		WebFS:                webui.FS(),
		Entitlement:          entSvc,
		Extensions:           extReg,
		EventBus:             bus,
		TrustedProxies:       opts.trustedProxies,
		MaxUploadBytes:       opts.maxUploadBytes,
		SysUpgrade:           sysUpgradeSvc,
		MaintenanceBarrier:   barrier,
	}, st, h, wm, bk, box, log)
	apiRef = a

	// [P0-4] Wire Layer 2 of MaintenanceBarrier: pause & drain ALL 5 core
	// background DB writers + any EE extension background drainers.
	var prunerDrainer extension.LoopDrainer
	barrier.RegisterDrainer("acme-renewal", wm.PauseAndDrain, wm.Resume)
	barrier.RegisterDrainer("backup-scheduler", bk.PauseAndDrain, bk.Resume)
	barrier.RegisterDrainer("alerting-evaluator", a.PauseAndDrainAlerting, a.ResumeAlerting)
	barrier.RegisterDrainer("cron-scheduler", a.PauseAndDrainCron, a.ResumeCron)
	barrier.RegisterDrainer("metrics-pruner", prunerDrainer.PauseAndDrain, prunerDrainer.Resume)
	for _, nd := range extReg.MaintenanceDrainers() {
		d := nd.Drainer
		barrier.RegisterDrainer(nd.Name, d.PauseAndDrain, d.Resume)
	}

	httpHandler := a.Handler()
	go elector.RunAsLeader(ctx, ha.LeaseAlertEvaluator, func(leaderCtx context.Context) {
		a.StartAlertingLoop(leaderCtx, 15*time.Second)
	})
	go elector.RunAsLeader(ctx, ha.LeaseCronScheduler, func(leaderCtx context.Context) {
		a.StartCronScheduler(leaderCtx)
	})

	go elector.RunAsLeader(ctx, ha.LeaseMetricsPruner, func(leaderCtx context.Context) {
		go sysUpgradeSvc.StartPeriodicCheckLoop(leaderCtx, 12*time.Hour)
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-leaderCtx.Done():
				return
			case <-t.C:
				prunerDrainer.RunTick(func() {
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
				})
			}
		}
	})

	closeOnErr = false
	return &normalRuntime{
		store:   st,
		hub:     h,
		grpcSrv: grpcSrv,
		extReg:  extReg,
		bus:     bus,
		caMgr:   caMgr,
		handler: server.Handler(grpcSrv, httpHandler),
	}, nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", envOr("OPSHUB_LISTEN", ""), `listen address (default ":8080", or ":443" with --domain)`)
	dataDir := fs.String("data", envOr("OPSHUB_DATA", "./data"), "data directory")
	dbDriver := fs.String("db-driver", envOr("OPSHUB_DB_DRIVER", "sqlite"), "database driver: sqlite (default) or postgres")
	dbDSN := fs.String("db-dsn", envOr("OPSHUB_DB_DSN", ""), "database DSN (default: <data>/opshub.db for sqlite; required for postgres)")
	autoInit := fs.Bool("auto-init", false, "unattended auto-initialization (skip web /setup wizard)")
	exitAfterSetup := fs.Bool("exit-after-setup", false, "gracefully exit after completing /setup so systemd restarts into normal mode")
	haNodeID := fs.String("ha-node-id", envOr("OPSHUB_NODE_ID", ""), "unique control-plane node ID for HA leader election (default: auto-generated)")
	haAdvertiseAddr := fs.String("ha-advertise-addr", envOr("OPSHUB_HA_ADVERTISE_ADDR", ""), "peer-reachable address advertised in ha_cluster_nodes")
	peerListen := fs.String("peer-listen", envOr("OPSHUB_PEER_LISTEN", ""), "internal peer mTLS gRPC listen address for HA forwarding (optional; default :9443 in HA mode)")
	peerAdvertise := fs.String("peer-advertise", envOr("OPSHUB_PEER_ADVERTISE", ""), "peer-reachable mTLS address advertised for HA forwarding (defaults to --peer-listen / --ha-advertise-addr)")
	domain := fs.String("domain", envOr("OPSHUB_DOMAIN", ""), "domain for automatic HTTPS via Let's Encrypt (also listens on :80)")
	tlsCert := fs.String("tls-cert", envOr("OPSHUB_TLS_CERT", ""), "TLS certificate file (alternative to --domain)")
	tlsKey := fs.String("tls-key", envOr("OPSHUB_TLS_KEY", ""), "TLS key file")
	publicURL := fs.String("public-url", envOr("OPSHUB_PUBLIC_URL", ""), "externally reachable URL used in agent install commands (default: derived from request)")
	appsDir := fs.String("apps-dir", envOr("OPSHUB_APPS_DIR", "/opt/opshub/apps"), "directory on managed servers where app-store apps are deployed")
	acmeDir := fs.String("acme-directory", envOr("OPSHUB_ACME_DIRECTORY", web.LetsEncrypt), "ACME directory URL for certificates")
	acmeCA := fs.String("acme-ca-cert", envOr("OPSHUB_ACME_CA_CERT", ""), "extra trusted CA for the ACME server's TLS (test CAs only)")
	agentDir := fs.String("agent-dir", envOr("OPSHUB_AGENT_DIR", ""), "directory with agent binaries opshub-agent-<os>-<arch> (default: <data>/agents)")
	trustedProxiesRaw := fs.String("trusted-proxies", envOr("OPSHUB_TRUSTED_PROXIES", ""), "comma-separated trusted reverse proxy CIDRs or IPs for sanitized HTTP/gRPC forwarded headers; never combine loopback L4 TLS passthrough and --trusted-proxies=127.0.0.1 on the same listener (default: empty, trust RemoteAddr only)")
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

	explicitFlags := map[string]bool{}
	sshTrialConfigured := false
	fs.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
		sshTrialConfigured = sshTrialConfigured || strings.HasPrefix(f.Name, "ssh-loopback-test-")
	})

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

	// Resolve effective dataDir first so upgrade-state guard & secret box run at startup line 1.
	effDataDir := *dataDir
	if !explicitFlags["data"] {
		if env := strings.TrimSpace(os.Getenv("OPSHUB_DATA")); env != "" {
			effDataDir = env
		}
	}
	if err := platformconfig.CheckUpgradeStateGuard(effDataDir); err != nil {
		return err
	}
	if err := os.MkdirAll(effDataDir, 0o700); err != nil {
		return fmt.Errorf("data dir: %w", err)
	}
	if err := os.Chmod(effDataDir, 0o700); err != nil {
		return fmt.Errorf("data dir permissions: %w", err)
	}
	box, err := secret.Open(effDataDir)
	if err != nil {
		return fmt.Errorf("secret key: %w", err)
	}

	resolved, err := platformconfig.Resolve(platformconfig.CLIInput{
		DataDir:        effDataDir,
		Listen:         *listen,
		Domain:         *domain,
		TLSCert:        *tlsCert,
		TLSKey:         *tlsKey,
		DBDriver:       *dbDriver,
		DBDSN:          *dbDSN,
		AutoInit:       *autoInit,
		ExitAfterSetup: *exitAfterSetup,
		ExplicitFlags:  explicitFlags,
	}, box, os.Getenv)
	if err != nil {
		return err
	}
	if err := validatePeerListenConflict(resolved.Listen, *peerListen, resolved.DBDriver == string(platformdb.DialectPostgres) && app.BuildEdition == "ee"); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	decision, err := platformconfig.DecideStartupMode(ctx, resolved, nil)
	if err != nil {
		return err
	}
	log.Info("startup mode resolved", "mode", decision.Mode, "reason", decision.Reason, "config", resolved.SafeSummary())

	rtOpts := normalRuntimeOpts{
		haNodeID:               *haNodeID,
		haAdvertiseAddr:        *haAdvertiseAddr,
		peerListen:             *peerListen,
		peerAdvertise:          *peerAdvertise,
		publicURL:              *publicURL,
		appsDir:                *appsDir,
		acmeDir:                *acmeDir,
		acmeCA:                 *acmeCA,
		agentDir:               *agentDir,
		trustedProxies:         trustedProxies,
		maxUploadBytes:         *maxUploadBytes,
		sshTrial:               sshTrial,
		composeHealth:          composeHealth,
		composeTicketPreview:   *composeTicketPreview,
		testPolicy:             testPolicy,
		disableLegacyAgentAuth: *disableLegacyAgentAuth,
		ensureDefaultAdmin:     true,
		log:                    log,
	}

	var (
		activeRuntimeMu sync.Mutex
		activeRuntime   *normalRuntime
		activeCA        atomic.Pointer[nodeapp.CAManager]
		swappable       = setuphttp.NewSwappableHandler(nil)
	)
	setRuntime := func(rt *normalRuntime) {
		activeRuntimeMu.Lock()
		activeRuntime = rt
		activeRuntimeMu.Unlock()
		if rt != nil && rt.caMgr != nil {
			activeCA.Store(rt.caMgr)
		}
	}

	if decision.Mode == platformconfig.ModeNormal {
		rt, err := bootNormalRuntime(ctx, resolved, box, rtOpts)
		if err != nil {
			return err
		}
		setRuntime(rt)
		if decision.BackfillConfig {
			cfgToSave := platformconfig.ServerConfig{
				Version:     platformconfig.CurrentVersion,
				Initialized: true,
				Listen:      resolved.Listen,
				Domain:      resolved.Domain,
				TLSCert:     resolved.TLSCert,
				TLSKey:      resolved.TLSKey,
				Database: platformconfig.DatabaseConfig{
					Driver:     resolved.DBDriver,
					SQLitePath: resolved.SQLitePath,
				},
			}
			plainPG := ""
			if resolved.DBDriver == string(platformdb.DialectPostgres) {
				plainPG = resolved.DBDSN
			}
			if serr := platformconfig.SaveAtomic(resolved.DataDir, cfgToSave, box, plainPG); serr != nil {
				rt.Shutdown()
				return fmt.Errorf("persist config.yaml: %w", serr)
			}
			log.Info("persisted initialized config.yaml", "path", platformconfig.ConfigPath(resolved.DataDir), "driver", resolved.DBDriver)
		}
		swappable.Swap(rt.handler)
	} else {
		tokenMgr, err := setupapp.InitTokenManager(resolved.DataDir, os.Getenv("OPSHUB_SETUP_TOKEN"))
		if err != nil {
			return err
		}
		printSetupBanner(resolved.Listen, resolved.Domain, tokenMgr.TokenPath(), tokenMgr.Token())

		setupOpts := rtOpts
		setupOpts.ensureDefaultAdmin = false
		setupSvc := setupapp.NewService(setupapp.Config{
			DataDir:                resolved.DataDir,
			Edition:                app.BuildEdition,
			Version:                version.Version,
			Commit:                 version.Commit,
			CurrentListen:          resolved.Listen,
			CurrentDomain:          resolved.Domain,
			CurrentTLSCert:         resolved.TLSCert,
			CurrentTLSKey:          resolved.TLSKey,
			ExitAfterSetup:         resolved.ExitAfterSetup,
			SecretBox:              box,
			Token:                  tokenMgr,
			ApplyEditionMigrations: app.ApplyEditionMigrations,
			Swapper:                swappable,
			Logger:                 log,
			OnRestartRequired: func() {
				log.Info("setup completed with restart_required=true; triggering graceful exit")
				stop()
			},
			ActivateNormalMode: func(actCtx context.Context, newResolved *platformconfig.ResolvedConfig) (http.Handler, error) {
				rt, berr := bootNormalRuntime(ctx, newResolved, box, setupOpts)
				if berr != nil {
					return nil, berr
				}
				setRuntime(rt)
				return rt.handler, nil
			},
		})
		setupHandler := setuphttp.NewHandler(setupSvc, setuphttp.HandlerOptions{
			WebFS: webui.FS(),
			ClientIP: func(r *http.Request) string {
				return api.ClientIP(r, trustedProxies)
			},
		}).Routes()
		swappable.Swap(setupHandler)
	}

	srv := &http.Server{
		Addr:              resolved.Listen,
		Handler:           swappable,
		Protocols:         server.Protocols(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No WriteTimeout: agent streams and terminals are long-lived.
	}

	pubURLDisplay := *publicURL
	if pubURLDisplay == "" && resolved.Domain != "" {
		pubURLDisplay = "https://" + resolved.Domain
	}

	errCh := make(chan error, 2)
	switch {
	case resolved.Domain != "":
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(resolved.Domain),
			Cache:      autocert.DirCache(filepath.Join(resolved.DataDir, "certs")),
		}
		srv.TLSConfig = attachDynamicClientCAs(m.TLSConfig(), &activeCA)
		// :80 serves ACME HTTP-01 challenges and redirects everything else to HTTPS.
		go func() { errCh <- http.ListenAndServe(":80", m.HTTPHandler(nil)) }()
		log.Info("opshub-server listening", "addr", resolved.Listen, "url", pubURLDisplay, "version", version.Version, "mode", decision.Mode)
		go func() { errCh <- srv.ListenAndServeTLS("", "") }()
	case resolved.TLSCert != "":
		tlsCfg, tlsErr := loadCustomTLSConfig(resolved.TLSCert, resolved.TLSKey, &activeCA)
		if tlsErr != nil {
			activeRuntimeMu.Lock()
			rt := activeRuntime
			activeRuntimeMu.Unlock()
			rt.Shutdown()
			return tlsErr
		}
		srv.TLSConfig = tlsCfg
		log.Info("opshub-server listening (TLS)", "addr", resolved.Listen, "version", version.Version, "mode", decision.Mode)
		go func() { errCh <- srv.ListenAndServeTLS("", "") }()
	default:
		log.Info("opshub-server listening (plain HTTP — use --domain or --tls-cert in production)", "addr", resolved.Listen, "version", version.Version, "mode", decision.Mode)
		go func() { errCh <- srv.ListenAndServe() }()
	}

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			activeRuntimeMu.Lock()
			rt := activeRuntime
			activeRuntimeMu.Unlock()
			rt.Shutdown()
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	activeRuntimeMu.Lock()
	rt := activeRuntime
	activeRuntimeMu.Unlock()
	// Terminate long-lived agent Connect/Tunnel streams first so gRPC and HTTP/2
	// drain promptly without waiting for the shutdown deadline.
	if rt != nil && rt.hub != nil {
		rt.hub.DisconnectAll()
	}
	if err := srv.Shutdown(shutdownCtx); err != nil {
		_ = srv.Close()
	}
	rt.Shutdown()
	return nil
}

// attachDynamicClientCAs wraps base.GetConfigForClient so Agent mTLS ClientCAs
// can be hot-swapped when transitioning from Setup Mode to Normal Mode without
// ever stripping Certificates or autocert GetCertificate callbacks.
func attachDynamicClientCAs(base *tls.Config, activeCA *atomic.Pointer[nodeapp.CAManager]) *tls.Config {
	if base == nil {
		base = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if activeCA != nil {
		if cm := activeCA.Load(); cm != nil {
			base.ClientCAs = cm.CertPool()
		}
	}
	base.ClientAuth = tls.VerifyClientCertIfGiven
	prevGetConfig := base.GetConfigForClient
	base.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		var cfg *tls.Config
		if prevGetConfig != nil {
			var err error
			cfg, err = prevGetConfig(chi)
			if err != nil {
				return nil, err
			}
		}
		var cm *nodeapp.CAManager
		if activeCA != nil {
			cm = activeCA.Load()
		}
		if cm == nil {
			// When no dynamic CA is loaded yet (e.g. Setup Mode) and prevGetConfig
			// returned nil, returning (nil, nil) lets crypto/tls use the listener's
			// active config directly (preserving Certificates, GetCertificate, and ALPN).
			return cfg, nil
		}
		if cfg == nil {
			cfg = base
		}
		cloned := cfg.Clone()
		cloned.ClientCAs = cm.CertPool()
		cloned.ClientAuth = tls.VerifyClientCertIfGiven
		return cloned, nil
	}
	return base
}

// loadCustomTLSConfig eagerly loads the user-provided TLS keypair onto base.Certificates
// before attaching dynamic Agent mTLS ClientCAs so ServeTLS("", "") always serves the
// loaded certificate in both Setup Mode and Normal Mode ([BUG-V21-01]).
func loadCustomTLSConfig(certFile, keyFile string, activeCA *atomic.Pointer[nodeapp.CAManager]) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS keypair (%s, %s): %w", certFile, keyFile, err)
	}
	base := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	return attachDynamicClientCAs(base, activeCA), nil
}
