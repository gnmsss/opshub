package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	auditdomain "opshub/internal/modules/audit/domain"
	auditinfra "opshub/internal/modules/audit/infra"
	upgradeapp "opshub/internal/modules/sysupgrade/app"
	upgradedomain "opshub/internal/modules/sysupgrade/domain"
	upgradeinfra "opshub/internal/modules/sysupgrade/infra"
	platformconfig "opshub/internal/platform/config"
	"opshub/internal/platform/extension"
	"opshub/internal/platform/ha"
	"opshub/internal/server/secret"
)

// supervisorClusterCoordFactory is nil in CE builds and can be registered by
// optional external extensions to wire a ClusterUpgradeCoordinator.
var supervisorClusterCoordFactory func(ctx context.Context, resolved *platformconfig.ResolvedConfig, nodeID string, log *slog.Logger) (extension.ClusterUpgradeCoordinator, func(), error)

// runUpgradeSupervisor implements `opshub-server upgrade-supervisor --upgrade-id <id> --data <dataDir>`.
// Spawned detached from opshub-server.prev so it can reliably swap, migrate, probe,
// and roll back even if the new binary crashes immediately on startup.
func runUpgradeSupervisor(args []string) error {
	fs := flag.NewFlagSet("upgrade-supervisor", flag.ContinueOnError)
	upgradeID := fs.String("upgrade-id", "", "upgrade ID recorded in <data>/upgrade-state.json")
	dataDir := fs.String("data", envOr("OPSHUB_DATA", "./data"), "data directory")
	serviceName := fs.String("service", envOr("OPSHUB_SERVICE_NAME", "opshub-server"), "systemd service name")
	probeURL := fs.String("probe-url", envOr("OPSHUB_UPGRADE_PROBE_URL", ""), "health probe base URL (default derived from config.yaml listen)")
	nodeIDFlag := fs.String("node-id", envOr("OPSHUB_NODE_ID", ""), "HA cluster node ID matching LeaseClusterUpgrade holder (defaults to upgrade-state.json owner_node)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*upgradeID) == "" {
		return fmt.Errorf("--upgrade-id is required")
	}

	uid := strings.TrimSpace(*upgradeID)
	// [BUG-V21-11] Always remove the temporary mode-0600 systemd EnvironmentFile on exit
	// regardless of whether upgrade-supervisor succeeds, rolls back, or exits early.
	initialEnvFile := upgradeapp.SupervisorEnvPath(*dataDir, uid)
	defer func() { _ = os.Remove(initialEnvFile) }()

	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	box, err := secret.Open(*dataDir)
	if err != nil {
		initErr := fmt.Errorf("upgrade-supervisor secret key: %w", err)
		recoverSupervisorInitFailure(ctx, *dataDir, uid, nil, strings.TrimSpace(*nodeIDFlag), log, initErr)
		return initErr
	}
	resolved, err := platformconfig.Resolve(platformconfig.CLIInput{
		DataDir:       *dataDir,
		ExplicitFlags: map[string]bool{"data": true},
	}, box, os.Getenv)
	if err != nil {
		initErr := fmt.Errorf("upgrade-supervisor resolve config: %w", err)
		recoverSupervisorInitFailure(ctx, *dataDir, uid, nil, strings.TrimSpace(*nodeIDFlag), log, initErr)
		return initErr
	}
	if resolvedEnvFile := upgradeapp.SupervisorEnvPath(resolved.DataDir, uid); resolvedEnvFile != initialEnvFile {
		defer func() { _ = os.Remove(resolvedEnvFile) }()
	}

	// [P0-1] Resolve owner nodeID from --node-id or persisted upgrade-state.json so
	// ReleaseLease(LeaseClusterUpgrade) matches the original holder_id.
	effNodeID := strings.TrimSpace(*nodeIDFlag)
	if effNodeID == "" {
		if st, lerr := upgradeinfra.NewStateStore(resolved.DataDir).LoadState(); lerr == nil && st != nil && strings.TrimSpace(st.OwnerNode) != "" {
			effNodeID = strings.TrimSpace(st.OwnerNode)
		}
	}
	if effNodeID == "" {
		if nid, nerr := ha.LoadOrCreateNodeID(resolved.DataDir, ""); nerr == nil && nid != "" {
			effNodeID = nid
		} else {
			effNodeID = ha.DefaultNodeID()
		}
	}

	var clusterCoord extension.ClusterUpgradeCoordinator
	if supervisorClusterCoordFactory != nil && resolved.DBDriver == "postgres" && strings.TrimSpace(resolved.DBDSN) != "" {
		coord, cleanup, cerr := supervisorClusterCoordFactory(ctx, resolved, effNodeID, log)
		if cerr != nil {
			initErr := fmt.Errorf("upgrade-supervisor init HA cluster coordinator: %w", cerr)
			recoverSupervisorInitFailure(ctx, resolved.DataDir, uid, resolved, effNodeID, log, initErr)
			return initErr
		}
		if cleanup != nil {
			defer cleanup()
		}
		clusterCoord = coord
	}

	baseURL := strings.TrimSpace(*probeURL)
	if baseURL == "" {
		baseURL = deriveLocalProbeURL(resolved.Listen, resolved.Domain, resolved.TLSCert)
	}

	// [P1-3] Persist structured terminal audit events (COMMITTED/ROLLED_BACK/HALTED) into audit_entries.
	recordAudit := func(actx context.Context, actor, action, target string, meta map[string]any) {
		st, oerr := openStore(resolved.DataDir, resolved.DBDriver, resolved.DBDSN)
		if oerr != nil {
			return
		}
		defer st.Close()
		_ = auditinfra.NewRepository(st.PlatformDB()).Record(actx, auditdomain.AuditEvent{
			OrgID:      "default",
			Username:   actor,
			Action:     action,
			Target:     target,
			Module:     "system_upgrade",
			HTTPStatus: 200,
			Outcome:    "response_recorded",
			Metadata:   meta,
		})
	}

	sup := upgradeapp.NewSupervisor(upgradeapp.SupervisorConfig{
		DataDir:        resolved.DataDir,
		DBDSN:          resolved.DBDSN,
		ProbeBaseURL:   baseURL,
		ProbeTLSServer: resolved.Domain,
		HTTPClient:     upgradeapp.NewLocalProbeHTTPClient(baseURL, resolved.Domain),
		Service:        upgradeapp.SystemdServiceController{ServiceName: *serviceName},
		ClusterCoord:   clusterCoord,
		RecordAuditFn:  recordAudit,
	})
	return sup.Run(ctx, uid)
}

// recoverSupervisorInitFailure records a clear error in upgrade-state.json and
// best-effort releases HA cluster.maintenance & LeaseClusterUpgrade when
// upgrade-supervisor fails during early config/key initialization before swap ([BUG-V21-11]).
func recoverSupervisorInitFailure(ctx context.Context, dataDir, upgradeID string, resolved *platformconfig.ResolvedConfig, nodeID string, log *slog.Logger, initErr error) {
	store := upgradeinfra.NewStateStore(dataDir)
	st, lerr := store.LoadState()
	if lerr != nil || st == nil {
		st = &upgradedomain.UpgradeState{UpgradeID: upgradeID}
	}
	if st.UpgradeID == "" {
		st.UpgradeID = upgradeID
	}
	if strings.TrimSpace(nodeID) == "" {
		nodeID = strings.TrimSpace(st.OwnerNode)
	}
	if strings.TrimSpace(nodeID) == "" {
		if nid, nerr := ha.LoadOrCreateNodeID(dataDir, ""); nerr == nil && nid != "" {
			nodeID = nid
		}
	}
	st.State = upgradedomain.StateIdle
	st.SupervisorPID = 0
	st.ProbeDeadline = ""
	st.ErrorCode = "SUPERVISOR_INIT_FAILED"
	st.Error = initErr.Error()
	st.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	st.Logs = append(st.Logs, fmt.Sprintf("[%s] upgrade-supervisor init failed before swap: %v", st.CompletedAt, initErr))
	_ = store.SaveState(st)

	if supervisorClusterCoordFactory == nil {
		return
	}
	candidate := resolved
	if candidate == nil || candidate.DBDriver != "postgres" || strings.TrimSpace(candidate.DBDSN) == "" {
		if envDSN := strings.TrimSpace(os.Getenv("OPSHUB_DB_DSN")); envDSN != "" {
			candidate = &platformconfig.ResolvedConfig{
				DataDir:  dataDir,
				DBDriver: "postgres",
				DBDSN:    envDSN,
			}
		}
	}
	if candidate == nil || candidate.DBDriver != "postgres" || strings.TrimSpace(candidate.DBDSN) == "" {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	coord, cleanup, cerr := supervisorClusterCoordFactory(rctx, candidate, nodeID, log)
	if cerr != nil {
		return
	}
	if cleanup != nil {
		defer cleanup()
	}
	_ = coord.ReleaseClusterUpgrade(rctx, upgradeID)
}

func deriveLocalProbeURL(listenAddr, domain, tlsCert string) string {
	scheme := "http"
	if domain != "" || tlsCert != "" {
		scheme = "https"
	}
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		if domain != "" {
			addr = ":443"
		} else {
			addr = ":8080"
		}
	}
	if strings.HasPrefix(addr, ":") {
		return scheme + "://127.0.0.1" + addr
	}
	if strings.HasPrefix(addr, "0.0.0.0:") {
		return scheme + "://127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
	}
	if strings.HasPrefix(addr, "[::]:") {
		return scheme + "://127.0.0.1:" + strings.TrimPrefix(addr, "[::]:")
	}
	return scheme + "://" + addr
}
