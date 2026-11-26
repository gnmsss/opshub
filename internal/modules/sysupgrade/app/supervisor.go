package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"opshub/internal/modules/sysupgrade/domain"
	"opshub/internal/modules/sysupgrade/infra"
	"opshub/internal/platform/extension"
)

const (
	DefaultUpgradeWatchdogTimeout  = 45 * time.Second
	DefaultRollbackWatchdogTimeout = 30 * time.Second
	DefaultWatchdogPollInterval    = 500 * time.Millisecond
	SupervisorEnvFileName          = ".supervisor.env"
)

// ServiceController controls stopping, starting, and checking liveness of opshub-server.
type ServiceController interface {
	Stop(ctx context.Context) error
	Start(ctx context.Context) error
	IsActive(ctx context.Context) bool
}

// SystemdServiceController controls the systemd unit (default "opshub-server").
type SystemdServiceController struct {
	ServiceName string
}

func (c SystemdServiceController) name() string {
	if strings.TrimSpace(c.ServiceName) != "" {
		return strings.TrimSpace(c.ServiceName)
	}
	return "opshub-server"
}

func (c SystemdServiceController) Stop(ctx context.Context) error {
	out, err := exec.CommandContext(ctx, "systemctl", "stop", c.name()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl stop %s: %v (%s)", c.name(), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (c SystemdServiceController) Start(ctx context.Context) error {
	out, err := exec.CommandContext(ctx, "systemctl", "start", c.name()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl start %s: %v (%s)", c.name(), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (c SystemdServiceController) IsActive(ctx context.Context) bool {
	return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", c.name()).Run() == nil
}

// SupervisorEnvPath returns the canonical path to the temporary mode-0600
// systemd EnvironmentFile written inside <dataDir>/upgrades/<upgradeID>/.
func SupervisorEnvPath(dataDir, upgradeID string) string {
	return filepath.Join(infra.NewStateStore(dataDir).UpgradeDir(upgradeID), SupervisorEnvFileName)
}

func isValidEnvKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func isWhitelistedSupervisorEnvKey(k string) bool {
	if !isValidEnvKey(k) {
		return false
	}
	return k == "PATH" || strings.HasPrefix(k, "OPSHUB_")
}

// escapeSystemdEnvValue formats v as a double-quoted systemd EnvironmentFile value,
// escaping backslashes, double quotes, and control newlines safely.
func escapeSystemdEnvValue(v string) string {
	var b strings.Builder
	b.Grow(len(v) + 2)
	b.WriteByte('"')
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			b.WriteByte(v[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

// WriteSupervisorEnvFile atomically writes whitelisted environment variables
// (OPSHUB_* and PATH) from environ into <upgradeDir>/.supervisor.env (mode 0600)
// inside a mode-0700 directory so systemd-run passes OPSHUB_SECRET_KEY & peers
// via --property=EnvironmentFile= without ever exposing secrets in argv/--setenv.
func WriteSupervisorEnvFile(upgradeDir string, environ []string) (string, error) {
	if strings.TrimSpace(upgradeDir) == "" {
		return "", errors.New("upgrade directory required for supervisor env file")
	}
	if err := os.MkdirAll(upgradeDir, 0o700); err != nil {
		return "", fmt.Errorf("create upgrade dir for supervisor env: %w", err)
	}
	if err := os.Chmod(upgradeDir, 0o700); err != nil {
		return "", fmt.Errorf("chmod upgrade dir 0700: %w", err)
	}

	filtered := make(map[string]string)
	for _, entry := range environ {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || !isWhitelistedSupervisorEnvKey(k) {
			continue
		}
		filtered[k] = v
	}
	keys := make([]string, 0, len(filtered))
	for k := range filtered {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var buf strings.Builder
	for _, k := range keys {
		buf.WriteString(k)
		buf.WriteByte('=')
		buf.WriteString(escapeSystemdEnvValue(filtered[k]))
		buf.WriteByte('\n')
	}

	dst := filepath.Join(upgradeDir, SupervisorEnvFileName)
	tmp, err := os.CreateTemp(upgradeDir, ".supervisor.env.tmp-*")
	if err != nil {
		return "", fmt.Errorf("create temp supervisor env file: %w", err)
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return "", fmt.Errorf("chmod temp supervisor env file: %w", err)
	}
	if _, err := tmp.WriteString(buf.String()); err != nil {
		return "", fmt.Errorf("write temp supervisor env file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return "", fmt.Errorf("sync temp supervisor env file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close temp supervisor env file: %w", err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return "", fmt.Errorf("rename supervisor env file: %w", err)
	}
	ok = true
	if err := os.Chmod(dst, 0o600); err != nil {
		_ = os.Remove(dst)
		return "", fmt.Errorf("chmod supervisor env file 0600: %w", err)
	}
	return dst, nil
}

func buildSystemdRunArgs(unit, envFile, prevBinaryPath, upgradeID, dataDir string) []string {
	return []string{
		"--no-block",
		"--quiet",
		"--unit=" + unit,
		"--property=EnvironmentFile=" + envFile,
		"--",
		prevBinaryPath, "upgrade-supervisor",
		"--upgrade-id", upgradeID,
		"--data", dataDir,
	}
}

type detachedLauncherDeps struct {
	hasSystemd func() bool
	lookPath   func(string) (string, error)
	runCmd     func(name string, args ...string) ([]byte, error)
	environ    func() []string
}

func defaultDetachedLauncherDeps() detachedLauncherDeps {
	return detachedLauncherDeps{
		hasSystemd: func() bool {
			_, err := os.Stat("/run/systemd/system")
			return err == nil
		},
		lookPath: exec.LookPath,
		runCmd: func(name string, args ...string) ([]byte, error) {
			return exec.Command(name, args...).CombinedOutput()
		},
		environ: os.Environ,
	}
}

func launchDetachedSupervisorWith(prevBinaryPath, upgradeID, dataDir, logPath string, deps detachedLauncherDeps) error {
	if strings.TrimSpace(prevBinaryPath) == "" {
		return errors.New("prev binary path required to launch upgrade-supervisor")
	}
	upgradeDir := infra.NewStateStore(dataDir).UpgradeDir(upgradeID)
	if err := os.MkdirAll(upgradeDir, 0o700); err != nil {
		return fmt.Errorf("ensure upgrade dir: %w", err)
	}
	_ = os.Chmod(upgradeDir, 0o700)

	if deps.hasSystemd() {
		if sdRun, err := deps.lookPath("systemd-run"); err == nil {
			envFile, werr := WriteSupervisorEnvFile(upgradeDir, deps.environ())
			if werr != nil {
				return fmt.Errorf("write supervisor env file: %w", werr)
			}
			unit := fmt.Sprintf("opshub-upgrade-supervisor-%s", upgradeID)
			args := buildSystemdRunArgs(unit, envFile, prevBinaryPath, upgradeID, dataDir)
			if out, rerr := deps.runCmd(sdRun, args...); rerr != nil {
				_ = os.Remove(envFile)
				return fmt.Errorf("systemd-run upgrade-supervisor: %v (%s)", rerr, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}

	// Non-systemd fallback: detach via nohup setsid (child inherits parent env directly).
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	script := `nohup setsid "$1" upgrade-supervisor --upgrade-id "$2" --data "$3" </dev/null >>"$4" 2>&1 &`
	if out, err := deps.runCmd("/bin/sh", "-c", script, "_", prevBinaryPath, upgradeID, dataDir, logPath); err != nil {
		return fmt.Errorf("detached upgrade-supervisor launch: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// LaunchDetachedSupervisor spawns `<prevBinary> upgrade-supervisor --upgrade-id <id> --data <dataDir>`
// outside the current process tree using systemd-run --no-block (passing whitelisted
// OPSHUB_* env vars via a mode-0600 EnvironmentFile, never --setenv) or nohup setsid fallback.
func LaunchDetachedSupervisor(prevBinaryPath, upgradeID, dataDir, logPath string) error {
	return launchDetachedSupervisorWith(prevBinaryPath, upgradeID, dataDir, logPath, defaultDetachedLauncherDeps())
}

// HealthCheckFunc verifies the newly started (or restored) server is healthy.
// expectedVersion is non-empty for the target upgrade probe and empty (or old version) for rollback probe.
type HealthCheckFunc func(ctx context.Context, expectedVersion string) error

// MigrateRunner executes `<binaryPath> migrate --data <dataDir>`.
type MigrateRunner func(ctx context.Context, binaryPath, dataDir string) error

// DefaultRunMigrate invokes `<binaryPath> migrate --data <dataDir>` as a real subprocess.
func DefaultRunMigrate(ctx context.Context, binaryPath, dataDir string) error {
	cmd := exec.CommandContext(ctx, binaryPath, "migrate", "--data", dataDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("migrate exited with error: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// NewLocalProbeHTTPClient builds the HTTP client used ONLY by upgrade-supervisor
// to probe the local opshub-server instance on loopback.
// When probeBaseURL is HTTPS targeting loopback (127.0.0.1 / ::1 / localhost),
// it sets TLSClientConfig{ServerName: tlsServerName, InsecureSkipVerify: true}
// so self-signed --tls-cert and autocert HostWhitelist (--domain) handshakes
// succeed locally without ever relaxing TLS verification for remote hosts.
func NewLocalProbeHTTPClient(probeBaseURL, tlsServerName string) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if u, err := url.Parse(strings.TrimSpace(probeBaseURL)); err == nil && strings.EqualFold(u.Scheme, "https") {
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		ip := net.ParseIP(host)
		isLoopback := host == "localhost" || (ip != nil && ip.IsLoopback())
		if isLoopback {
			tr.TLSClientConfig = &tls.Config{
				ServerName:         strings.TrimSpace(tlsServerName),
				InsecureSkipVerify: true, //nolint:gosec // Strictly loopback local health probe only
			}
		}
	}
	return &http.Client{
		Timeout:   3 * time.Second,
		Transport: tr,
	}
}

// SupervisorConfig configures the independent upgrade-supervisor state machine.
type SupervisorConfig struct {
	DataDir          string
	AgentsDir        string
	DBDSN            string
	ProbeBaseURL     string
	ProbeTLSServer   string
	Service          ServiceController
	RunMigrate       MigrateRunner
	HealthCheck      HealthCheckFunc
	PGTools          infra.PGToolRunner
	ForcePGRestore   bool
	ClusterCoord     extension.ClusterUpgradeCoordinator
	RecordAuditFn    func(ctx context.Context, actor, action, target string, meta map[string]any)
	UpgradeWatchdog  time.Duration
	RollbackWatchdog time.Duration
	PollInterval     time.Duration
	KeepSnapshots    int
	HTTPClient       *http.Client
}

// Supervisor executes SWAPPING_AND_MIGRATING -> STARTING_AND_PROBING -> COMMITTED,
// or automatically performs full ROLLING_BACK -> ROLLED_BACK / ROLLBACK_FAILED_HALTED.
type Supervisor struct {
	cfg   SupervisorConfig
	store *infra.StateStore
}

// NewSupervisor creates an independent Supervisor rooted at cfg.DataDir.
func NewSupervisor(cfg SupervisorConfig) *Supervisor {
	if cfg.Service == nil {
		cfg.Service = SystemdServiceController{ServiceName: "opshub-server"}
	}
	if cfg.RunMigrate == nil {
		cfg.RunMigrate = DefaultRunMigrate
	}
	if cfg.UpgradeWatchdog <= 0 {
		cfg.UpgradeWatchdog = DefaultUpgradeWatchdogTimeout
	}
	if cfg.RollbackWatchdog <= 0 {
		cfg.RollbackWatchdog = DefaultRollbackWatchdogTimeout
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultWatchdogPollInterval
	}
	if cfg.KeepSnapshots <= 0 {
		cfg.KeepSnapshots = infra.DefaultKeepSnapshots
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = NewLocalProbeHTTPClient(cfg.ProbeBaseURL, cfg.ProbeTLSServer)
	}
	return &Supervisor{
		cfg:   cfg,
		store: infra.NewStateStore(cfg.DataDir),
	}
}

func (s *Supervisor) appendLog(st *domain.UpgradeState, msg string) {
	line := fmt.Sprintf("[%s] %s", time.Now().UTC().Format(time.RFC3339), msg)
	st.Logs = append(st.Logs, line)
	if len(st.Logs) > 200 {
		st.Logs = st.Logs[len(st.Logs)-200:]
	}
}

func (s *Supervisor) upsertStep(st *domain.UpgradeState, phase, status, message string) {
	now := time.Now().UTC().Format(time.RFC3339)
	for i := range st.Steps {
		if st.Steps[i].Phase == phase {
			st.Steps[i].Status = status
			if message != "" {
				st.Steps[i].Message = message
			}
			if status == "succeeded" || status == "failed" || status == "rolled_back" {
				st.Steps[i].FinishedAt = now
			}
			return
		}
	}
	step := domain.UpgradeStep{
		Phase:     phase,
		Status:    status,
		StartedAt: now,
		Message:   message,
	}
	if status == "succeeded" || status == "failed" || status == "rolled_back" {
		step.FinishedAt = now
	}
	st.Steps = append(st.Steps, step)
}

func (s *Supervisor) defaultHealthCheck(ctx context.Context, expectedVersion string) error {
	if !s.cfg.Service.IsActive(ctx) {
		return errors.New("opshub-server service is not active")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(s.cfg.ProbeBaseURL), "/")
	if baseURL != "" {
		// 1. Probe /api/public/bootstrap == 200
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/public/bootstrap", nil)
		if err != nil {
			return err
		}
		resp, err := s.cfg.HTTPClient.Do(req)
		if err != nil {
			return fmt.Errorf("bootstrap probe failed: %w", err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("bootstrap probe returned HTTP %d", resp.StatusCode)
		}

		// 2. Probe /api/version == expectedVersion (when specified)
		if strings.TrimSpace(expectedVersion) != "" {
			vreq, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/version", nil)
			if err != nil {
				return err
			}
			vresp, err := s.cfg.HTTPClient.Do(vreq)
			if err != nil {
				return fmt.Errorf("version probe failed: %w", err)
			}
			body, _ := io.ReadAll(io.LimitReader(vresp.Body, 16<<10))
			_ = vresp.Body.Close()
			if vresp.StatusCode != http.StatusOK {
				return fmt.Errorf("version probe returned HTTP %d", vresp.StatusCode)
			}
			var verObj struct {
				Version string `json:"version"`
			}
			if err := json.Unmarshal(body, &verObj); err != nil {
				return fmt.Errorf("invalid /api/version JSON: %w", err)
			}
			if strings.TrimSpace(verObj.Version) != strings.TrimSpace(expectedVersion) {
				return fmt.Errorf("running version %q != expected %q", verObj.Version, expectedVersion)
			}
		}
	}

	// 3. DB read self-check
	if s.cfg.DBDSN != "" {
		st, _ := s.store.LoadState()
		driver := "sqlite"
		if st != nil && st.DBDriver != "" {
			driver = st.DBDriver
		}
		if _, _, err := infra.QueryDBVersions(ctx, nil, driver, s.cfg.DBDSN); err != nil {
			return fmt.Errorf("db read self-check failed: %w", err)
		}
	}
	return nil
}

func (s *Supervisor) waitHealthy(ctx context.Context, timeout time.Duration, expectedVersion string) error {
	checkFn := s.cfg.HealthCheck
	if checkFn == nil {
		checkFn = s.defaultHealthCheck
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		cctx, cancel := context.WithTimeout(ctx, min(s.cfg.PollInterval*4, 5*time.Second))
		err := checkFn(cctx, expectedVersion)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			break
		}
		sleep := min(s.cfg.PollInterval, time.Until(deadline))
		if sleep <= 0 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(sleep):
		}
	}
	if lastErr == nil {
		lastErr = errors.New("watchdog deadline exceeded")
	}
	return fmt.Errorf("health watchdog timed out after %s: %w", timeout, lastErr)
}

func (s *Supervisor) swapAgents(stagedAgentsDir string) error {
	if strings.TrimSpace(stagedAgentsDir) == "" {
		return nil
	}
	entries, err := os.ReadDir(stagedAgentsDir)
	if err != nil {
		return nil
	}
	targetDir := s.cfg.AgentsDir
	if targetDir == "" {
		targetDir = filepath.Join(s.cfg.DataDir, "agents")
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		mode := os.FileMode(0o755)
		if strings.HasSuffix(e.Name(), ".sha256") {
			mode = 0o644
		}
		if _, _, err := infra.CopyFileAtomic(filepath.Join(stagedAgentsDir, e.Name()), filepath.Join(targetDir, e.Name()), mode); err != nil {
			return fmt.Errorf("install agent %s: %w", e.Name(), err)
		}
	}
	return nil
}

// Run executes the supervised upgrade swap, explicit migration, 45s health watchdog,
// and automatic rollback (or ROLLBACK_FAILED_HALTED preservation) for upgradeID.
func (s *Supervisor) Run(ctx context.Context, upgradeID string) error {
	started := time.Now()
	st, err := s.store.LoadState()
	if err != nil {
		return fmt.Errorf("supervisor load state: %w", err)
	}
	if upgradeID != "" && st.UpgradeID != "" && st.UpgradeID != upgradeID {
		return fmt.Errorf("supervisor upgrade_id mismatch: state has %q, requested %q", st.UpgradeID, upgradeID)
	}
	if upgradeID == "" {
		upgradeID = st.UpgradeID
	}
	manifest, err := s.store.LoadBackupManifest(upgradeID)
	if err != nil {
		return fmt.Errorf("supervisor load backup manifest: %w", err)
	}

	// Phase 1: SWAPPING_AND_MIGRATING
	st.State = domain.StateSwappingMigrating
	s.upsertStep(st, domain.StateSwappingMigrating, "running", "stopping service, swapping binary, and running explicit migrations")
	s.appendLog(st, fmt.Sprintf("entering %s (target=%s)", domain.StateSwappingMigrating, st.TargetVersion))
	if err := s.store.SaveState(st); err != nil {
		return err
	}

	if err := s.cfg.Service.Stop(ctx); err != nil {
		s.upsertStep(st, domain.StateSwappingMigrating, "failed", err.Error())
		return s.rollback(ctx, st, manifest, started, "SERVICE_STOP_FAILED", err)
	}

	if _, _, err := infra.CopyFileAtomic(st.StagedBinaryPath, manifest.ServerBinaryPath, 0o755); err != nil {
		s.upsertStep(st, domain.StateSwappingMigrating, "failed", err.Error())
		return s.rollback(ctx, st, manifest, started, "BINARY_SWAP_FAILED", err)
	}
	if err := s.swapAgents(st.StagedAgentsDir); err != nil {
		s.upsertStep(st, domain.StateSwappingMigrating, "failed", err.Error())
		return s.rollback(ctx, st, manifest, started, "AGENTS_SWAP_FAILED", err)
	}

	s.appendLog(st, "executing explicit `<new-bin> migrate --data` before starting service")
	if err := s.cfg.RunMigrate(ctx, manifest.ServerBinaryPath, s.cfg.DataDir); err != nil {
		s.upsertStep(st, domain.StateSwappingMigrating, "failed", err.Error())
		s.appendLog(st, fmt.Sprintf("explicit migration failed (refusing to start new service): %v", err))
		return s.rollback(ctx, st, manifest, started, "MIGRATION_FAILED", err)
	}
	s.upsertStep(st, domain.StateSwappingMigrating, "succeeded", "binary swapped and explicit migration passed")

	// Phase 2: STARTING_AND_PROBING (45s watchdog)
	// [P1-2] Persist supervisor_pid & probe_deadline so power-loss recovery detects dead supervisors.
	st.State = domain.StateStartingProbing
	st.SupervisorPID = os.Getpid()
	st.ProbeDeadline = time.Now().UTC().Add(s.cfg.UpgradeWatchdog + 15*time.Second).Format(time.RFC3339)
	s.upsertStep(st, domain.StateStartingProbing, "running", fmt.Sprintf("starting %s and running %s health watchdog", st.TargetVersion, s.cfg.UpgradeWatchdog))
	s.appendLog(st, fmt.Sprintf("entering %s (supervisor_pid=%d probe_deadline=%s)", domain.StateStartingProbing, st.SupervisorPID, st.ProbeDeadline))
	if err := s.store.SaveState(st); err != nil {
		return err
	}

	if err := s.cfg.Service.Start(ctx); err != nil {
		s.upsertStep(st, domain.StateStartingProbing, "failed", err.Error())
		return s.rollback(ctx, st, manifest, started, "SERVICE_START_FAILED", err)
	}

	if err := s.waitHealthy(ctx, s.cfg.UpgradeWatchdog, st.TargetVersion); err != nil {
		s.upsertStep(st, domain.StateStartingProbing, "failed", err.Error())
		s.appendLog(st, fmt.Sprintf("new version health watchdog failed: %v", err))
		return s.rollback(ctx, st, manifest, started, "HEALTH_WATCHDOG_FAILED", err)
	}
	s.upsertStep(st, domain.StateStartingProbing, "succeeded", "new version healthy and verified")

	// [P0-1 / BUG-V21-12] EE HA cluster convergence check + decoupled lease/maintenance release.
	var haReleaseErr error
	if s.cfg.ClusterCoord != nil && s.cfg.ClusterCoord.IsHAMode() {
		replicas, converged, cerr := s.cfg.ClusterCoord.VerifyClusterVersionConverged(ctx, st.TargetVersion)
		if cerr != nil {
			s.appendLog(st, fmt.Sprintf("HA cluster version convergence check failed: %v", cerr))
			s.upsertStep(st, "HA_CLUSTER_RELEASE", "failed", cerr.Error())
			haReleaseErr = fmt.Errorf("verify HA cluster convergence: %w", cerr)
		} else if !converged {
			var pending []string
			for _, r := range replicas {
				if strings.TrimSpace(r.Version) != strings.TrimSpace(st.TargetVersion) {
					pending = append(pending, fmt.Sprintf("%s(%s)", r.NodeID, r.Version))
				}
			}
			// Mark db_migrated=true and release LeaseClusterUpgrade immediately so
			// peer replicas can upgrade without waiting 5m, while keeping cluster.maintenance
			// active until all active replicas report target_version.
			if lerr := s.cfg.ClusterCoord.ReleaseClusterUpgradeLease(ctx, upgradeID, st.TargetVersion); lerr != nil {
				s.appendLog(st, fmt.Sprintf("CRITICAL: failed to release HA upgrade lease while retaining maintenance: %v", lerr))
				s.upsertStep(st, "HA_CLUSTER_RELEASE", "failed", lerr.Error())
				haReleaseErr = fmt.Errorf("release HA cluster upgrade lease: %w", lerr)
			} else {
				msg := fmt.Sprintf("HA upgrade lease released (db_migrated=true); cluster.maintenance retained until peer replicas upgrade to %s: pending=%s", st.TargetVersion, strings.Join(pending, ","))
				s.appendLog(st, msg)
				s.upsertStep(st, "HA_CLUSTER_RELEASE", "pending", msg)
			}
		} else {
			if rerr := s.cfg.ClusterCoord.ReleaseClusterUpgrade(ctx, upgradeID); rerr != nil {
				s.appendLog(st, fmt.Sprintf("CRITICAL: failed to release HA cluster maintenance after convergence: %v", rerr))
				s.upsertStep(st, "HA_CLUSTER_RELEASE", "failed", rerr.Error())
				haReleaseErr = fmt.Errorf("release HA cluster upgrade maintenance: %w", rerr)
			} else {
				s.appendLog(st, "HA cluster versions converged; cluster.maintenance released and peers resumed")
				s.upsertStep(st, "HA_CLUSTER_RELEASE", "succeeded", "all HA replicas converged and maintenance window released")
			}
		}
	}

	// Phase 3: COMMITTED
	if s.cfg.DBDSN != "" {
		if afterVer, _, qerr := infra.QueryDBVersions(ctx, nil, manifest.DBDriver, s.cfg.DBDSN); qerr == nil {
			st.DBSchemaVersionAfter = afterVer
		}
	}
	st.State = domain.StateCommitted
	st.SupervisorPID = 0
	st.ProbeDeadline = ""
	st.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	st.DurationMs = time.Since(started).Milliseconds()
	if haReleaseErr != nil {
		st.Error = haReleaseErr.Error()
	}
	s.upsertStep(st, domain.StateCommitted, "succeeded", fmt.Sprintf("upgraded cleanly to %s", st.TargetVersion))
	s.appendLog(st, fmt.Sprintf("upgrade committed cleanly to %s", st.TargetVersion))
	_ = s.store.SaveState(st)
	_ = s.store.AppendHistory(historyFromState(st))
	_ = s.store.PruneOldSnapshots(s.cfg.KeepSnapshots, nil)
	s.cleanupConsumedStage(st.StageDir)
	if s.cfg.RecordAuditFn != nil {
		s.cfg.RecordAuditFn(ctx, "upgrade-supervisor", "system.upgrade.committed", st.TargetVersion, map[string]any{
			"upgrade_id":   st.UpgradeID,
			"from_version": st.FromVersion,
			"duration_ms":  st.DurationMs,
		})
	}
	return haReleaseErr
}

func (s *Supervisor) cleanupConsumedStage(stageDir string) {
	if strings.TrimSpace(stageDir) == "" {
		return
	}
	cleanStage := filepath.Clean(stageDir)
	cleanBase := filepath.Clean(s.store.UpgradesDir())
	if strings.HasPrefix(cleanStage, cleanBase+string(filepath.Separator)) && strings.HasPrefix(filepath.Base(cleanStage), "stage-") {
		_ = os.RemoveAll(cleanStage)
	}
}

func (s *Supervisor) rollback(ctx context.Context, st *domain.UpgradeState, manifest *domain.BackupManifest, started time.Time, errCode string, origErr error) error {
	st.State = domain.StateRollingBack
	st.RollbackRestored = false
	st.SupervisorPID = os.Getpid()
	st.ProbeDeadline = ""
	st.ErrorCode = errCode
	st.Error = origErr.Error()
	s.upsertStep(st, domain.StateRollingBack, "running", "stopping new binary and restoring pre-upgrade binary, config, secret, and DB snapshot")
	s.appendLog(st, fmt.Sprintf("entering %s due to %s: %v", domain.StateRollingBack, errCode, origErr))
	_ = s.store.SaveState(st)

	// Best-effort stop new service (may already have exited/crashed).
	_ = s.cfg.Service.Stop(ctx)

	rbErr := infra.RestoreSnapshot(ctx, infra.RestoreOptions{
		DataDir:        s.cfg.DataDir,
		AgentsDir:      s.cfg.AgentsDir,
		DBDSN:          s.cfg.DBDSN,
		Manifest:       manifest,
		PGTools:        s.cfg.PGTools,
		ForcePGRestore: s.cfg.ForcePGRestore || errCode == "MIGRATION_FAILED" || errCode == "HEALTH_WATCHDOG_FAILED" || errCode == "SERVICE_START_FAILED",
	})
	if rbErr == nil {
		// [BUG-V21-05] Only after binary, config, secret, and DB snapshot are 100% restored
		// and verified do we authorize the restored previous binary to boot under supervisor probe.
		st.State = domain.StateRollingBack
		st.RollbackRestored = true
		st.SupervisorPID = os.Getpid()
		st.ProbeDeadline = time.Now().UTC().Add(s.cfg.RollbackWatchdog + 15*time.Second).Format(time.RFC3339)
		s.appendLog(st, fmt.Sprintf("snapshot restored and verified; authorizing previous binary start (supervisor_pid=%d probe_deadline=%s)", st.SupervisorPID, st.ProbeDeadline))
		if serr := s.store.SaveState(st); serr != nil {
			rbErr = fmt.Errorf("persist rollback_restored state before restart: %w", serr)
		}
	}
	if rbErr == nil {
		if err := s.cfg.Service.Start(ctx); err != nil {
			rbErr = fmt.Errorf("restart restored previous binary: %w", err)
		}
	}
	if rbErr == nil {
		if err := s.waitHealthy(ctx, s.cfg.RollbackWatchdog, st.FromVersion); err != nil {
			rbErr = fmt.Errorf("restored previous version health check failed: %w", err)
		}
	}

	if rbErr == nil {
		if s.cfg.ClusterCoord != nil && s.cfg.ClusterCoord.IsHAMode() {
			if rerr := s.cfg.ClusterCoord.ReleaseClusterUpgrade(ctx, st.UpgradeID); rerr != nil {
				s.appendLog(st, fmt.Sprintf("WARNING: rollback succeeded but releasing HA cluster.maintenance failed: %v", rerr))
				st.RollbackError = fmt.Sprintf("cluster maintenance release failed: %v", rerr)
			} else {
				s.appendLog(st, "HA cluster.maintenance released and peer replicas resumed after rollback")
			}
		}
		st.State = domain.StateRolledBack
		st.RollbackRestored = false
		st.SupervisorPID = 0
		st.ProbeDeadline = ""
		st.CompletedAt = time.Now().UTC().Format(time.RFC3339)
		st.DurationMs = time.Since(started).Milliseconds()
		s.upsertStep(st, domain.StateRollingBack, "rolled_back", fmt.Sprintf("restored %s and verified healthy", st.FromVersion))
		s.appendLog(st, fmt.Sprintf("rollback succeeded; restored previous version %s", st.FromVersion))
		_ = s.store.SaveState(st)
		_ = s.store.AppendHistory(historyFromState(st))
		s.cleanupConsumedStage(st.StageDir)
		if s.cfg.RecordAuditFn != nil {
			s.cfg.RecordAuditFn(ctx, "upgrade-supervisor", "system.upgrade.rolled_back", st.FromVersion, map[string]any{
				"upgrade_id":     st.UpgradeID,
				"target_version": st.TargetVersion,
				"error_code":     errCode,
				"error":          origErr.Error(),
			})
		}
		return fmt.Errorf("upgrade failed (%s: %v) and was automatically rolled back to %s", errCode, origErr, st.FromVersion)
	}

	// HARD RED LINE: Rollback itself failed -> ROLLBACK_FAILED_HALTED!
	// NEVER delete <upgradeDir>, NEVER falsely report success, persist full recovery commands!
	st.State = domain.StateRollbackFailedHalted
	st.RollbackRestored = false
	st.SupervisorPID = 0
	st.ProbeDeadline = ""
	st.RollbackError = rbErr.Error()
	st.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	st.DurationMs = time.Since(started).Milliseconds()
	st.ManualRecoveryCommands = buildManualRecoveryCommands(s.cfg.DataDir, manifest)
	s.upsertStep(st, domain.StateRollingBack, "failed", rbErr.Error())
	s.appendLog(st, fmt.Sprintf("CRITICAL: rollback failed (%v); halted in %s — backup preserved at %s", rbErr, domain.StateRollbackFailedHalted, st.BackupDir))
	_ = s.store.SaveState(st)
	_ = s.store.AppendHistory(historyFromState(st))
	if s.cfg.RecordAuditFn != nil {
		s.cfg.RecordAuditFn(ctx, "upgrade-supervisor", "system.upgrade.rollback_failed_halted", st.TargetVersion, map[string]any{
			"upgrade_id":     st.UpgradeID,
			"backup_dir":     st.BackupDir,
			"error":          origErr.Error(),
			"rollback_error": rbErr.Error(),
		})
	}
	return fmt.Errorf("CRITICAL: upgrade failed (%v) AND automatic rollback failed (%v); halted in %s (backup preserved at %s)",
		origErr, rbErr, domain.StateRollbackFailedHalted, st.BackupDir)
}

func buildManualRecoveryCommands(dataDir string, m *domain.BackupManifest) []string {
	cmds := []string{
		"systemctl stop opshub-server",
		fmt.Sprintf("install -m 0755 %q %q", m.ServerBackupPath, m.ServerBinaryPath),
	}
	if m.ConfigBackupPath != "" {
		cmds = append(cmds, fmt.Sprintf("install -m 0600 %q %q", m.ConfigBackupPath, filepath.Join(dataDir, "config.yaml")))
	}
	if m.SecretBackupPath != "" {
		cmds = append(cmds, fmt.Sprintf("install -m 0600 %q %q", m.SecretBackupPath, filepath.Join(dataDir, "secret.key")))
	}
	if m.DBDriver == "postgres" {
		cmds = append(cmds, fmt.Sprintf("pg_restore --clean --if-exists --no-owner --no-privileges --dbname=<YOUR_PG_DB> %q", m.DBBackupFile))
	} else {
		// [PM-V21-06] Split rm and install into two concise standalone lines so
		// emergency recovery commands never clip horizontally in the UI.
		cmds = append(cmds,
			fmt.Sprintf("rm -f %q %q %q",
				filepath.Join(dataDir, "opshub.db"), filepath.Join(dataDir, "opshub.db-wal"), filepath.Join(dataDir, "opshub.db-shm")),
			fmt.Sprintf("install -m 0600 %q %q", m.DBBackupFile, filepath.Join(dataDir, "opshub.db")),
		)
	}
	cmds = append(cmds,
		fmt.Sprintf("rm -f %q", filepath.Join(dataDir, "upgrade-state.json")),
		"systemctl start opshub-server",
	)
	return cmds
}

func historyFromState(st *domain.UpgradeState) domain.HistoryEntry {
	return domain.HistoryEntry{
		UpgradeID:              st.UpgradeID,
		State:                  st.State,
		FromVersion:            st.FromVersion,
		TargetVersion:          st.TargetVersion,
		Edition:                st.Edition,
		Source:                 st.Source,
		DBDriver:               st.DBDriver,
		StartedAt:              st.StartedAt,
		CompletedAt:            st.CompletedAt,
		DurationMs:             st.DurationMs,
		ErrorCode:              st.ErrorCode,
		Error:                  st.Error,
		RollbackError:          st.RollbackError,
		BackupDir:              st.BackupDir,
		ManualRecoveryCommands: st.ManualRecoveryCommands,
		Logs:                   st.Logs,
	}
}
