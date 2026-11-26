package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	entitlementdomain "opshub/internal/modules/entitlement/domain"
	"opshub/internal/modules/sysupgrade/domain"
	"opshub/internal/modules/sysupgrade/infra"
	platformdb "opshub/internal/platform/db"
	"opshub/internal/platform/extension"
)

const ResetHaltedConfirmPhrase = "I-RECOVERED-MANUALLY"

type stagedUpload struct {
	StagedID         string
	Source           string
	ArchivePath      string
	StagedBinaryPath string
	StagedAgentsDir  string
	RawManifest      []byte
	RawSignature     []byte
	Manifest         *domain.Manifest
	CreatedAt        time.Time
}

// ServiceConfig configures the control-plane sysupgrade application Service.
type ServiceConfig struct {
	DataDir                     string
	AgentsDir                   string
	BinaryPath                  string
	NodeID                      string
	DBDriver                    string
	DBDSN                       string
	DB                          *platformdb.DB
	CurrentVersion              string
	CurrentCommit               string
	CurrentEdition              string
	CurrentOS                   string
	CurrentArch                 string
	LicensePublicKeyFingerprint string
	ReleasePublicKey            ed25519.PublicKey
	DefaultManifestURL          string
	Policy                      extension.UpgradePolicyProvider
	ClusterCoord                extension.ClusterUpgradeCoordinator
	Barrier                     *MaintenanceBarrier
	CheckUpdatesEnabledFn       func(ctx context.Context) bool
	RecordAuditFn               func(ctx context.Context, actor, action, target string, meta map[string]any)
	ProbeBinary                 BinaryProber
	PGTools                     infra.PGToolRunner
	DiskSpaceFn                 func(path string) (uint64, error)
	PGServerMajorFn             func(ctx context.Context, dsn string) (int, error)
	LaunchSupervisorFn          func(ctx context.Context, prevBinaryPath, upgradeID, dataDir, logPath string) error
	ReleaseClient               *infra.ReleaseClient
	Logger                      *slog.Logger
}

// Service orchestrates check/preflight/upload/start/status/history/reset-halted.
type Service struct {
	cfg   ServiceConfig
	store *infra.StateStore

	mu            sync.Mutex
	inProgress    bool
	latestRelease *domain.ReleaseCheckResult
	staged        map[string]*stagedUpload
}

// NewService constructs a sysupgrade Service.
func NewService(cfg ServiceConfig) *Service {
	if cfg.CurrentOS == "" {
		cfg.CurrentOS = runtime.GOOS
	}
	if cfg.CurrentArch == "" {
		cfg.CurrentArch = runtime.GOARCH
	}
	if cfg.BinaryPath == "" {
		if exe, err := os.Executable(); err == nil {
			cfg.BinaryPath = exe
		}
	}
	if cfg.LicensePublicKeyFingerprint == "" {
		sum := sha256.Sum256(entitlementdomain.DefaultLicensePublicKey())
		cfg.LicensePublicKeyFingerprint = hex.EncodeToString(sum[:])
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	// [PM-V21-05] Always synchronize DBDriver with the live PlatformDB dialect when available
	// so a SQLite instance can never misreport db_driver="postgres".
	if cfg.DB != nil {
		if d := strings.TrimSpace(string(cfg.DB.Dialect())); d != "" {
			cfg.DBDriver = d
		}
	}
	return &Service{
		cfg:    cfg,
		store:  infra.NewStateStore(cfg.DataDir),
		staged: make(map[string]*stagedUpload),
	}
}

func (s *Service) effectiveDBDriver() string {
	if s.cfg.DB != nil {
		if d := strings.TrimSpace(string(s.cfg.DB.Dialect())); d != "" {
			return d
		}
	}
	switch strings.ToLower(strings.TrimSpace(s.cfg.DBDriver)) {
	case "postgres", "postgresql", "pg", "pgx":
		return "postgres"
	default:
		return "sqlite"
	}
}

func (s *Service) effectiveReleasePubKey() ed25519.PublicKey {
	if len(s.cfg.ReleasePublicKey) == ed25519.PublicKeySize {
		return s.cfg.ReleasePublicKey
	}
	if s.cfg.Policy != nil {
		if k := s.cfg.Policy.ReleasePublicKey(); len(k) == ed25519.PublicKeySize {
			return ed25519.PublicKey(k)
		}
	}
	return DefaultCEReleasePublicKey()
}

func (s *Service) effectiveSourceConfig(ctx context.Context, overrideURL string) extension.UpgradeSourceConfig {
	var src extension.UpgradeSourceConfig
	if s.cfg.Policy != nil {
		src = s.cfg.Policy.SourceConfig(ctx)
	}
	if strings.TrimSpace(overrideURL) != "" {
		src.ManifestURL = strings.TrimSpace(overrideURL)
	}
	if strings.TrimSpace(src.ManifestURL) == "" {
		if strings.TrimSpace(s.cfg.DefaultManifestURL) != "" {
			src.ManifestURL = strings.TrimSpace(s.cfg.DefaultManifestURL)
		} else if envURL := strings.TrimSpace(os.Getenv("OPSHUB_UPDATE_MANIFEST_URL")); envURL != "" {
			src.ManifestURL = envURL
		} else {
			src.ManifestURL = infra.DefaultCEReleaseManifestURL
		}
	}
	return src
}

func (s *Service) releaseClient(src extension.UpgradeSourceConfig) (*infra.ReleaseClient, error) {
	if s.cfg.ReleaseClient != nil {
		return s.cfg.ReleaseClient, nil
	}
	return infra.NewReleaseClient(src.TLSCACertPath)
}

func (s *Service) enforceLicensePubkeyMatch() bool {
	if s.cfg.Policy != nil {
		return s.cfg.Policy.EnforceLicensePubkeyMatch()
	}
	return strings.EqualFold(s.cfg.CurrentEdition, "ee")
}

func (s *Service) rotationPhrase() string {
	if s.cfg.Policy != nil {
		if p := strings.TrimSpace(s.cfg.Policy.RequirePubkeyRotationPhrase()); p != "" {
			return p
		}
	}
	return domain.PubkeyRotationConfirmPhrase
}

func (s *Service) checkUpdatesEnabled(ctx context.Context) bool {
	if s.cfg.CheckUpdatesEnabledFn != nil {
		return s.cfg.CheckUpdatesEnabledFn(ctx)
	}
	return true
}

func (s *Service) isHAMode() bool {
	return s.cfg.ClusterCoord != nil && s.cfg.ClusterCoord.IsHAMode()
}

func newShortID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s-%s", prefix, time.Now().UTC().Format("20060102150405"), hex.EncodeToString(b[:]))
}

// StartPeriodicCheckLoop periodically performs read-only update checks while
// check_updates_enabled is true. NEVER downloads or installs updates automatically.
func (s *Service) StartPeriodicCheckLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 12 * time.Hour
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !s.checkUpdatesEnabled(ctx) {
				continue
			}
			_, _ = s.Check(ctx, false, "")
		}
	}
}

// Status returns the live upgrade status, cached release check, and server fingerprint.
func (s *Service) Status(ctx context.Context) (*domain.StatusResponse, error) {
	st, err := s.store.LoadState()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	latest := s.latestRelease
	s.mu.Unlock()

	return &domain.StatusResponse{
		CurrentVersion:              s.cfg.CurrentVersion,
		CurrentCommit:               s.cfg.CurrentCommit,
		Edition:                     s.cfg.CurrentEdition,
		OS:                          s.cfg.CurrentOS,
		Arch:                        s.cfg.CurrentArch,
		DBDriver:                    s.effectiveDBDriver(),
		LicensePublicKeyFingerprint: s.cfg.LicensePublicKeyFingerprint,
		CheckUpdatesEnabled:         s.checkUpdatesEnabled(ctx),
		IsHAMode:                    s.isHAMode(),
		MaintenanceMode:             s.cfg.Barrier != nil && s.cfg.Barrier.Active(),
		HasUpdate:                   latest != nil && latest.UpdateAvailable,
		State:                       st,
		LatestRelease:               latest,
	}, nil
}

// History returns archived upgrade/rollback history records.
func (s *Service) History(_ context.Context) ([]domain.HistoryEntry, error) {
	return s.store.LoadHistory()
}

// Check queries the configured update source for manifest.json + manifest.json.sig,
// verifies Ed25519 signature + edition + semver, and caches the result.
// When manual == false and check_updates_enabled is false, performs ZERO network calls.
func (s *Service) Check(ctx context.Context, manual bool, customManifestURL string) (*domain.ReleaseCheckResult, error) {
	if !manual && !s.checkUpdatesEnabled(ctx) {
		return &domain.ReleaseCheckResult{
			CheckedAt:      time.Now().UTC().Format(time.RFC3339),
			CurrentVersion: s.cfg.CurrentVersion,
		}, nil
	}

	src := s.effectiveSourceConfig(ctx, customManifestURL)
	client, err := s.releaseClient(src)
	if err != nil {
		return nil, err
	}
	rawManifest, rawSig, err := client.FetchManifestAndSig(ctx, src)
	if err != nil {
		res := &domain.ReleaseCheckResult{
			CheckedAt:      time.Now().UTC().Format(time.RFC3339),
			CurrentVersion: s.cfg.CurrentVersion,
			Error:          err.Error(),
		}
		s.mu.Lock()
		s.latestRelease = res
		s.mu.Unlock()
		return res, err
	}

	manifest, verRes, verr := VerifyFiveGates(ctx, VerifyOptions{
		CurrentVersion:            s.cfg.CurrentVersion,
		CurrentEdition:            s.cfg.CurrentEdition,
		CurrentOS:                 s.cfg.CurrentOS,
		CurrentArch:               s.cfg.CurrentArch,
		CurrentLicensePubkeyFP:    s.cfg.LicensePublicKeyFingerprint,
		EnforceLicensePubkeyMatch: false, // binary not downloaded during check
		ReleasePublicKey:          s.effectiveReleasePubKey(),
		RawManifest:               rawManifest,
		RawSignature:              rawSig,
	})

	updateAvail := false
	if verr == nil && manifest != nil {
		updateAvail = true
	} else if errors.Is(verr, domain.ErrVersionNotNewer) {
		// Same/older version is not an error for check; just no update available.
		verr = nil
		updateAvail = false
	}

	res := &domain.ReleaseCheckResult{
		CheckedAt:         time.Now().UTC().Format(time.RFC3339),
		UpdateAvailable:   updateAvail,
		CurrentVersion:    s.cfg.CurrentVersion,
		SignatureVerified: len(verRes.Checks) > 0 && verRes.Checks[0].Passed,
	}
	if manifest != nil {
		res.LatestVersion = manifest.Version
		res.RequiresDBMigration = manifest.RequiresDBMigration
		res.ChangelogZH = manifest.ChangelogZH
		res.ChangelogEN = manifest.ChangelogEN
		res.Manifest = manifest
	}
	if verr != nil {
		res.Error = verr.Error()
	}

	s.mu.Lock()
	s.latestRelease = res
	s.mu.Unlock()
	return res, verr
}

// UploadOffline accepts an uploaded release .tar.gz + manifest.json + manifest.json.sig,
// stages & extracts it, runs the full 5-gate verification + Pre-Flight checks (without
// touching live runtime), and returns a staged_id ready for Start.
func (s *Service) UploadOffline(ctx context.Context, archive io.Reader, rawManifest, rawSig []byte, allowPubkeyRotation bool, confirmPhrase string) (*domain.UploadResult, error) {
	stagedID := newShortID("stage")
	stageDir := filepath.Join(s.store.UpgradesDir(), stagedID)
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return nil, err
	}
	keepStage := false
	defer func() {
		if !keepStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	archivePath := filepath.Join(stageDir, "release.tar.gz")
	af, err := os.OpenFile(archivePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	n, err := io.Copy(af, io.LimitReader(archive, infra.MaxArchiveBytes+1))
	if err != nil {
		_ = af.Close()
		return nil, fmt.Errorf("write uploaded archive: %w", err)
	}
	if err := af.Close(); err != nil {
		return nil, err
	}
	if n > infra.MaxArchiveBytes {
		return nil, fmt.Errorf("uploaded archive exceeds maximum allowed size (%d bytes)", infra.MaxArchiveBytes)
	}

	extracted, err := infra.ExtractReleaseTarGz(archivePath, filepath.Join(stageDir, "extracted"))
	if err != nil {
		return nil, err
	}
	if len(rawManifest) == 0 {
		rawManifest = extracted.ManifestBytes
	}
	if len(rawSig) == 0 {
		rawSig = extracted.SigBytes
	}

	manifest, verRes, verr := VerifyFiveGates(ctx, VerifyOptions{
		CurrentVersion:            s.cfg.CurrentVersion,
		CurrentEdition:            s.cfg.CurrentEdition,
		CurrentOS:                 s.cfg.CurrentOS,
		CurrentArch:               s.cfg.CurrentArch,
		CurrentLicensePubkeyFP:    s.cfg.LicensePublicKeyFingerprint,
		EnforceLicensePubkeyMatch: s.enforceLicensePubkeyMatch(),
		RotationPhrase:            s.rotationPhrase(),
		AllowPubkeyRotation:       allowPubkeyRotation,
		ConfirmRotationPhrase:     confirmPhrase,
		ReleasePublicKey:          s.effectiveReleasePubKey(),
		RawManifest:               rawManifest,
		RawSignature:              rawSig,
		ArchivePath:               archivePath,
		StagedBinaryPath:          extracted.ServerBinaryPath,
		ProbeBinary:               s.cfg.ProbeBinary,
	})

	preflight := s.runPreflight(ctx)
	res := &domain.UploadResult{
		StagedID:     stagedID,
		Manifest:     manifest,
		Verification: verRes,
		Preflight:    preflight,
	}

	// Keep staged directory if verification passed OR if the ONLY blocker is EE pubkey rotation confirmation
	// (so the admin can confirm ROTATE-KEY on /start without re-uploading 50MB).
	if verr == nil || errors.Is(verr, domain.ErrPubkeyMismatch) {
		keepStage = true
		s.mu.Lock()
		s.staged[stagedID] = &stagedUpload{
			StagedID:         stagedID,
			Source:           "offline",
			ArchivePath:      archivePath,
			StagedBinaryPath: extracted.ServerBinaryPath,
			StagedAgentsDir:  extracted.AgentsDir,
			RawManifest:      rawManifest,
			RawSignature:     rawSig,
			Manifest:         manifest,
			CreatedAt:        time.Now().UTC(),
		}
		s.mu.Unlock()
		_ = s.store.PruneStageDirs(2, 24*time.Hour, stagedID)
	}

	return res, verr
}

func (s *Service) runPreflight(ctx context.Context) domain.PreflightResult {
	return infra.RunPreflight(ctx, infra.PreflightOptions{
		DataDir:         s.cfg.DataDir,
		BinaryPath:      s.cfg.BinaryPath,
		DBDriver:        s.effectiveDBDriver(),
		DBDSN:           s.cfg.DBDSN,
		IsHAMode:        s.isHAMode(),
		DiskSpaceFn:     s.cfg.DiskSpaceFn,
		PGTools:         s.cfg.PGTools,
		PGServerMajorFn: s.cfg.PGServerMajorFn,
	})
}

func (s *Service) stageOnlineRelease(ctx context.Context, manifestURL string) (*stagedUpload, error) {
	src := s.effectiveSourceConfig(ctx, manifestURL)
	client, err := s.releaseClient(src)
	if err != nil {
		return nil, err
	}
	rawManifest, rawSig, err := client.FetchManifestAndSig(ctx, src)
	if err != nil {
		return nil, err
	}

	// Pre-verify signature, edition, and semver BEFORE downloading the large binary archive!
	manifest, _, err := VerifyFiveGates(ctx, VerifyOptions{
		CurrentVersion:            s.cfg.CurrentVersion,
		CurrentEdition:            s.cfg.CurrentEdition,
		CurrentOS:                 s.cfg.CurrentOS,
		CurrentArch:               s.cfg.CurrentArch,
		CurrentLicensePubkeyFP:    s.cfg.LicensePublicKeyFingerprint,
		EnforceLicensePubkeyMatch: false,
		ReleasePublicKey:          s.effectiveReleasePubKey(),
		RawManifest:               rawManifest,
		RawSignature:              rawSig,
	})
	if err != nil {
		return nil, err
	}
	art, ok := manifest.LookupArtifact(s.cfg.CurrentOS, s.cfg.CurrentArch)
	if !ok {
		return nil, domain.ErrArchMismatch
	}

	stagedID := newShortID("stage")
	stageDir := filepath.Join(s.store.UpgradesDir(), stagedID)
	archivePath := filepath.Join(stageDir, "release.tar.gz")
	if _, _, err := client.DownloadArtifactToFile(ctx, art.URL, src.Headers, archivePath); err != nil {
		_ = os.RemoveAll(stageDir)
		return nil, err
	}
	extracted, err := infra.ExtractReleaseTarGz(archivePath, filepath.Join(stageDir, "extracted"))
	if err != nil {
		_ = os.RemoveAll(stageDir)
		return nil, err
	}

	st := &stagedUpload{
		StagedID:         stagedID,
		Source:           "online",
		ArchivePath:      archivePath,
		StagedBinaryPath: extracted.ServerBinaryPath,
		StagedAgentsDir:  extracted.AgentsDir,
		RawManifest:      rawManifest,
		RawSignature:     rawSig,
		Manifest:         manifest,
		CreatedAt:        time.Now().UTC(),
	}
	s.mu.Lock()
	s.staged[stagedID] = st
	s.mu.Unlock()
	_ = s.store.PruneStageDirs(2, 24*time.Hour, stagedID)
	return st, nil
}

// Preflight runs 5-gate verification + Pre-Flight checks for either a previously
// uploaded staged_id or an online manifest URL without modifying live state.
func (s *Service) Preflight(ctx context.Context, req domain.PreflightRequest) (*domain.PreflightCombinedResponse, error) {
	var st *stagedUpload
	if strings.TrimSpace(req.StagedID) != "" {
		s.mu.Lock()
		st = s.staged[strings.TrimSpace(req.StagedID)]
		s.mu.Unlock()
		if st == nil {
			return nil, fmt.Errorf("staged upgrade %q not found", req.StagedID)
		}
	} else {
		var err error
		st, err = s.stageOnlineRelease(ctx, req.ManifestURL)
		if err != nil {
			return nil, err
		}
	}

	manifest, verRes, verr := VerifyFiveGates(ctx, VerifyOptions{
		CurrentVersion:            s.cfg.CurrentVersion,
		CurrentEdition:            s.cfg.CurrentEdition,
		CurrentOS:                 s.cfg.CurrentOS,
		CurrentArch:               s.cfg.CurrentArch,
		CurrentLicensePubkeyFP:    s.cfg.LicensePublicKeyFingerprint,
		EnforceLicensePubkeyMatch: s.enforceLicensePubkeyMatch(),
		RotationPhrase:            s.rotationPhrase(),
		AllowPubkeyRotation:       req.AllowPubkeyRotation,
		ConfirmRotationPhrase:     req.ConfirmRotationPhrase,
		ReleasePublicKey:          s.effectiveReleasePubKey(),
		RawManifest:               st.RawManifest,
		RawSignature:              st.RawSignature,
		ArchivePath:               st.ArchivePath,
		StagedBinaryPath:          st.StagedBinaryPath,
		ProbeBinary:               s.cfg.ProbeBinary,
	})
	preflight := s.runPreflight(ctx)

	return &domain.PreflightCombinedResponse{
		Ready:        verr == nil && preflight.Passed,
		StagedID:     st.StagedID,
		Manifest:     manifest,
		Verification: verRes,
		Preflight:    preflight,
	}, verr
}

// Start executes DOWNLOADING_AND_VERIFYING -> QUIESCING_AND_BACKING_UP -> launches
// the detached `opshub-server.prev upgrade-supervisor` to complete swap/migrate/probe/rollback.
func (s *Service) Start(ctx context.Context, req domain.StartRequest, actor string) (*domain.UpgradeState, error) {
	// [P1-2] Fail-closed on corrupt/unreadable upgrade-state.json BEFORE touching inProgress.
	curState, err := s.store.LoadState()
	if err != nil {
		return nil, fmt.Errorf("read upgrade state (fail-closed): %w", err)
	}
	if curState != nil && curState.State == domain.StateRollbackFailedHalted {
		return nil, domain.ErrHaltedStateBlocked
	}

	s.mu.Lock()
	// [P1-2] Reconcile inProgress against on-disk terminal states so an old process
	// that survived a supervisor rollback is never permanently locked at 409.
	if s.inProgress && curState != nil {
		switch curState.State {
		case domain.StateIdle, domain.StateCommitted, domain.StateRolledBack, domain.StateRollbackFailedHalted:
			s.inProgress = false
		}
	}
	if s.inProgress {
		s.mu.Unlock()
		return nil, domain.ErrUpgradeInProgress
	}
	s.inProgress = true
	s.mu.Unlock()

	releaseInProgress := true
	defer func() {
		if releaseInProgress {
			s.mu.Lock()
			s.inProgress = false
			s.mu.Unlock()
		}
	}()

	// Resolve staged upload (either offline staged_id or online download).
	var staged *stagedUpload
	if strings.TrimSpace(req.StagedID) != "" {
		s.mu.Lock()
		staged = s.staged[strings.TrimSpace(req.StagedID)]
		s.mu.Unlock()
		if staged == nil {
			return nil, fmt.Errorf("staged upgrade %q not found", req.StagedID)
		}
	} else {
		staged, err = s.stageOnlineRelease(ctx, req.ManifestURL)
		if err != nil {
			return nil, err
		}
	}

	// Gate 1..5 verification (including EE license pubkey lock!).
	manifest, verRes, verr := VerifyFiveGates(ctx, VerifyOptions{
		CurrentVersion:            s.cfg.CurrentVersion,
		CurrentEdition:            s.cfg.CurrentEdition,
		CurrentOS:                 s.cfg.CurrentOS,
		CurrentArch:               s.cfg.CurrentArch,
		CurrentLicensePubkeyFP:    s.cfg.LicensePublicKeyFingerprint,
		EnforceLicensePubkeyMatch: s.enforceLicensePubkeyMatch(),
		RotationPhrase:            s.rotationPhrase(),
		AllowPubkeyRotation:       req.AllowPubkeyRotation,
		ConfirmRotationPhrase:     req.ConfirmRotationPhrase,
		ReleasePublicKey:          s.effectiveReleasePubKey(),
		RawManifest:               staged.RawManifest,
		RawSignature:              staged.RawSignature,
		ArchivePath:               staged.ArchivePath,
		StagedBinaryPath:          staged.StagedBinaryPath,
		ProbeBinary:               s.cfg.ProbeBinary,
	})
	if verr != nil {
		return nil, verr
	}

	// Pre-Flight check.
	preflight := s.runPreflight(ctx)
	if !preflight.Passed {
		return nil, fmt.Errorf("%w: pre-flight checks failed", domain.ErrPreflightFailed)
	}

	upgradeID := newShortID("upg")
	nowStr := time.Now().UTC().Format(time.RFC3339)
	upgState := &domain.UpgradeState{
		UpgradeID:        upgradeID,
		State:            domain.StateQuiescingBackingUp,
		FromVersion:      s.cfg.CurrentVersion,
		TargetVersion:    manifest.Version,
		Edition:          s.cfg.CurrentEdition,
		Source:           staged.Source,
		StartedAt:        nowStr,
		BackupDir:        s.store.UpgradeDir(upgradeID),
		StageDir:         filepath.Dir(staged.ArchivePath),
		OwnerNode:        s.cfg.NodeID,
		StagedBinaryPath: staged.StagedBinaryPath,
		StagedAgentsDir:  staged.StagedAgentsDir,
		TargetBinaryPath: s.cfg.BinaryPath,
		DBDriver:         s.effectiveDBDriver(),
		Steps: []domain.UpgradeStep{
			{
				Phase:      domain.StateDownloadingVerifying,
				Status:     "succeeded",
				StartedAt:  nowStr,
				FinishedAt: nowStr,
				Message:    fmt.Sprintf("all 5 verification gates passed for %s", manifest.Version),
			},
			{
				Phase:     domain.StateQuiescingBackingUp,
				Status:    "running",
				StartedAt: nowStr,
				Message:   "engaging 4-layer write barrier and creating consistent snapshot",
			},
		},
	}

	if verRes.PubkeyRotationRequired && req.AllowPubkeyRotation && s.cfg.RecordAuditFn != nil {
		s.cfg.RecordAuditFn(ctx, actor, "system.upgrade.pubkey_rotation", manifest.Version, map[string]any{
			"current_fingerprint": verRes.CurrentLicensePubkeyFP,
			"staged_fingerprint":  verRes.StagedLicensePubkeyFP,
		})
	}

	// Engage 4-layer MaintenanceBarrier (30s timeout; auto-revokes on error).
	if s.cfg.Barrier != nil {
		if _, berr := s.cfg.Barrier.Acquire(ctx, upgradeID, manifest.Version); berr != nil {
			return nil, berr
		}
	}

	releaseBarrierAndCluster := func() {
		if s.cfg.Barrier != nil {
			_ = s.cfg.Barrier.Release(context.Background(), upgradeID)
		}
		if s.cfg.ClusterCoord != nil && s.cfg.ClusterCoord.IsHAMode() && !s.cfg.Barrier.hasCluster() {
			_ = s.cfg.ClusterCoord.ReleaseClusterUpgrade(context.Background(), upgradeID)
		}
	}

	// Create consistent snapshot under barrier.
	snapManifest, serr := infra.CreateSnapshot(ctx, s.store, infra.SnapshotOptions{
		UpgradeID:     upgradeID,
		FromVersion:   s.cfg.CurrentVersion,
		TargetVersion: manifest.Version,
		DataDir:       s.cfg.DataDir,
		BinaryPath:    s.cfg.BinaryPath,
		AgentsDir:     s.cfg.AgentsDir,
		DBDriver:      s.effectiveDBDriver(),
		DBDSN:         s.cfg.DBDSN,
		DB:            s.cfg.DB,
		PGTools:       s.cfg.PGTools,
	})
	if serr != nil {
		releaseBarrierAndCluster()
		return nil, fmt.Errorf("create consistent pre-upgrade snapshot: %w", serr)
	}

	upgState.DBSchemaVersionBefore = snapManifest.SchemaVersion
	upgState.EEMigrationsBefore = snapManifest.EEMigrations
	upgState.Steps[1].Status = "succeeded"
	upgState.Steps[1].FinishedAt = time.Now().UTC().Format(time.RFC3339)
	upgState.Steps[1].Message = "write barrier active and consistent snapshot verified"

	if err := s.store.SaveState(upgState); err != nil {
		releaseBarrierAndCluster()
		return nil, err
	}

	if s.cfg.RecordAuditFn != nil {
		s.cfg.RecordAuditFn(ctx, actor, "system.upgrade.start", manifest.Version, map[string]any{
			"upgrade_id":   upgradeID,
			"from_version": s.cfg.CurrentVersion,
			"source":       staged.Source,
			"db_driver":    s.effectiveDBDriver(),
		})
	}

	// Launch detached supervisor from the verified backup binary opshub-server.prev!
	logPath := filepath.Join(upgState.BackupDir, "supervisor.log")
	launchFn := s.cfg.LaunchSupervisorFn
	if launchFn == nil {
		launchFn = func(_ context.Context, prevBin, id, dataDir, lp string) error {
			return LaunchDetachedSupervisor(prevBin, id, dataDir, lp)
		}
	}
	if err := launchFn(ctx, snapManifest.ServerBackupPath, upgradeID, s.cfg.DataDir, logPath); err != nil {
		releaseBarrierAndCluster()
		upgState.State = domain.StateIdle
		upgState.ErrorCode = "SUPERVISOR_LAUNCH_FAILED"
		upgState.Error = err.Error()
		_ = s.store.SaveState(upgState)
		return nil, fmt.Errorf("launch upgrade-supervisor: %w", err)
	}

	releaseInProgress = false
	return upgState, nil
}

// ResetHalted clears ROLLBACK_FAILED_HALTED after an operator confirms manual
// recovery, keeping backup archives and history intact and recording a high-risk audit.
func (s *Service) ResetHalted(ctx context.Context, req domain.ResetHaltedRequest, actor string) (*domain.UpgradeState, error) {
	if strings.TrimSpace(req.ConfirmPhrase) != ResetHaltedConfirmPhrase {
		return nil, fmt.Errorf("confirm_phrase must equal %q", ResetHaltedConfirmPhrase)
	}
	st, err := s.store.LoadState()
	if err != nil {
		return nil, err
	}
	if st.State != domain.StateRollbackFailedHalted {
		return nil, fmt.Errorf("current state is %s (expected %s)", st.State, domain.StateRollbackFailedHalted)
	}
	prevID := st.UpgradeID
	resetState := &domain.UpgradeState{
		UpgradeID: prevID,
		State:     domain.StateIdle,
		Logs:      append(st.Logs, fmt.Sprintf("[%s] ROLLBACK_FAILED_HALTED cleared manually by %s (%s)", time.Now().UTC().Format(time.RFC3339), actor, strings.TrimSpace(req.Note))),
	}
	if err := s.store.SaveState(resetState); err != nil {
		return nil, err
	}
	if s.cfg.RecordAuditFn != nil {
		s.cfg.RecordAuditFn(ctx, actor, "system.upgrade.reset_halted", prevID, map[string]any{
			"note": strings.TrimSpace(req.Note),
		})
	}
	return resetState, nil
}

var _ = json.Marshal
