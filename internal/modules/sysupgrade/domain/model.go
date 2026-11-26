// Package domain defines the domain contracts, state machine, manifest schema,
// semver comparison, and typed errors for OpsHub's control-plane upgrade engine.
package domain

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Control-plane upgrade state machine states (frozen 1:1 with CTO RFC & PRD v1.1).
const (
	StateIdle                  = "IDLE"
	StateDownloadingVerifying  = "DOWNLOADING_AND_VERIFYING"
	StateQuiescingBackingUp    = "QUIESCING_AND_BACKING_UP"
	StateSwappingMigrating     = "SWAPPING_AND_MIGRATING"
	StateStartingProbing       = "STARTING_AND_PROBING"
	StateCommitted             = "COMMITTED"
	StateRollingBack           = "ROLLING_BACK"
	StateRolledBack            = "ROLLED_BACK"
	StateRollbackFailedHalted  = "ROLLBACK_FAILED_HALTED"
)

// PubkeyRotationConfirmPhrase is the mandatory phrase required when an EE
// administrator explicitly authorizes replacing the built-in Ed25519 License public key.
const PubkeyRotationConfirmPhrase = "ROTATE-KEY"

var (
	ErrSignatureInvalid    = errors.New("sysupgrade: manifest ed25519 signature invalid")
	ErrEditionMismatch     = errors.New("sysupgrade: target edition does not match active server")
	ErrArchMismatch        = errors.New("sysupgrade: target os/arch artifact unavailable or mismatched")
	ErrChecksumMismatch    = errors.New("sysupgrade: sha256 checksum mismatch")
	ErrBinaryProbeMismatch = errors.New("sysupgrade: staged binary version --json mismatch")
	ErrPubkeyMismatch      = errors.New("sysupgrade: license public key fingerprint mismatch")
	ErrVersionNotNewer     = errors.New("sysupgrade: target version is not newer than current version")
	ErrMinVersionNotMet    = errors.New("sysupgrade: current version is below manifest min_from_version")
	ErrPreflightFailed     = errors.New("sysupgrade: pre-flight check failed")
	ErrUpgradeInProgress   = errors.New("sysupgrade: another upgrade is already in progress")
	ErrHaltedStateBlocked  = errors.New("sysupgrade: previous rollback failed; manual recovery required")
)

// PubkeyMismatchError carries current & staged Ed25519 license public key fingerprints.
type PubkeyMismatchError struct {
	CurrentFingerprint string
	StagedFingerprint  string
}

func (e *PubkeyMismatchError) Error() string {
	return fmt.Sprintf("target binary license_public_key_fingerprint (%s) differs from active server (%s); confirm explicit key rotation to proceed",
		e.StagedFingerprint, e.CurrentFingerprint)
}

func (e *PubkeyMismatchError) Unwrap() error { return ErrPubkeyMismatch }

// ArtifactSpec describes a single OS/Arch release archive inside manifest.json.
type ArtifactSpec struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest is the signed release descriptor verified against manifest.json.sig.
type Manifest struct {
	SchemaVersion       int                     `json:"schema_version"`
	Version             string                  `json:"version"`
	Edition             string                  `json:"edition"` // "ce" | "ee"
	Commit              string                  `json:"commit,omitempty"`
	MinFromVersion      string                  `json:"min_from_version,omitempty"`
	RequiresDBMigration bool                    `json:"requires_db_migration"`
	SchemaVersionTarget int                     `json:"schema_version_target,omitempty"`
	ChangelogZH         string                  `json:"changelog_zh,omitempty"`
	ChangelogEN         string                  `json:"changelog_en,omitempty"`
	PublishedAt         string                  `json:"published_at,omitempty"`
	Artifacts           map[string]ArtifactSpec `json:"artifacts"` // key: "<os>/<arch>" e.g. "linux/amd64"
}

// LookupArtifact returns the ArtifactSpec for the given os/arch pair.
func (m *Manifest) LookupArtifact(goos, goarch string) (ArtifactSpec, bool) {
	if m == nil || len(m.Artifacts) == 0 {
		return ArtifactSpec{}, false
	}
	key := strings.ToLower(strings.TrimSpace(goos)) + "/" + strings.ToLower(strings.TrimSpace(goarch))
	if spec, ok := m.Artifacts[key]; ok {
		return spec, true
	}
	for _, spec := range m.Artifacts {
		if strings.EqualFold(spec.OS, goos) && strings.EqualFold(spec.Arch, goarch) {
			return spec, true
		}
	}
	return ArtifactSpec{}, false
}

// BinaryVersionProbe mirrors `opshub-server version --json`.
type BinaryVersionProbe struct {
	Version                     string `json:"version"`
	Commit                      string `json:"commit"`
	Edition                     string `json:"edition"`
	OS                          string `json:"os"`
	Arch                        string `json:"arch"`
	LicensePublicKeyFingerprint string `json:"license_public_key_fingerprint"`
}

// VerificationCheck records a single gate outcome in the 5-gate verification pipeline.
type VerificationCheck struct {
	Gate    string `json:"gate"`
	Passed  bool   `json:"passed"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

// VerificationResult aggregates all 5 verification gates.
type VerificationResult struct {
	Passed                      bool                `json:"passed"`
	TargetVersion               string              `json:"target_version,omitempty"`
	TargetEdition               string              `json:"target_edition,omitempty"`
	TargetCommit                string              `json:"target_commit,omitempty"`
	ArtifactSHA256              string              `json:"artifact_sha256,omitempty"`
	BinarySHA256                string              `json:"binary_sha256,omitempty"`
	CurrentLicensePubkeyFP      string              `json:"current_license_pubkey_fingerprint,omitempty"`
	StagedLicensePubkeyFP       string              `json:"staged_license_pubkey_fingerprint,omitempty"`
	PubkeyRotationRequired      bool                `json:"pubkey_rotation_required,omitempty"`
	RequiresDBMigration         bool                `json:"requires_db_migration"`
	SchemaVersionTarget         int                 `json:"schema_version_target,omitempty"`
	Checks                      []VerificationCheck `json:"checks"`
}

// PreflightCheck records a single pre-flight requirement check.
type PreflightCheck struct {
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Message string `json:"message"`
}

// PreflightResult summarizes all pre-flight checks before entering the write barrier.
type PreflightResult struct {
	Passed             bool             `json:"passed"`
	AvailableDiskBytes uint64           `json:"available_disk_bytes"`
	RequiredDiskBytes  uint64           `json:"required_disk_bytes"`
	DBDriver           string           `json:"db_driver"`
	IsHAMode           bool             `json:"is_ha_mode"`
	HAWarning          string           `json:"ha_warning,omitempty"`
	Checks             []PreflightCheck `json:"checks"`
}

// UpgradeStep captures one timestamped phase in the upgrade progress timeline.
type UpgradeStep struct {
	Phase      string `json:"phase"`
	Status     string `json:"status"` // pending | running | succeeded | failed | rolled_back
	StartedAt  string `json:"started_at,omitempty"`
	FinishedAt string `json:"finished_at,omitempty"`
	Message    string `json:"message,omitempty"`
}

// UpgradeState is the atomic on-disk state stored in <dataDir>/upgrade-state.json (mode 0600).
// Its top-level fields remain 100% compatible with internal/platform/config/upgrade_guard.go.
type UpgradeState struct {
	UpgradeID              string            `json:"upgrade_id"`
	State                  string            `json:"state"`
	FromVersion            string            `json:"from_version,omitempty"`
	TargetVersion          string            `json:"target_version,omitempty"`
	Edition                string            `json:"edition,omitempty"`
	Source                 string            `json:"source,omitempty"` // online | offline
	StartedAt              string            `json:"started_at,omitempty"`
	UpdatedAt              string            `json:"updated_at,omitempty"`
	CompletedAt            string            `json:"completed_at,omitempty"`
	DurationMs             int64             `json:"duration_ms,omitempty"`
	BackupDir              string            `json:"backup_dir,omitempty"`
	StageDir               string            `json:"stage_dir,omitempty"`
	OwnerNode              string            `json:"owner_node,omitempty"`
	SupervisorPID          int               `json:"supervisor_pid,omitempty"`
	ProbeDeadline          string            `json:"probe_deadline,omitempty"`
	RollbackRestored       bool              `json:"rollback_restored,omitempty"`
	StagedBinaryPath       string            `json:"staged_binary_path,omitempty"`
	StagedAgentsDir        string            `json:"staged_agents_dir,omitempty"`
	TargetBinaryPath       string            `json:"target_binary_path,omitempty"`
	DBDriver               string            `json:"db_driver,omitempty"`
	DBSchemaVersionBefore  int               `json:"db_schema_version_before,omitempty"`
	DBSchemaVersionAfter   int               `json:"db_schema_version_after,omitempty"`
	EEMigrationsBefore     map[string]int    `json:"ee_migrations_before,omitempty"`
	ErrorCode              string            `json:"error_code,omitempty"`
	Error                  string            `json:"error,omitempty"`
	RollbackError          string            `json:"rollback_error,omitempty"`
	ManualRecoveryCommands []string          `json:"manual_recovery_commands,omitempty"`
	Steps                  []UpgradeStep     `json:"steps,omitempty"`
	Logs                   []string          `json:"logs,omitempty"`
}

// HistoryEntry is an archived summary of a completed, rolled-back, or halted upgrade.
type HistoryEntry struct {
	UpgradeID              string   `json:"upgrade_id"`
	State                  string   `json:"state"`
	FromVersion            string   `json:"from_version"`
	TargetVersion          string   `json:"target_version"`
	Edition                string   `json:"edition"`
	Source                 string   `json:"source"`
	DBDriver               string   `json:"db_driver"`
	StartedAt              string   `json:"started_at"`
	CompletedAt            string   `json:"completed_at"`
	DurationMs             int64    `json:"duration_ms"`
	ErrorCode              string   `json:"error_code,omitempty"`
	Error                  string   `json:"error,omitempty"`
	RollbackError          string   `json:"rollback_error,omitempty"`
	BackupDir              string   `json:"backup_dir,omitempty"`
	ManualRecoveryCommands []string `json:"manual_recovery_commands,omitempty"`
	Logs                   []string `json:"logs,omitempty"`
}

// ReleaseCheckResult caches the latest checked release metadata.
type ReleaseCheckResult struct {
	CheckedAt           string    `json:"checked_at"`
	UpdateAvailable     bool      `json:"update_available"`
	CurrentVersion      string    `json:"current_version"`
	LatestVersion       string    `json:"latest_version,omitempty"`
	SignatureVerified   bool      `json:"signature_verified"`
	RequiresDBMigration bool      `json:"requires_db_migration"`
	ChangelogZH         string    `json:"changelog_zh,omitempty"`
	ChangelogEN         string    `json:"changelog_en,omitempty"`
	Manifest            *Manifest `json:"manifest,omitempty"`
	Error               string    `json:"error,omitempty"`
}

// UploadResult is returned by POST /api/system/upgrade/upload.
type UploadResult struct {
	StagedID     string             `json:"staged_id"`
	Manifest     *Manifest          `json:"manifest"`
	Verification VerificationResult `json:"verification"`
	Preflight    PreflightResult    `json:"preflight"`
}

// PreflightRequest is accepted by POST /api/system/upgrade/preflight.
type PreflightRequest struct {
	Source                string `json:"source,omitempty"` // "online" | "offline"
	StagedID              string `json:"staged_id,omitempty"`
	ManifestURL           string `json:"manifest_url,omitempty"`
	AllowPubkeyRotation   bool   `json:"allow_pubkey_rotation,omitempty"`
	ConfirmRotationPhrase string `json:"confirm_rotation_phrase,omitempty"`
}

// PreflightCombinedResponse is returned by POST /api/system/upgrade/preflight.
type PreflightCombinedResponse struct {
	Ready        bool               `json:"ready"`
	StagedID     string             `json:"staged_id,omitempty"`
	Manifest     *Manifest          `json:"manifest,omitempty"`
	Verification VerificationResult `json:"verification"`
	Preflight    PreflightResult    `json:"preflight"`
}

// StartRequest is accepted by POST /api/system/upgrade/start.
type StartRequest struct {
	Source                string `json:"source,omitempty"` // "online" | "offline"
	StagedID              string `json:"staged_id,omitempty"`
	ManifestURL           string `json:"manifest_url,omitempty"`
	AllowPubkeyRotation   bool   `json:"allow_pubkey_rotation,omitempty"`
	ConfirmRotationPhrase string `json:"confirm_rotation_phrase,omitempty"`
}

// ResetHaltedRequest is accepted by POST /api/system/upgrade/reset-halted.
type ResetHaltedRequest struct {
	ConfirmPhrase string `json:"confirm_phrase"`
	Note          string `json:"note,omitempty"`
}

// StatusResponse is returned by GET /api/system/upgrade/status.
type StatusResponse struct {
	CurrentVersion              string              `json:"current_version"`
	CurrentCommit               string              `json:"current_commit"`
	Edition                     string              `json:"edition"`
	OS                          string              `json:"os"`
	Arch                        string              `json:"arch"`
	DBDriver                    string              `json:"db_driver"`
	LicensePublicKeyFingerprint string              `json:"license_public_key_fingerprint"`
	CheckUpdatesEnabled         bool                `json:"check_updates_enabled"`
	IsHAMode                    bool                `json:"is_ha_mode"`
	MaintenanceMode             bool                `json:"maintenance_mode"`
	HasUpdate                   bool                `json:"has_update"`
	State                       *UpgradeState       `json:"state"`
	LatestRelease               *ReleaseCheckResult `json:"latest_release,omitempty"`
}

// BackupArtifactEntry records one backed-up file and its SHA-256 digest.
type BackupArtifactEntry struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// BackupManifest is stored inside <dataDir>/upgrades/<upgrade_id>/backup-manifest.json.
type BackupManifest struct {
	UpgradeID          string                `json:"upgrade_id"`
	CreatedAt          string                `json:"created_at"`
	FromVersion        string                `json:"from_version"`
	TargetVersion      string                `json:"target_version"`
	DBDriver           string                `json:"db_driver"`
	DBBackupFile       string                `json:"db_backup_file"`
	DBBackupSHA256     string                `json:"db_backup_sha256"`
	SchemaVersion      int                   `json:"schema_version"`
	EEMigrations       map[string]int        `json:"ee_migrations,omitempty"`
	ServerBinaryPath   string                `json:"server_binary_path"`
	ServerBackupPath   string                `json:"server_backup_path"`
	ServerBackupSHA256 string                `json:"server_backup_sha256"`
	ConfigBackupPath   string                `json:"config_backup_path,omitempty"`
	ConfigBackupSHA256 string                `json:"config_backup_sha256,omitempty"`
	SecretBackupPath   string                `json:"secret_backup_path,omitempty"`
	SecretBackupSHA256 string                `json:"secret_backup_sha256,omitempty"`
	AgentsBackupDir    string                `json:"agents_backup_dir,omitempty"`
	Artifacts          []BackupArtifactEntry `json:"artifacts,omitempty"`
}

// SemVer parses and compares OpsHub semantic versions (e.g. "v2.0.0", "v2.1.0-ee", "2.1.0-rc.1").
type SemVer struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
}

// ParseSemVer parses a version string like "v2.1.0", "2.1.0-ee", or "v2.1.0-rc.1+build".
func ParseSemVer(raw string) (SemVer, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	pre := ""
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	// Strip edition suffix ("-ee" / "-ce") whether standalone (v2.1.0-ee) or trailing
	// after a pre-release tag (v2.1.0-rc.1-ee) so edition metadata never breaks SemVer 2.0 order.
	lowerPre := strings.ToLower(pre)
	switch {
	case lowerPre == "ee" || lowerPre == "ce":
		pre = ""
	case strings.HasSuffix(lowerPre, "-ee"):
		pre = pre[:len(pre)-3]
	case strings.HasSuffix(lowerPre, "-ce"):
		pre = pre[:len(pre)-3]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return SemVer{}, fmt.Errorf("invalid semver %q", raw)
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil || maj < 0 {
		return SemVer{}, fmt.Errorf("invalid semver major in %q", raw)
	}
	min, err := strconv.Atoi(parts[1])
	if err != nil || min < 0 {
		return SemVer{}, fmt.Errorf("invalid semver minor in %q", raw)
	}
	pat := 0
	if len(parts) == 3 {
		pat, err = strconv.Atoi(parts[2])
		if err != nil || pat < 0 {
			return SemVer{}, fmt.Errorf("invalid semver patch in %q", raw)
		}
	}
	return SemVer{Major: maj, Minor: min, Patch: pat, Prerelease: pre}, nil
}

// CompareSemVer returns -1 if a < b, 0 if a == b, +1 if a > b.
func CompareSemVer(a, b string) (int, error) {
	va, err := ParseSemVer(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseSemVer(b)
	if err != nil {
		return 0, err
	}
	if va.Major != vb.Major {
		if va.Major < vb.Major {
			return -1, nil
		}
		return 1, nil
	}
	if va.Minor != vb.Minor {
		if va.Minor < vb.Minor {
			return -1, nil
		}
		return 1, nil
	}
	if va.Patch != vb.Patch {
		if va.Patch < vb.Patch {
			return -1, nil
		}
		return 1, nil
	}
	if va.Prerelease == vb.Prerelease {
		return 0, nil
	}
	// Release > prerelease (e.g., 2.1.0 > 2.1.0-rc.1)
	if va.Prerelease == "" {
		return 1, nil
	}
	if vb.Prerelease == "" {
		return -1, nil
	}
	return compareSemVerPrerelease(va.Prerelease, vb.Prerelease), nil
}

// compareSemVerPrerelease implements SemVer 2.0 §11.4 dot-separated prerelease precedence:
// purely numeric identifiers compare numerically (rc.2 < rc.10), numeric < alphanumeric,
// and a larger set of identifiers has higher precedence when all preceding match.
func compareSemVerPrerelease(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	limit := len(pa)
	if len(pb) < limit {
		limit = len(pb)
	}
	for i := 0; i < limit; i++ {
		if pa[i] == pb[i] {
			continue
		}
		na, erra := strconv.Atoi(pa[i])
		nb, errb := strconv.Atoi(pb[i])
		aNum := erra == nil && isAllDigits(pa[i])
		bNum := errb == nil && isAllDigits(pb[i])
		switch {
		case aNum && bNum:
			if na < nb {
				return -1
			}
			return 1
		case aNum && !bNum:
			return -1
		case !aNum && bNum:
			return 1
		default:
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
