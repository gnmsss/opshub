package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// UpgradeStateFileName is the atomic persisted upgrade state file checked at
	// server startup (CTO RFC Section 4.2).
	UpgradeStateFileName = "upgrade-state.json"

	UpgradeStateIdle                = "IDLE"
	UpgradeStateDownloading         = "DOWNLOADING_AND_VERIFYING"
	UpgradeStateQuiescing           = "QUIESCING_AND_BACKING_UP"
	UpgradeStateSwapping            = "SWAPPING_AND_MIGRATING"
	UpgradeStateStarting            = "STARTING_AND_PROBING"
	UpgradeStateCommitted           = "COMMITTED"
	UpgradeStateRollingBack         = "ROLLING_BACK"
	UpgradeStateRolledBack          = "ROLLED_BACK"
	UpgradeStateRollbackFailedHalt  = "ROLLBACK_FAILED_HALTED"
)

// ErrUpgradeDirtyState indicates opshub-server must refuse a silent normal boot
// because an interrupted or failed upgrade/rollback state was detected on disk.
var ErrUpgradeDirtyState = errors.New("config: dirty upgrade state blocks normal startup")

// UpgradeState represents the persisted control-plane upgrade state machine
// written atomically to <dataDir>/upgrade-state.json.
type UpgradeState struct {
	UpgradeID        string `json:"upgrade_id"`
	State            string `json:"state"`
	FromVersion      string `json:"from_version,omitempty"`
	TargetVersion    string `json:"target_version,omitempty"`
	OwnerNode        string `json:"owner_node,omitempty"`
	SupervisorPID    int    `json:"supervisor_pid,omitempty"`
	ProbeDeadline    string `json:"probe_deadline,omitempty"`
	RollbackRestored bool   `json:"rollback_restored,omitempty"`
	BackupDir        string `json:"backup_dir,omitempty"`
	Error            string `json:"error,omitempty"`
	UpdatedAt        string `json:"updated_at,omitempty"`
}

// UpgradeStatePath returns <dataDir>/upgrade-state.json.
func UpgradeStatePath(dataDir string) string {
	return filepath.Join(dataDir, UpgradeStateFileName)
}

// LoadUpgradeState reads <dataDir>/upgrade-state.json. Returns (nil, nil) if absent.
func LoadUpgradeState(dataDir string) (*UpgradeState, error) {
	p := UpgradeStatePath(dataDir)
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", p, err)
	}
	var st UpgradeState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("%w: corrupt %s: %v", ErrUpgradeDirtyState, p, err)
	}
	return &st, nil
}

// CheckUpgradeStateGuard inspects <dataDir>/upgrade-state.json on server startup
// and blocks silent startup if the state is ROLLBACK_FAILED_HALTED,
// SWAPPING_AND_MIGRATING, or ROLLING_BACK (CTO RFC Section 4.2).
func CheckUpgradeStateGuard(dataDir string) error {
	st, err := LoadUpgradeState(dataDir)
	if err != nil {
		return err
	}
	if st == nil {
		return nil
	}
	switch strings.ToUpper(strings.TrimSpace(st.State)) {
	case "", UpgradeStateIdle, UpgradeStateDownloading, UpgradeStateQuiescing,
		UpgradeStateCommitted, UpgradeStateRolledBack:
		return nil
	case UpgradeStateStarting:
		// [R2-P2-3] Conservatively block malformed STARTING_AND_PROBING states lacking both deadline and PID.
		if strings.TrimSpace(st.ProbeDeadline) == "" && st.SupervisorPID <= 0 {
			return fmt.Errorf(
				"%w: interrupted upgrade detected in %s without probe_deadline or supervisor_pid (upgrade_id=%s backup_dir=%s) — restore backup or run manual recovery before restarting",
				ErrUpgradeDirtyState, st.State, st.UpgradeID, st.BackupDir,
			)
		}
		// Allow startup ONLY while an active upgrade-supervisor is probing this new
		// binary within probe_deadline; block silent startup after power loss / crash!
		if strings.TrimSpace(st.ProbeDeadline) != "" {
			if deadline, perr := time.Parse(time.RFC3339, strings.TrimSpace(st.ProbeDeadline)); perr == nil {
				if time.Now().UTC().After(deadline) {
					return fmt.Errorf(
						"%w: interrupted upgrade detected in %s past probe_deadline=%s (upgrade_id=%s backup_dir=%s) — restore backup or run manual recovery before restarting",
						ErrUpgradeDirtyState, st.State, st.ProbeDeadline, st.UpgradeID, st.BackupDir,
					)
				}
			}
		}
		if st.SupervisorPID > 0 && !isProcessAlive(st.SupervisorPID) {
			return fmt.Errorf(
				"%w: interrupted upgrade detected in %s with dead supervisor_pid=%d (upgrade_id=%s backup_dir=%s) — restore backup or run manual recovery before restarting",
				ErrUpgradeDirtyState, st.State, st.SupervisorPID, st.UpgradeID, st.BackupDir,
			)
		}
		return nil
	case UpgradeStateRollbackFailedHalt:
		return fmt.Errorf(
			"%w: state=%s upgrade_id=%s backup_dir=%s error=%q — manual recovery required from backup_dir before restarting opshub-server",
			ErrUpgradeDirtyState, st.State, st.UpgradeID, st.BackupDir, st.Error,
		)
	case UpgradeStateRollingBack:
		// [BUG-V21-05] Allow the restored previous binary to start ONLY after
		// upgrade-supervisor has completely restored & verified binary/config/DB
		// (rollback_restored=true) and is actively probing within probe_deadline.
		if !st.RollbackRestored {
			return fmt.Errorf(
				"%w: interrupted rollback before snapshot restoration completed (state=%s upgrade_id=%s backup_dir=%s error=%q) — restore backup or run manual recovery before starting",
				ErrUpgradeDirtyState, st.State, st.UpgradeID, st.BackupDir, st.Error,
			)
		}
		if st.SupervisorPID <= 0 || !isProcessAlive(st.SupervisorPID) {
			return fmt.Errorf(
				"%w: interrupted rollback detected in %s with dead or missing supervisor_pid=%d (upgrade_id=%s backup_dir=%s) — restore backup or run manual recovery before restarting",
				ErrUpgradeDirtyState, st.State, st.SupervisorPID, st.UpgradeID, st.BackupDir,
			)
		}
		deadlineStr := strings.TrimSpace(st.ProbeDeadline)
		if deadlineStr == "" {
			return fmt.Errorf(
				"%w: interrupted rollback detected in %s without probe_deadline (upgrade_id=%s backup_dir=%s) — restore backup or run manual recovery before restarting",
				ErrUpgradeDirtyState, st.State, st.UpgradeID, st.BackupDir,
			)
		}
		deadline, perr := time.Parse(time.RFC3339, deadlineStr)
		if perr != nil || time.Now().UTC().After(deadline) {
			return fmt.Errorf(
				"%w: interrupted rollback detected in %s past/invalid probe_deadline=%s (upgrade_id=%s backup_dir=%s) — restore backup or run manual recovery before restarting",
				ErrUpgradeDirtyState, st.State, st.ProbeDeadline, st.UpgradeID, st.BackupDir,
			)
		}
		return nil
	case UpgradeStateSwapping:
		return fmt.Errorf(
			"%w: interrupted upgrade detected (state=%s upgrade_id=%s backup_dir=%s error=%q) — run upgrade recovery or restore backup before starting",
			ErrUpgradeDirtyState, st.State, st.UpgradeID, st.BackupDir, st.Error,
		)
	default:
		return fmt.Errorf(
			"%w: unrecognized upgrade state %q (upgrade_id=%s backup_dir=%s)",
			ErrUpgradeDirtyState, st.State, st.UpgradeID, st.BackupDir,
		)
	}
}
