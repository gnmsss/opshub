// Package infra implements atomic state persistence, snapshot backup/restore
// (SQLite VACUUM INTO & PostgreSQL .pgpass pg_dump/pg_restore), disk preflight,
// and release manifest/artifact fetching for control-plane upgrades.
package infra

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"opshub/internal/modules/sysupgrade/domain"
	platformconfig "opshub/internal/platform/config"
)

const (
	UpgradesDirName     = "upgrades"
	HistoryFileName     = "history.json"
	BackupManifestName  = "backup-manifest.json"
	DefaultKeepSnapshots = 3
)

// StateStore manages atomic <dataDir>/upgrade-state.json and history persistence.
type StateStore struct {
	dataDir string
}

// NewStateStore constructs a StateStore rooted at dataDir.
func NewStateStore(dataDir string) *StateStore {
	return &StateStore{dataDir: dataDir}
}

func (s *StateStore) StatePath() string {
	return platformconfig.UpgradeStatePath(s.dataDir)
}

func (s *StateStore) UpgradesDir() string {
	return filepath.Join(s.dataDir, UpgradesDirName)
}

func (s *StateStore) UpgradeDir(upgradeID string) string {
	return filepath.Join(s.UpgradesDir(), upgradeID)
}

func (s *StateStore) HistoryPath() string {
	return filepath.Join(s.UpgradesDir(), HistoryFileName)
}

// WriteAtomicFile writes data atomically via .tmp + fsync + os.Rename + dir fsync with mode.
func WriteAtomicFile(target string, data []byte, mode os.FileMode) error {
	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	tmp := target + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		return err
	}
	ok = true
	_ = os.Chmod(target, mode)
	if d, derr := os.Open(parent); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// LoadState reads <dataDir>/upgrade-state.json. Returns an IDLE state if absent.
func (s *StateStore) LoadState() (*domain.UpgradeState, error) {
	raw, err := os.ReadFile(s.StatePath())
	if errors.Is(err, os.ErrNotExist) {
		return &domain.UpgradeState{State: domain.StateIdle}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read upgrade-state.json: %w", err)
	}
	var st domain.UpgradeState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse upgrade-state.json: %w", err)
	}
	if strings.TrimSpace(st.State) == "" {
		st.State = domain.StateIdle
	}
	return &st, nil
}

// SaveState atomically persists st to <dataDir>/upgrade-state.json with mode 0600.
func (s *StateStore) SaveState(st *domain.UpgradeState) error {
	if st == nil {
		return errors.New("nil upgrade state")
	}
	if err := os.MkdirAll(s.dataDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(s.dataDir, 0o700)
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomicFile(s.StatePath(), raw, 0o600)
}

// LoadHistory reads archived upgrade history entries (newest first).
func (s *StateStore) LoadHistory() ([]domain.HistoryEntry, error) {
	raw, err := os.ReadFile(s.HistoryPath())
	if errors.Is(err, os.ErrNotExist) {
		return []domain.HistoryEntry{}, nil
	}
	if err != nil {
		return nil, err
	}
	var entries []domain.HistoryEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// AppendHistory prepends an entry to <dataDir>/upgrades/history.json (capped at 50 entries).
func (s *StateStore) AppendHistory(entry domain.HistoryEntry) error {
	entries, err := s.LoadHistory()
	if err != nil {
		entries = []domain.HistoryEntry{}
	}
	updated := make([]domain.HistoryEntry, 0, len(entries)+1)
	updated = append(updated, entry)
	for _, existing := range entries {
		if existing.UpgradeID == entry.UpgradeID {
			continue
		}
		updated = append(updated, existing)
		if len(updated) >= 50 {
			break
		}
	}
	raw, err := json.MarshalIndent(updated, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomicFile(s.HistoryPath(), raw, 0o600)
}

// SaveBackupManifest atomically writes <upgradeDir>/backup-manifest.json (0600).
func (s *StateStore) SaveBackupManifest(upgradeID string, m *domain.BackupManifest) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomicFile(filepath.Join(s.UpgradeDir(upgradeID), BackupManifestName), raw, 0o600)
}

// LoadBackupManifest reads <upgradeDir>/backup-manifest.json.
func (s *StateStore) LoadBackupManifest(upgradeID string) (*domain.BackupManifest, error) {
	p := filepath.Join(s.UpgradeDir(upgradeID), BackupManifestName)
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var m domain.BackupManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// PruneOldSnapshots keeps the newest `keep` snapshot directories under
// <dataDir>/upgrades/ and removes older ones, NEVER touching protectedIDs
// (such as any ROLLBACK_FAILED_HALTED snapshot or staging directories).
func (s *StateStore) PruneOldSnapshots(keep int, protectedIDs map[string]bool) error {
	if keep <= 0 {
		keep = DefaultKeepSnapshots
	}
	entries, err := os.ReadDir(s.UpgradesDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	type dirItem struct {
		name    string
		modTime time.Time
	}
	var dirs []dirItem
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), "stage-") {
			continue
		}
		if protectedIDs != nil && protectedIDs[e.Name()] {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		dirs = append(dirs, dirItem{name: e.Name(), modTime: info.ModTime()})
	}
	sort.Slice(dirs, func(i, j int) bool {
		if !dirs[i].modTime.Equal(dirs[j].modTime) {
			return dirs[i].modTime.After(dirs[j].modTime)
		}
		return dirs[i].name > dirs[j].name
	})
	for i := keep; i < len(dirs); i++ {
		_ = os.RemoveAll(filepath.Join(s.UpgradesDir(), dirs[i].name))
	}
	return nil
}

// PruneStageDirs cleans expired or excess stage-* directories under <dataDir>/upgrades/
// while preserving keepID (if non-empty) so repeated preflights/uploads cannot exhaust disk.
func (s *StateStore) PruneStageDirs(keep int, maxAge time.Duration, keepID string) error {
	if keep < 0 {
		keep = 2
	}
	entries, err := os.ReadDir(s.UpgradesDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	now := time.Now()
	type stageItem struct {
		name    string
		modTime time.Time
	}
	var kept []stageItem
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "stage-") {
			continue
		}
		if keepID != "" && e.Name() == keepID {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		if maxAge > 0 && now.Sub(info.ModTime()) > maxAge {
			_ = os.RemoveAll(filepath.Join(s.UpgradesDir(), e.Name()))
			continue
		}
		kept = append(kept, stageItem{name: e.Name(), modTime: info.ModTime()})
	}
	sort.Slice(kept, func(i, j int) bool {
		if !kept[i].modTime.Equal(kept[j].modTime) {
			return kept[i].modTime.After(kept[j].modTime)
		}
		return kept[i].name > kept[j].name
	})
	for i := keep; i < len(kept); i++ {
		_ = os.RemoveAll(filepath.Join(s.UpgradesDir(), kept[i].name))
	}
	return nil
}
