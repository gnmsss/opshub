package backup

import (
	"context"
	"errors"
	"strings"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/database"
	"opshub/internal/server/store"
)

var (
	errMySQLRestoreRecordChanged  = errors.New("MySQL / MariaDB 备份记录已变更或不可用，未开始恢复")
	errMySQLRestoreSourceChanged  = errors.New("MySQL / MariaDB 实例配置已变更或不可用，未开始恢复")
	errMySQLRestoreStorageChanged = errors.New("MySQL / MariaDB 存储配置已变更或不可用，未开始恢复")
)

// Do not re-resolve controls or credentials from a newer configuration.
// These local snapshots can contain sealed credentials, and are never
// serialized or presented as evidence about the historical dump.
func (m *Manager) restoreMySQL(ctx context.Context, record store.BackupRecord,
	control func(string) (agentv1.AgentControlServiceClient, error),
	target func(*store.Storage) (Target, error),
) error {
	if record.Source.Database != "" && database.ValidName(record.Source.Database) != nil {
		return errMySQLRestoreRecordChanged
	}
	frozen, err := m.readMySQLRestorePlan(ctx, record)
	if err != nil {
		return err
	}
	recheck := func() error {
		current, err := m.readMySQLRestorePlan(ctx, record)
		if err != nil {
			return err
		}
		if !sameDatabaseBackupSource(current.instance, frozen.instance) {
			return errMySQLRestoreSourceChanged
		}
		if current.storage != frozen.storage {
			return errMySQLRestoreStorageChanged
		}
		return nil
	}

	ctrl, err := control(record.ServerID)
	if checkErr := recheck(); checkErr != nil {
		return checkErr
	}
	if err != nil {
		return err
	}
	pw, err := m.box.Decrypt(frozen.instance.Password)
	if err != nil {
		return errMySQLRestoreSourceChanged
	}
	c := database.Client{Inst: &frozen.instance, Password: pw, Ctrl: ctrl}
	script, err := c.RestoreScript()
	if err != nil {
		return err
	}
	db := record.Source.Database
	if db == "" {
		script = strings.Replace(script, ` "$OPSHUB_DB"`, "", 1)
	}
	// Build and fetch only from the initially selected storage using the
	// same control as the later command; cleanup the provided staging only.
	storage := frozen.storage
	t, err := target(&storage)
	if err != nil {
		return err
	}
	file, cleanup, err := t.Fetch(ctx, ctrl, record.Location)
	if err != nil {
		return err
	}
	defer cleanup()
	if err := verifyRemoteFileSHA256(ctx, ctrl, file, record.EffectiveSHA256()); err != nil {
		return err
	}
	env := append(c.ShellEnv(), "OPSHUB_DB="+db, "OPSHUB_FILE="+file)
	// This check rejects changes already visible here, not changes racing
	// after it. Reads and the remote command cannot be atomic; the command
	// still uses only frozen values and no file bytes are verified here.
	if err := recheck(); err != nil {
		return err
	}
	return runMySQLLegacyRestore(ctx, ctrl, script, env)
}

func (m *Manager) readMySQLRestorePlan(ctx context.Context, record store.BackupRecord) (frozenDatabasePlan, error) {
	instance, storage, err := m.store.ReadMySQLRestoreConfiguration(ctx, record)
	switch {
	case errors.Is(err, store.ErrMySQLRestoreRecord):
		return frozenDatabasePlan{}, errMySQLRestoreRecordChanged
	case errors.Is(err, store.ErrMySQLBackupStorage):
		return frozenDatabasePlan{}, errMySQLRestoreStorageChanged
	case err != nil:
		return frozenDatabasePlan{}, errMySQLRestoreSourceChanged
	default:
		return frozenDatabasePlan{instance: *instance, storage: *storage}, nil
	}
}
