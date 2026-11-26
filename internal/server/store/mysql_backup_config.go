package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	platformdb "opshub/internal/platform/db"
)

var (
	ErrMySQLBackupSource  = errors.New("mysql-family backup source not confirmed")
	ErrMySQLBackupStorage = errors.New("mysql-family backup storage not confirmed")
	ErrMySQLRestoreRecord = errors.New("mysql-family restore record not confirmed")
)

// ReadMySQLBackupConfiguration reads the legacy MySQL-family source and
// storage in the same SQLite snapshot. Its return values can contain sealed
// secrets; callers must not serialize them. Type mysql is a product category,
// not evidence that the actual server is MySQL rather than MariaDB.
func (s *Store) ReadMySQLBackupConfiguration(ctx context.Context, server string, instanceID, storageID int64) (*DBInstance, *Storage, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, ErrMySQLBackupSource
	}
	defer tx.Rollback()
	instance, dest, err := readMySQLConfiguration(ctx, tx, server, instanceID, storageID)
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, ErrMySQLBackupSource
	}
	return instance, dest, nil
}

// ReadMySQLRestoreConfiguration confirms the exact successful historical
// record selected by the caller and reads its current database/storage in
// the same snapshot. It cannot establish that either configuration matched
// at backup time or that the archive currently contains the original bytes.
func (s *Store) ReadMySQLRestoreConfiguration(ctx context.Context, expected BackupRecord) (*DBInstance, *Storage, error) {
	if expected.ID < 1 || expected.Kind != "mysql" || expected.Status != "success" {
		return nil, nil, ErrMySQLRestoreRecord
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, ErrMySQLRestoreRecord
	}
	defer tx.Rollback()
	var rawSource string
	err = tx.QueryRowContext(ctx, `SELECT source FROM backup_records
		WHERE id=? AND kind='mysql' AND status='success' AND server_id=? AND storage_id=?
		AND location=? AND size=? AND started_at=? AND finished_at=?`,
		expected.ID, expected.ServerID, expected.StorageID, expected.Location, expected.Size,
		expected.StartedAt, expected.FinishedAt).Scan(&rawSource)
	var source BackupSource
	if err != nil || json.Unmarshal([]byte(rawSource), &source) != nil || source != expected.Source || source.InstanceID < 1 {
		return nil, nil, ErrMySQLRestoreRecord
	}
	instance, dest, err := readMySQLConfiguration(ctx, tx, expected.ServerID, source.InstanceID, expected.StorageID)
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, ErrMySQLRestoreRecord
	}
	return instance, dest, nil
}

func readMySQLConfiguration(ctx context.Context, tx *platformdb.Tx, server string, instanceID, storageID int64) (*DBInstance, *Storage, error) {
	instance, err := scanDBI(tx.QueryRowContext(ctx, "SELECT "+dbiCols+
		" FROM db_instances WHERE id=? AND server_id=? AND type='mysql'", instanceID, server))
	if err != nil || instance.MySQLBackupRevision < 1 {
		return nil, nil, ErrMySQLBackupSource
	}
	dest := &Storage{}
	var config string
	err = tx.QueryRowContext(ctx, "SELECT id,org_id,name,type,config,created_at,revision FROM backup_storages WHERE id=?", storageID).
		Scan(&dest.ID, &dest.OrgID, &dest.Name, &dest.Type, &config, &dest.CreatedAt, &dest.Revision)
	if err != nil || dest.Revision < 1 || json.Unmarshal([]byte(config), &dest.Config) != nil {
		return nil, nil, ErrMySQLBackupStorage
	}
	if dest.OrgID == "" {
		dest.OrgID = "default"
	}
	return instance, dest, nil
}
