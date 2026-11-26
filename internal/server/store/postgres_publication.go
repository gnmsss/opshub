package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"strings"
)

const postgresPublicationMigration = `CREATE TABLE postgres_backup_publications (
 record_id INTEGER PRIMARY KEY REFERENCES backup_records(id) ON DELETE CASCADE,
 version INTEGER NOT NULL CHECK(version=1),
 instance_revision INTEGER NOT NULL CHECK(instance_revision BETWEEN 1 AND 9007199254740991),
 storage_revision INTEGER NOT NULL CHECK(storage_revision BETWEEN 1 AND 9007199254740991),
 format TEXT NOT NULL CHECK(format='pg_dump_plain_gzip'),
 archive_location TEXT NOT NULL UNIQUE CHECK(length(archive_location) BETWEEN 1 AND 4096),
 archive_bytes INTEGER NOT NULL DEFAULT 0,
 archive_sha256 TEXT NOT NULL DEFAULT '',
 CHECK((archive_bytes=0 AND archive_sha256='') OR
       (archive_bytes BETWEEN 1 AND 1073741824 AND length(archive_sha256)=64 AND ltrim(archive_sha256,'0123456789abcdef')=''))
);
 CREATE TRIGGER postgres_backup_success_requires_evidence
 BEFORE UPDATE OF status ON backup_records
 WHEN NEW.status='success'
  AND EXISTS(SELECT 1 FROM postgres_backup_publications
             WHERE record_id=OLD.id AND (archive_bytes<>NEW.size OR archive_location<>NEW.location OR archive_sha256=''))
 BEGIN SELECT RAISE(ABORT, 'PostgreSQL publish evidence required'); END;`

var postgresPublicationBase = regexp.MustCompile(`^opshub-postgres-[0-9a-f]{32}\.sql\.gz$`)
var postgresPublicationDB = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
var postgresPublicationDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

// BeginPostgresPublication reserves one exact, unscheduled running record and
// its evidence slot. The stored configuration revisions must still be current.
// No password, hostname or other connection material is copied to the ledger.
func (s *Store) BeginPostgresPublication(ctx context.Context, r BackupRecord, sourceRevision, storageRevision int64, basename string) (int64, error) {
	if r.ID != 0 || r.JobID != nil || r.Kind != "postgres" || r.Status != "running" || r.StartedAt <= 0 ||
		r.Source.InstanceID <= 0 || r.Source.Path != "" || !postgresPublicationDB.MatchString(r.Source.Database) ||
		!postgresPublicationBase.MatchString(basename) || sourceRevision <= 0 || storageRevision <= 0 {
		return 0, errors.New("invalid PostgreSQL publication plan")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	src, _ := json.Marshal(r.Source)
	// This first write both acquires the SQLite writer and checks the binding.
	var id int64
	if err = tx.QueryRowContext(ctx, `INSERT INTO backup_records
	   (server_id, kind, source, label, storage_id, location, size, status, error, started_at, finished_at)
	   SELECT d.server_id, 'postgres', ?, ?, b.id, '', 0, 'running', '', ?, 0
	   FROM db_instances AS d JOIN servers AS h ON h.id=d.server_id
	       JOIN backup_storages AS b ON b.id=?
	   WHERE d.id=? AND d.server_id=? AND h.mode='agent' AND d.type='postgres'
	     AND d.mode='host' AND d.host='127.0.0.1' AND d.port BETWEEN 1 AND 65535
	     AND d.postgres_backup_revision=? AND b.type='server' AND b.revision=? RETURNING id`,
		string(src), r.Label, r.StartedAt, r.StorageID, r.Source.InstanceID, r.ServerID, sourceRevision, storageRevision).Scan(&id); err != nil {
		return 0, err
	}
	var raw string
	if err := tx.QueryRowContext(ctx, `SELECT config FROM backup_storages WHERE id=?`, r.StorageID).Scan(&raw); err != nil {
		return 0, err
	}
	var cfg StorageConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil || !path.IsAbs(cfg.Dir) || cfg.Dir != path.Clean(cfg.Dir) || cfg.Dir == "/" {
		return 0, errors.New("invalid PostgreSQL publication storage")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO postgres_backup_publications(record_id, version, instance_revision, storage_revision, format, archive_location)
	 VALUES (?, 1, ?, ?, 'pg_dump_plain_gzip', ?)`, id, sourceRevision, storageRevision, path.Join(cfg.Dir, basename)); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// ConfirmPostgresPublication is used only after successful completion of the
// same authenticated publish RPC. It accepts no old record without the slot and
// never writes the directory-artifact evidence columns.
func (s *Store) ConfirmPostgresPublication(ctx context.Context, r BackupRecord, sourceRevision, storageRevision int64, sha string) error {
	if r.ID <= 0 || r.Kind != "postgres" || r.Status != "success" || r.JobID != nil || r.FinishedAt < r.StartedAt ||
		r.StartedAt <= 0 || r.Size <= 0 || r.Size > 1<<30 || !postgresPublicationDigest.MatchString(sha) ||
		sha == "0000000000000000000000000000000000000000000000000000000000000000" {
		return errors.New("invalid PostgreSQL publication receipt")
	}
	src, _ := json.Marshal(r.Source)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE postgres_backup_publications SET archive_bytes=?, archive_sha256=?
	  WHERE record_id=? AND version=1 AND instance_revision=? AND storage_revision=?
	    AND archive_location=? AND archive_bytes=0 AND archive_sha256=''`,
		r.Size, sha, r.ID, sourceRevision, storageRevision, r.Location)
	if err := pgPublicationOne(res, err); err != nil {
		return err
	}
	res, err = tx.ExecContext(ctx, `UPDATE backup_records SET status='success', location=?, size=?, finished_at=?
	  WHERE id=? AND kind='postgres' AND job_id IS NULL AND status='running' AND started_at=?
	    AND server_id=? AND storage_id=? AND source=? AND artifact_sha256='' AND storage_revision=0`,
		r.Location, r.Size, r.FinishedAt, r.ID, r.StartedAt, r.ServerID, r.StorageID, string(src))
	if err := pgPublicationOne(res, err); err != nil {
		return err
	}
	return tx.Commit()
}

func pgPublicationOne(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

// PostgresPublicationTarget supplies the exact expected scope of a completed
// attempt. It is not an authenticated user, authorization, or a path.
type PostgresPublicationTarget struct {
	RecordID, InstanceID, StorageID int64
	ServerID, Database              string
}

type PostgresPublicationEvidence struct {
	InstanceRevision, StorageRevision, Bytes int64
	SHA256                                   string
}

// PostgresPublicationEvidence returns only confirmed v1 evidence for the
// exact requested target. A later edit or loss of current source/storage
// authority makes the preflight unavailable; older files are not blessed.
func (s *Store) PostgresPublicationEvidence(ctx context.Context, target PostgresPublicationTarget) (PostgresPublicationEvidence, error) {
	var evidence PostgresPublicationEvidence
	if target.RecordID <= 0 || target.InstanceID <= 0 || target.StorageID <= 0 || target.ServerID == "" || !postgresPublicationDB.MatchString(target.Database) {
		return evidence, ErrNotFound
	}
	src, _ := json.Marshal(BackupSource{InstanceID: target.InstanceID, Database: target.Database})
	err := s.db.QueryRowContext(ctx, `
	 SELECT e.instance_revision,e.storage_revision,e.archive_bytes,e.archive_sha256
	 FROM postgres_backup_publications AS e JOIN backup_records AS r ON r.id=e.record_id
	 JOIN db_instances AS d ON d.id=? AND d.server_id=r.server_id AND d.postgres_backup_revision=e.instance_revision
	 JOIN backup_storages AS b ON b.id=r.storage_id AND b.revision=e.storage_revision
	 JOIN servers AS h ON h.id=r.server_id AND h.mode='agent'
	 WHERE r.id=? AND r.server_id=? AND r.storage_id=? AND r.kind='postgres' AND r.job_id IS NULL
	 AND r.source=? AND r.status='success' AND r.error='' AND r.started_at>0 AND r.finished_at>=r.started_at
	 AND d.type='postgres' AND d.mode='host' AND d.host='127.0.0.1' AND b.type='server'
	 AND e.version=1 AND e.format='pg_dump_plain_gzip' AND e.archive_location=r.location
	 AND e.archive_bytes BETWEEN 1 AND 1073741824 AND e.archive_bytes=r.size`,
		target.InstanceID, target.RecordID, target.ServerID, target.StorageID, string(src)).
		Scan(&evidence.InstanceRevision, &evidence.StorageRevision, &evidence.Bytes, &evidence.SHA256)
	if errors.Is(err, sql.ErrNoRows) {
		return PostgresPublicationEvidence{}, ErrNotFound
	}
	if err != nil {
		return PostgresPublicationEvidence{}, err
	}
	if !postgresPublicationDigest.MatchString(evidence.SHA256) || evidence.SHA256 == strings.Repeat("0", 64) {
		return PostgresPublicationEvidence{}, ErrNotFound
	}
	return evidence, nil
}
