package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// ---- database instances ----

// DBInstance is a managed MySQL / PostgreSQL / Redis server. Password is
// stored encrypted; callers decrypt with package secret.
type DBInstance struct {
	ID         int64  `json:"id"`
	OrgID      string `json:"org_id,omitempty"`
	ServerID   string `json:"server_id"`
	Name       string `json:"name"`
	Type       string `json:"type"` // mysql | postgres | redis | mongodb
	Mode       string `json:"mode"` // container | host
	Container  string `json:"container,omitempty"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	Username   string `json:"username"`
	Password   string `json:"-"`
	AuthSource string `json:"auth_source,omitempty"`
	Version    string `json:"version"`
	CreatedAt  int64  `json:"created_at"`
	// Populated on reads. Internal driver-family source revisions for backup
	// attempts; not a client-supplied value or proof of SQL archive integrity.
	PostgresBackupRevision int64 `json:"-"`
	MySQLBackupRevision    int64 `json:"-"`
}

const postgresBackupSourceRevisionMigration = `ALTER TABLE db_instances ADD COLUMN postgres_backup_revision INTEGER NOT NULL DEFAULT 1
 CHECK(postgres_backup_revision BETWEEN 1 AND 9007199254740991);
 CREATE TRIGGER db_instances_postgres_backup_revision
 AFTER UPDATE OF server_id, type, mode, container, host, port, username, password ON db_instances
 WHEN (OLD.type='postgres' OR NEW.type='postgres') AND (
   NEW.server_id IS NOT OLD.server_id OR NEW.type IS NOT OLD.type OR
   NEW.mode IS NOT OLD.mode OR NEW.container IS NOT OLD.container OR
   NEW.host IS NOT OLD.host OR NEW.port IS NOT OLD.port OR
   NEW.username IS NOT OLD.username OR NEW.password IS NOT OLD.password
 )
 BEGIN
   UPDATE db_instances SET postgres_backup_revision=OLD.postgres_backup_revision+1 WHERE id=NEW.id;
 END;`

// MySQL and MariaDB currently share persisted Type=mysql. This is a
// connection revision, not evidence identifying either running engine.
const mysqlBackupSourceRevisionMigration = `ALTER TABLE db_instances ADD COLUMN mysql_backup_revision INTEGER NOT NULL DEFAULT 1
 CHECK(mysql_backup_revision BETWEEN 1 AND 9007199254740991);
 CREATE TRIGGER db_instances_mysql_backup_revision
 AFTER UPDATE OF server_id, type, mode, container, host, port, username, password ON db_instances
 WHEN (OLD.type='mysql' OR NEW.type='mysql') AND (
   NEW.server_id IS NOT OLD.server_id OR NEW.type IS NOT OLD.type OR
   NEW.mode IS NOT OLD.mode OR NEW.container IS NOT OLD.container OR
   NEW.host IS NOT OLD.host OR NEW.port IS NOT OLD.port OR
   NEW.username IS NOT OLD.username OR NEW.password IS NOT OLD.password
 )
 BEGIN
   UPDATE db_instances SET mysql_backup_revision=OLD.mysql_backup_revision+1 WHERE id=NEW.id;
 END;`

const dbiCols = `id, org_id, server_id, name, type, mode, container, host, port, username, password, auth_source, version, created_at, postgres_backup_revision, mysql_backup_revision`

func scanDBI(row interface{ Scan(...any) error }) (*DBInstance, error) {
	d := &DBInstance{}
	err := row.Scan(&d.ID, &d.OrgID, &d.ServerID, &d.Name, &d.Type, &d.Mode, &d.Container, &d.Host, &d.Port, &d.Username, &d.Password, &d.AuthSource, &d.Version, &d.CreatedAt, &d.PostgresBackupRevision, &d.MySQLBackupRevision)
	if err == nil && d.OrgID == "" {
		d.OrgID = "default"
	}
	return d, err
}

func (s *Store) ListDBInstances(ctx context.Context) ([]*DBInstance, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+dbiCols+` FROM db_instances ORDER BY server_id, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DBInstance{}
	for rows.Next() {
		d, err := scanDBI(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) GetDBInstance(ctx context.Context, id int64) (*DBInstance, error) {
	d, err := scanDBI(s.db.QueryRowContext(ctx, `SELECT `+dbiCols+` FROM db_instances WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

func (s *Store) SaveDBInstance(ctx context.Context, d *DBInstance) error {
	if strings.TrimSpace(d.OrgID) == "" {
		d.OrgID = "default"
	}
	if d.ID == 0 {
		d.CreatedAt = time.Now().Unix()
		id, err := s.db.InsertReturningID(ctx, `INSERT INTO db_instances (org_id, server_id, name, type, mode, container, host, port, username, password, auth_source, version, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, "id",
			d.OrgID, d.ServerID, d.Name, d.Type, d.Mode, d.Container, d.Host, d.Port, d.Username, d.Password, d.AuthSource, d.Version, d.CreatedAt)
		if err != nil {
			return err
		}
		d.ID = id
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE db_instances SET name = ?, mode = ?, container = ?, host = ?, port = ?, username = ?, password = ?, auth_source = ?, version = ?
		WHERE id = ?`, d.Name, d.Mode, d.Container, d.Host, d.Port, d.Username, d.Password, d.AuthSource, d.Version, d.ID)
	return err
}

func (s *Store) DeleteDBInstance(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM db_instances WHERE id = ?`, id)
	return err
}

// ---- storages ----

// MaxBackupStorageRevision is the exact-integer bound for browser JSON clients.
const MaxBackupStorageRevision int64 = 9007199254740991

const backupArtifactEvidenceMigration = `ALTER TABLE backup_storages ADD COLUMN revision INTEGER NOT NULL DEFAULT 1
 CHECK(revision BETWEEN 1 AND 9007199254740991);
 ALTER TABLE backup_records ADD COLUMN artifact_sha256 TEXT NOT NULL DEFAULT ''
 CHECK(artifact_sha256='' OR (length(artifact_sha256)=64 AND ltrim(artifact_sha256,'0123456789abcdef')=''));
 ALTER TABLE backup_records ADD COLUMN storage_revision INTEGER NOT NULL DEFAULT 0
 CHECK(storage_revision BETWEEN 0 AND 9007199254740991 AND (
   (storage_revision=0 AND artifact_sha256='') OR
   (storage_revision>0 AND artifact_sha256<>'' AND status='success' AND error='' AND
     kind='dir' AND size BETWEEN 1 AND 1073741824 AND started_at>0 AND finished_at>=started_at AND location<>'')
 ));`

type StorageConfig struct {
	Dir       string `json:"dir,omitempty"` // server: directory on the backed-up server
	Endpoint  string `json:"endpoint,omitempty"`
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	AccessKey string `json:"access_key,omitempty"`
	SecretKey string `json:"secret_key,omitempty"` // encrypted at rest
	Prefix    string `json:"prefix,omitempty"`
	Insecure  bool   `json:"insecure,omitempty"`   // plain HTTP endpoint
	PathStyle bool   `json:"path_style,omitempty"` // MinIO and some S3-compatibles
}

type Storage struct {
	ID        int64         `json:"id"`
	OrgID     string        `json:"org_id,omitempty"`
	Name      string        `json:"name"`
	Type      string        `json:"type"` // server | s3
	Config    StorageConfig `json:"config"`
	CreatedAt int64         `json:"created_at"`
	Revision  int64         `json:"revision"`
}

func (s *Store) ListStorages(ctx context.Context) ([]*Storage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, org_id, name, type, config, created_at, revision FROM backup_storages ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Storage{}
	for rows.Next() {
		st := &Storage{}
		var cfg string
		if err := rows.Scan(&st.ID, &st.OrgID, &st.Name, &st.Type, &cfg, &st.CreatedAt, &st.Revision); err != nil {
			return nil, err
		}
		if st.OrgID == "" {
			st.OrgID = "default"
		}
		_ = json.Unmarshal([]byte(cfg), &st.Config)
		out = append(out, st)
	}
	return out, rows.Err()
}

func (s *Store) GetStorage(ctx context.Context, id int64) (*Storage, error) {
	st := &Storage{}
	var cfg string
	err := s.db.QueryRowContext(ctx, `SELECT id, org_id, name, type, config, created_at, revision FROM backup_storages WHERE id = ?`, id).
		Scan(&st.ID, &st.OrgID, &st.Name, &st.Type, &cfg, &st.CreatedAt, &st.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err == nil && st.OrgID == "" {
		st.OrgID = "default"
	}
	_ = json.Unmarshal([]byte(cfg), &st.Config)
	return st, err
}

func (s *Store) SaveStorage(ctx context.Context, st *Storage) error {
	if strings.TrimSpace(st.OrgID) == "" {
		st.OrgID = "default"
	}
	cfg, _ := json.Marshal(st.Config)
	if st.ID == 0 {
		st.CreatedAt = time.Now().Unix()
		return s.db.QueryRowContext(ctx, `INSERT INTO backup_storages (org_id, name, type, config, created_at) VALUES (?, ?, ?, ?, ?)
			RETURNING id, revision`, st.OrgID, st.Name, st.Type, string(cfg), st.CreatedAt).Scan(&st.ID, &st.Revision)
	}
	err := s.db.QueryRowContext(ctx, `UPDATE backup_storages SET name = ?, type = ?, config = ?, revision = revision+1
		WHERE id = ? AND revision < ? RETURNING revision`,
		st.Name, st.Type, string(cfg), st.ID, MaxBackupStorageRevision).Scan(&st.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// StorageInUse reports whether jobs or records reference a storage.
func (s *Store) StorageInUse(ctx context.Context, id int64) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM backup_jobs WHERE storage_id = ?) +
		(SELECT COUNT(*) FROM backup_records WHERE storage_id = ?)`, id, id).Scan(&n)
	return n > 0, err
}

func (s *Store) DeleteStorage(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM backup_storages WHERE id = ?`, id)
	return err
}

// ---- jobs ----

// BackupSource identifies what is backed up.
type BackupSource struct {
	InstanceID int64  `json:"instance_id,omitempty"` // database kinds
	Database   string `json:"database,omitempty"`    // "" = all databases
	Path       string `json:"path,omitempty"`        // dir kind
	SiteID     int64  `json:"site_id,omitempty"`     // site kind
	Domain     string `json:"domain,omitempty"`      // site primary domain
}

// Schedule: hourly (every N hours at :Minute), daily (Hour:Minute), weekly
// (Weekday 0=Sunday at Hour:Minute), or cron (standard 5-field CronExpr).
// Times are in the panel's local zone.
type Schedule struct {
	Kind     string `json:"kind"`
	Every    int    `json:"every,omitempty"`
	Hour     int    `json:"hour"`
	Minute   int    `json:"minute"`
	Weekday  int    `json:"weekday,omitempty"`
	CronExpr string `json:"cron_expr,omitempty"`
}

type BackupJob struct {
	ID        int64        `json:"id"`
	OrgID     string       `json:"org_id,omitempty"`
	Name      string       `json:"name"`
	ServerID  string       `json:"server_id"`
	Kind      string       `json:"kind"` // mysql | postgres | redis | dir
	Source    BackupSource `json:"source"`
	StorageID int64        `json:"storage_id"`
	Schedule  Schedule     `json:"schedule"`
	CronExpr  string       `json:"cron_expr,omitempty"`
	Keep      int          `json:"keep"`
	Enabled   bool         `json:"enabled"`
	NextRunAt int64        `json:"next_run_at"`
	LastRunAt int64        `json:"last_run_at"`
	CreatedAt int64        `json:"created_at"`
}

const jobCols = `id, org_id, name, server_id, kind, source, storage_id, schedule, cron_expr, keep, enabled, next_run_at, last_run_at, created_at`

func scanJob(row interface{ Scan(...any) error }) (*BackupJob, error) {
	j := &BackupJob{}
	var src, sched string
	var enabled int
	if err := row.Scan(&j.ID, &j.OrgID, &j.Name, &j.ServerID, &j.Kind, &src, &j.StorageID, &sched, &j.CronExpr, &j.Keep, &enabled, &j.NextRunAt, &j.LastRunAt, &j.CreatedAt); err != nil {
		return nil, err
	}
	if j.OrgID == "" {
		j.OrgID = "default"
	}
	j.Enabled = enabled != 0
	_ = json.Unmarshal([]byte(src), &j.Source)
	_ = json.Unmarshal([]byte(sched), &j.Schedule)
	if j.CronExpr != "" && j.Schedule.CronExpr == "" {
		j.Schedule.CronExpr = j.CronExpr
	} else if j.Schedule.CronExpr != "" && j.CronExpr == "" {
		j.CronExpr = j.Schedule.CronExpr
	}
	return j, nil
}

func (s *Store) ListJobs(ctx context.Context) ([]*BackupJob, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+jobCols+` FROM backup_jobs ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*BackupJob{}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Store) GetJob(ctx context.Context, id int64) (*BackupJob, error) {
	j, err := scanJob(s.db.QueryRowContext(ctx, `SELECT `+jobCols+` FROM backup_jobs WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return j, err
}

func (s *Store) SaveJob(ctx context.Context, j *BackupJob) error {
	if strings.TrimSpace(j.OrgID) == "" {
		j.OrgID = "default"
	}
	if j.CronExpr != "" && j.Schedule.CronExpr == "" {
		j.Schedule.CronExpr = j.CronExpr
	} else if j.Schedule.CronExpr != "" && j.CronExpr == "" {
		j.CronExpr = j.Schedule.CronExpr
	}
	src, _ := json.Marshal(j.Source)
	sched, _ := json.Marshal(j.Schedule)
	if j.ID == 0 {
		j.CreatedAt = time.Now().Unix()
		id, err := s.db.InsertReturningID(ctx, `INSERT INTO backup_jobs (org_id, name, server_id, kind, source, storage_id, schedule, cron_expr, keep, enabled, next_run_at, last_run_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, "id",
			j.OrgID, j.Name, j.ServerID, j.Kind, string(src), j.StorageID, string(sched), j.CronExpr, j.Keep, boolToInt(j.Enabled), j.NextRunAt, j.LastRunAt, j.CreatedAt)
		if err != nil {
			return err
		}
		j.ID = id
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE backup_jobs SET name = ?, server_id = ?, kind = ?, source = ?, storage_id = ?, schedule = ?, cron_expr = ?, keep = ?,
		enabled = ?, next_run_at = ?, last_run_at = ? WHERE id = ?`,
		j.Name, j.ServerID, j.Kind, string(src), j.StorageID, string(sched), j.CronExpr, j.Keep, boolToInt(j.Enabled), j.NextRunAt, j.LastRunAt, j.ID)
	return err
}

func (s *Store) DeleteJob(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM backup_jobs WHERE id = ?`, id)
	return err
}

// ---- records ----

type BackupRecord struct {
	ID              int64        `json:"id"`
	OrgID           string       `json:"org_id,omitempty"`
	JobID           *int64       `json:"job_id"`
	ServerID        string       `json:"server_id"`
	Kind            string       `json:"kind"`
	Source          BackupSource `json:"source"`
	Label           string       `json:"label"` // human description of the source
	StorageID       int64        `json:"storage_id"`
	Location        string       `json:"location"` // path on server, or object key
	Size            int64        `json:"size"`
	Status          string       `json:"status"` // running | success | failed
	Error           string       `json:"error"`
	StartedAt       int64        `json:"started_at"`
	FinishedAt      int64        `json:"finished_at"`
	ArtifactSHA256  string       `json:"artifact_sha256,omitempty"`  // observed compressed bytes, not an authenticity claim
	StorageRevision int64        `json:"storage_revision,omitempty"` // server-storage snapshot actually used
	SHA256          string       `json:"sha256,omitempty"`           // Wave 2C universal artifact SHA-256 across all backup kinds
	VerifyOutcome   string       `json:"verify_outcome,omitempty"`   // verified | mismatch | unverified
}

// EffectiveSHA256 returns the recorded artifact SHA-256 checksum, checking
// the universal sha256 field first and falling back to legacy artifact_sha256.
func (r BackupRecord) EffectiveSHA256() string {
	if r.SHA256 != "" {
		return r.SHA256
	}
	return r.ArtifactSHA256
}

const recCols = `id, org_id, job_id, server_id, kind, source, label, storage_id, location, size, status, error, started_at, finished_at, artifact_sha256, storage_revision, sha256, verify_outcome`

func scanRec(row interface{ Scan(...any) error }) (*BackupRecord, error) {
	r := &BackupRecord{}
	var src string
	var job sql.NullInt64
	if err := row.Scan(&r.ID, &r.OrgID, &job, &r.ServerID, &r.Kind, &src, &r.Label, &r.StorageID, &r.Location, &r.Size, &r.Status, &r.Error, &r.StartedAt, &r.FinishedAt, &r.ArtifactSHA256, &r.StorageRevision, &r.SHA256, &r.VerifyOutcome); err != nil {
		return nil, err
	}
	if r.OrgID == "" {
		r.OrgID = "default"
	}
	if job.Valid {
		r.JobID = &job.Int64
	}
	_ = json.Unmarshal([]byte(src), &r.Source)
	return r, nil
}

func validHexSHA256(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (s *Store) SaveRecord(ctx context.Context, r *BackupRecord) error {
	hasEvidence := r.ArtifactSHA256 != "" || r.StorageRevision != 0
	if hasEvidence {
		if r.ID <= 0 || r.Status != "success" || !validHexSHA256(r.ArtifactSHA256) ||
			r.StorageRevision < 1 || r.StorageRevision > MaxBackupStorageRevision {
			return errors.New("invalid backup artifact evidence")
		}
	}
	if r.SHA256 != "" && !validHexSHA256(r.SHA256) {
		return errors.New("invalid backup sha256")
	}
	src, _ := json.Marshal(r.Source)
	if r.ID == 0 {
		if strings.TrimSpace(r.OrgID) == "" {
			if r.ServerID != "" {
				if srv, serr := s.GetServer(ctx, r.ServerID); serr == nil && srv != nil && srv.OrgID != "" {
					r.OrgID = srv.OrgID
				}
			}
			if strings.TrimSpace(r.OrgID) == "" {
				r.OrgID = "default"
			}
		}
		id, err := s.db.InsertReturningID(ctx, `INSERT INTO backup_records (org_id, job_id, server_id, kind, source, label, storage_id, location, size, status, error, started_at, finished_at, sha256, verify_outcome)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, "id",
			r.OrgID, r.JobID, r.ServerID, r.Kind, string(src), r.Label, r.StorageID, r.Location, r.Size, r.Status, r.Error, r.StartedAt, r.FinishedAt, r.SHA256, r.VerifyOutcome)
		if err != nil {
			return err
		}
		r.ID = id
		return nil
	}
	// One SQLite statement completes the exact running attempt, or stores
	// neither completion nor evidence. The revision may predate an edit:
	// the running worker uses the selected immutable in-memory snapshot.
	result, err := s.db.ExecContext(ctx, `UPDATE backup_records SET
		location = ?, size = ?, status = ?, error = ?, finished_at = ?, artifact_sha256 = ?, storage_revision = ?, sha256 = ?, verify_outcome = ?
		WHERE id = ? AND status = 'running' AND server_id = ? AND storage_id = ? AND kind = ? AND started_at = ?
		AND (? = 0 OR EXISTS (SELECT 1 FROM backup_storages
		  WHERE id = backup_records.storage_id AND type = 'server' AND revision >= ?))`,
		r.Location, r.Size, r.Status, r.Error, r.FinishedAt, r.ArtifactSHA256, r.StorageRevision, r.SHA256, r.VerifyOutcome,
		r.ID, r.ServerID, r.StorageID, r.Kind, r.StartedAt, r.StorageRevision, r.StorageRevision)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetRecord(ctx context.Context, id int64) (*BackupRecord, error) {
	r, err := scanRec(s.db.QueryRowContext(ctx, `SELECT `+recCols+` FROM backup_records WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// ListRecords returns the newest records first, optionally for one job.
func (s *Store) ListRecords(ctx context.Context, jobID int64, limit int) ([]*BackupRecord, error) {
	q, args := `SELECT `+recCols+` FROM backup_records ORDER BY started_at DESC, id DESC LIMIT ?`, []any{limit}
	if jobID > 0 {
		q, args = `SELECT `+recCols+` FROM backup_records WHERE job_id = ? ORDER BY started_at DESC, id DESC LIMIT ?`, []any{jobID, limit}
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*BackupRecord{}
	for rows.Next() {
		r, err := scanRec(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteRecord(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM backup_records WHERE id = ?`, id)
	return err
}

// FailStaleRunning marks records left "running" by a previous process as failed.
func (s *Store) FailStaleRunning(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE backup_records SET status = 'failed', error = '主控重启，备份中断', finished_at = ?
		WHERE status = 'running'`, time.Now().Unix())
	return err
}
