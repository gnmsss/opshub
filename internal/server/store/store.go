// Package store is the persistence layer of opshub-server (SQLite & PostgreSQL).
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	platformdb "opshub/internal/platform/db"
	"opshub/internal/server/secret"
)

var ErrNotFound = errors.New("not found")

// Config configures the dual-engine Store backend (SQLite default or PostgreSQL).
type Config struct {
	Driver          platformdb.Dialect
	DSN             string
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	ConnMaxIdleTime time.Duration
}

type Store struct {
	db          *platformdb.DB
	serverAddMu sync.Mutex
	wave1aReady bool
	secretBox   atomic.Pointer[secret.Box]
}

// SetSecretBox configures the AEAD box used to transparently encrypt/decrypt
// sensitive columns (such as sites.key_pem) at rest.
func (s *Store) SetSecretBox(box *secret.Box) {
	if s == nil {
		return
	}
	s.secretBox.Store(box)
}

// SecretBox returns the configured secret.Box, or nil if unset.
func (s *Store) SecretBox() *secret.Box {
	if s == nil {
		return nil
	}
	return s.secretBox.Load()
}

// PlatformDB returns the dialect-aware *platformdb.DB wrapper.
func (s *Store) PlatformDB() *platformdb.DB {
	if s == nil {
		return nil
	}
	return s.db
}

// Dialect returns the active SQL backend dialect (sqlite or postgres).
func (s *Store) Dialect() platformdb.Dialect {
	if s == nil || s.db == nil {
		return platformdb.DialectSQLite
	}
	return s.db.Dialect()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func Open(path string) (*Store, error) {
	return OpenWithConfig(Config{
		Driver: platformdb.DialectSQLite,
		DSN:    path,
	})
}

// OpenPostgres opens a PostgreSQL-backed Store using pgx/v5 and runs all
// migrations and startup backfills.
func OpenPostgres(dsn string) (*Store, error) {
	return OpenWithConfig(Config{
		Driver: platformdb.DialectPostgres,
		DSN:    dsn,
	})
}

// OpenWithConfig opens a SQLite or PostgreSQL Store according to cfg.
func OpenWithConfig(cfg Config) (*Store, error) {
	driver := platformdb.Dialect(strings.ToLower(strings.TrimSpace(string(cfg.Driver))))
	if driver == "" {
		driver = platformdb.DialectSQLite
	}

	var (
		pdb *platformdb.DB
		err error
	)
	switch driver {
	case platformdb.DialectSQLite:
		pdb, err = platformdb.OpenSQLite(cfg.DSN)
	case platformdb.DialectPostgres, "postgresql", "pgx":
		pdb, err = platformdb.OpenPostgres(platformdb.PostgresConfig{
			DSN:             cfg.DSN,
			MaxOpenConns:    cfg.MaxOpenConns,
			MaxIdleConns:    cfg.MaxIdleConns,
			ConnMaxLifetime: cfg.ConnMaxLifetime,
			ConnMaxIdleTime: cfg.ConnMaxIdleTime,
		})
	default:
		return nil, fmt.Errorf("unsupported db driver %q (expected sqlite or postgres)", cfg.Driver)
	}
	if err != nil {
		return nil, err
	}

	s := &Store{db: pdb}
	if err := s.migrate(); err != nil {
		_ = pdb.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if err := s.backfillSiteDomains(context.Background()); err != nil {
		_ = pdb.Close()
		return nil, fmt.Errorf("backfill site domains: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

var migrations = []string{
	`CREATE TABLE users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE sessions (
		token_hash TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		expires_at INTEGER NOT NULL,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE enroll_tokens (
		token_hash TEXT PRIMARY KEY,
		created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		expires_at INTEGER NOT NULL,
		used_at INTEGER
	);
	CREATE TABLE servers (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		secret_hash TEXT NOT NULL,
		host_json TEXT NOT NULL DEFAULT '{}',
		created_at INTEGER NOT NULL,
		last_seen_at INTEGER
	);`,
	// 2: per-minute metrics history
	`CREATE TABLE metrics (
		server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
		ts INTEGER NOT NULL,
		cpu REAL NOT NULL,
		mem_used INTEGER NOT NULL,
		mem_total INTEGER NOT NULL,
		disk_used INTEGER NOT NULL,
		disk_total INTEGER NOT NULL,
		load1 REAL NOT NULL,
		load5 REAL NOT NULL,
		load15 REAL NOT NULL,
		net_rx_rate REAL NOT NULL,
		net_tx_rate REAL NOT NULL,
		PRIMARY KEY (server_id, ts)
	) WITHOUT ROWID;`,
	// 3: websites, certificates, settings
	`CREATE TABLE web_envs (
		server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
		mode TEXT NOT NULL,
		base_dir TEXT NOT NULL,
		http_port INTEGER NOT NULL,
		https_port INTEGER NOT NULL,
		nginx_version TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL
	);
	CREATE TABLE sites (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
		name TEXT NOT NULL,
		domains TEXT NOT NULL,
		type TEXT NOT NULL,
		config TEXT NOT NULL,
		cert_issuer TEXT NOT NULL DEFAULT '',
		cert_pem TEXT NOT NULL DEFAULT '',
		key_pem TEXT NOT NULL DEFAULT '',
		cert_domains TEXT NOT NULL DEFAULT '[]',
		cert_not_after INTEGER NOT NULL DEFAULT 0,
		cert_auto_renew INTEGER NOT NULL DEFAULT 1,
		cert_error TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		UNIQUE (server_id, name)
	);
	CREATE TABLE settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);`,
	// 4: databases & backups. Secrets are stored encrypted (package secret).
	`CREATE TABLE db_instances (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
		name TEXT NOT NULL,
		type TEXT NOT NULL,
		mode TEXT NOT NULL,
		container TEXT NOT NULL DEFAULT '',
		host TEXT NOT NULL DEFAULT '',
		port INTEGER NOT NULL DEFAULT 0,
		username TEXT NOT NULL DEFAULT '',
		password TEXT NOT NULL DEFAULT '',
		version TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL
	);
	CREATE TABLE backup_storages (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		type TEXT NOT NULL,
		config TEXT NOT NULL,
		created_at INTEGER NOT NULL
	);
	INSERT INTO backup_storages (name, type, config, created_at)
		VALUES ('服务器本地', 'server', '{"dir":"/opt/opshub/backups"}', strftime('%s','now'));
	CREATE TABLE backup_jobs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
		kind TEXT NOT NULL,
		source TEXT NOT NULL,
		storage_id INTEGER NOT NULL REFERENCES backup_storages(id),
		schedule TEXT NOT NULL,
		keep INTEGER NOT NULL,
		enabled INTEGER NOT NULL,
		next_run_at INTEGER NOT NULL DEFAULT 0,
		last_run_at INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE backup_records (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		job_id INTEGER REFERENCES backup_jobs(id) ON DELETE SET NULL,
		server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
		kind TEXT NOT NULL,
		source TEXT NOT NULL,
		label TEXT NOT NULL,
		storage_id INTEGER NOT NULL REFERENCES backup_storages(id),
		location TEXT NOT NULL DEFAULT '',
		size INTEGER NOT NULL DEFAULT 0,
		status TEXT NOT NULL,
		error TEXT NOT NULL DEFAULT '',
		started_at INTEGER NOT NULL,
		finished_at INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX backup_records_job ON backup_records(job_id, started_at);`,
	// 5: management request audit history
	`CREATE TABLE audit_entries (
		id INTEGER PRIMARY KEY,
		created_at INTEGER NOT NULL,
		actor_id INTEGER NOT NULL,
		username TEXT NOT NULL,
		action TEXT NOT NULL,
		target TEXT NOT NULL,
		http_status INTEGER NOT NULL DEFAULT 0
	);`,
	// 6: HTTP audit completion, never a claim about business outcome.
	`ALTER TABLE audit_entries ADD COLUMN outcome TEXT NOT NULL DEFAULT 'pending'
	 CHECK(outcome IN ('pending','legacy_recorded','response_recorded','interrupted'));
	 ALTER TABLE audit_entries ADD COLUMN finished_at INTEGER NOT NULL DEFAULT 0;
	 UPDATE audit_entries SET outcome='legacy_recorded' WHERE http_status<>0;`,
	sshConnectionsMigration,
	notificationChannelsMigration,
	notificationTestsMigration,
	notificationTestProvidersMigration,
	notificationTestDingTalkMigration,
	notificationTestTelegramMigration,
	notificationTestSMTPMigration,
	notificationTestAliyunSMSMigration,
	notificationTestTencentSMSMigration,
	nativeSetupAttemptsMigration,
	metricValidityMigration,
	networkValidityMigration,
	sshVerificationEligibilityMigration,
	`SELECT 1;`, // retired legacy ce_sessions migration slot (preserves schema_version numbering)
	backupArtifactEvidenceMigration,
	composeOperationReceiptsMigration,
	composeTicketsMigration,
	postgresBackupSourceRevisionMigration,
	postgresPublicationMigration,
	tencentReceiptIdentityMigration,
	aliyunReceiptIdentityMigration,
	notificationSMSReceiptLookupMigration,
	mysqlBackupSourceRevisionMigration,
	composeTicketIssuerMigration,
	wave1aIdentityAndAuditMigration,
	nodeGroupsTagsMigration,
	pkiTablesMigration,
	metricsTsIndexMigration,
	acmeAccountsMigration,
	siteDomainsMigration,
	wave2aRuntimeSiteMigration,
	wave2bHostOpsMigration,
	wave2cAutomationAndContainerMigration,
	wave2dAlertingMigration,
	wave4aHATablesMigration,
	wave5aCEWorkloadsMigration,
	wave5bHostOpsMigration,
	nginxPathsMigration,
	hostAddressMigration, // 45
}

// pgMigrationOverrides provides clean ALTER TABLE PostgreSQL equivalents for
// the 5 legacy SQLite table-rebuild migrations that touch sqlite_sequence.
var pgMigrationOverrides = map[int]string{
	10: `ALTER TABLE notification_test_deliveries DROP CONSTRAINT IF EXISTS notification_test_deliveries_provider_check;
ALTER TABLE notification_test_deliveries ADD CONSTRAINT notification_test_deliveries_provider_check CHECK (provider IN ('wecom','feishu','dingtalk'));`,
	11: `ALTER TABLE notification_test_deliveries DROP CONSTRAINT IF EXISTS notification_test_deliveries_provider_check;
ALTER TABLE notification_test_deliveries ADD CONSTRAINT notification_test_deliveries_provider_check CHECK (provider IN ('wecom','feishu','dingtalk','telegram'));`,
	12: `ALTER TABLE notification_test_deliveries DROP CONSTRAINT IF EXISTS notification_test_deliveries_provider_check;
ALTER TABLE notification_test_deliveries ADD CONSTRAINT notification_test_deliveries_provider_check CHECK (provider IN ('wecom','feishu','dingtalk','telegram','smtp'));
ALTER TABLE notification_test_deliveries ADD COLUMN IF NOT EXISTS smtp_recipient_hint TEXT NOT NULL DEFAULT '';`,
	13: `ALTER TABLE notification_test_deliveries DROP CONSTRAINT IF EXISTS notification_test_deliveries_provider_check;
ALTER TABLE notification_test_deliveries ADD CONSTRAINT notification_test_deliveries_provider_check CHECK (provider IN ('wecom','feishu','dingtalk','telegram','smtp','aliyun_sms'));
ALTER TABLE notification_test_deliveries ADD COLUMN IF NOT EXISTS sms_recipient_hint TEXT NOT NULL DEFAULT '';
ALTER TABLE notification_test_deliveries ADD COLUMN IF NOT EXISTS sms_sign_name TEXT NOT NULL DEFAULT '';
ALTER TABLE notification_test_deliveries ADD COLUMN IF NOT EXISTS sms_template_code TEXT NOT NULL DEFAULT '';
ALTER TABLE notification_test_deliveries ADD COLUMN IF NOT EXISTS sms_params_json TEXT NOT NULL DEFAULT '';`,
	14: `ALTER TABLE notification_test_deliveries DROP CONSTRAINT IF EXISTS notification_test_deliveries_provider_check;
ALTER TABLE notification_test_deliveries ADD CONSTRAINT notification_test_deliveries_provider_check CHECK (provider IN ('wecom','feishu','dingtalk','telegram','smtp','aliyun_sms','tencent_sms'));
ALTER TABLE notification_test_deliveries ADD COLUMN IF NOT EXISTS sms_sdk_app_id TEXT NOT NULL DEFAULT '';
ALTER TABLE notification_test_deliveries ADD COLUMN IF NOT EXISTS sms_region TEXT NOT NULL DEFAULT '';`,
}

//go:embed v1_baseline_pg.sql
var pgBaselineSQL string

const pgBaselineVersion = 43

const (
	pgMigrationAdvisoryLockKey int64 = 746192837461
	pgServerQuotaLockKey       int64 = 746192837463
)

// CoreMigrationMeta reserves optional reversible downgrade metadata for future
// v44+ minor-version CE Core migrations. Automatic rollback on upgrade failure
// ALWAYS restores the verified pre-upgrade consistent snapshot rather than running DownSQL.
type CoreMigrationMeta struct {
	Version    int
	Name       string
	DownSQL    string
	Reversible bool
}

// coreMigrationMeta holds optional reversible metadata for v44+ migrations.
var coreMigrationMeta = map[int]CoreMigrationMeta{}

// CoreMigrationMetadata returns optional reversible metadata for a migration version, if any.
func CoreMigrationMetadata(version int) (CoreMigrationMeta, bool) {
	m, ok := coreMigrationMeta[version]
	return m, ok
}

// SchemaVersion returns the highest applied CE Core schema_version.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&v); err != nil {
		return 0, err
	}
	return v, nil
}

// testBeforeMigrationHook is an unexported test-only hook (always nil in
// production) invoked immediately before executing migration version (1-based)
// while holding the migration lock, allowing deterministic concurrency tests.
var testBeforeMigrationHook atomic.Pointer[func(version int)]

func (s *Store) migrate() error {
	ctx := context.Background()
	// Serialize migrations across both processes and connections:
	// - SQLite: in-process mutex + OS-level flock on "<dbPath>.migrate.lock"
	//   acquired BEFORE opening the pinned SQLite connection.
	// - PostgreSQL: session-level pg_advisory_lock pinned to a single physical
	//   connection with guaranteed pg_advisory_unlock on release.
	conn, release, err := s.db.AcquireMigrationLock(ctx, pgMigrationAdvisoryLockKey)
	if err != nil {
		return err
	}
	defer release()

	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)`); err != nil {
		return err
	}
	var v int
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&v); err != nil {
		return err
	}
	// On fresh PostgreSQL deployments (v == 0), apply the canonical final-state
	// v1_baseline_pg.sql in a single transaction instead of replaying legacy SQLite
	// table-rebuild migrations. Subsequent migrations (> pgBaselineVersion) run
	// sequentially via TranslateDDL.
	if s.db.Dialect() == platformdb.DialectPostgres && v == 0 && pgBaselineVersion <= len(migrations) {
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, pgBaselineSQL); err != nil {
			tx.Rollback()
			return fmt.Errorf("postgres baseline migration: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_version (version) VALUES (?)`, pgBaselineVersion); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		v = pgBaselineVersion
	}
	for i := v; i < len(migrations); i++ {
		if hook := testBeforeMigrationHook.Load(); hook != nil && *hook != nil {
			(*hook)(i + 1)
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		stmt := migrations[i]
		if stmt == nginxPathsMigration {
			if err := migrateNginxPaths(ctx, tx, s.db.Dialect()); err != nil {
				tx.Rollback()
				return fmt.Errorf("native nginx paths migration: %w", err)
			}
			stmt = "SELECT 1;"
		}
		if stmt == hostAddressMigration {
			if err := migrateHostAddresses(ctx, tx, s.db.Dialect()); err != nil {
				tx.Rollback()
				return fmt.Errorf("migration 45 host addresses: %w", err)
			}
			stmt = "SELECT 1;"
		}
		if s.db.Dialect() == platformdb.DialectPostgres {
			if override, ok := pgMigrationOverrides[i]; ok {
				stmt = override
			} else {
				stmt = platformdb.TranslateDDL(platformdb.DialectPostgres, stmt)
			}
		}
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_version (version) VALUES (?)`, i+1); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	s.wave1aReady = true
	return nil
}

// RandomToken returns a URL-safe random hex token of n bytes of entropy.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// HashToken hashes a high-entropy token for storage. Tokens are random, so a
// plain SHA-256 is sufficient (no need for a slow password hash).
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ---- users ----

type User struct {
	ID           int64  `json:"id"`
	OrgID        string `json:"org_id,omitempty"`
	Username     string `json:"username"`
	DisplayName  string `json:"display_name,omitempty"`
	Email        string `json:"email,omitempty"`
	Role         string `json:"role,omitempty"`
	Status       string `json:"status,omitempty"`
	IsAdminSeat  bool   `json:"is_admin_seat"`
	MFAEnabled   bool   `json:"mfa_enabled"`
	PasswordHash string `json:"-"`
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(ctx context.Context, username, passwordHash string) (*User, error) {
	id, err := s.db.InsertReturningID(ctx, `INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)`, "id",
		username, passwordHash, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	return &User{
		ID:           id,
		OrgID:        "default",
		Username:     username,
		Role:         "owner",
		Status:       "active",
		IsAdminSeat:  true,
		PasswordHash: passwordHash,
	}, nil
}

func (s *Store) SetPassword(ctx context.Context, username, passwordHash string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE username = ?`, passwordHash, username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	// Invalidate all existing sessions of that user.
	_, err = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = ?)`, username)
	return err
}

// ChangePassword updates a user's password and revokes all of that user's
// sessions except keepSession (the caller's own).
func (s *Store) ChangePassword(ctx context.Context, userID int64, passwordHash, keepSession string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash != ?`, userID, HashToken(keepSession)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) UserByUsername(ctx context.Context, username string) (*User, error) {
	u := &User{}
	var isAdminSeat, mfaEnabled int
	err := s.db.QueryRowContext(ctx, `SELECT id, org_id, username, display_name, email, role, status, is_admin_seat, mfa_enabled, password_hash FROM users WHERE username = ?`, username).
		Scan(&u.ID, &u.OrgID, &u.Username, &u.DisplayName, &u.Email, &u.Role, &u.Status, &isAdminSeat, &mfaEnabled, &u.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	u.IsAdminSeat = isAdminSeat == 1
	u.MFAEnabled = mfaEnabled == 1
	return u, err
}

// ---- sessions ----

func (s *Store) CreateSession(ctx context.Context, userID int64, ttl time.Duration) (string, error) {
	token := RandomToken(32)
	now := time.Now()
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)`,
		HashToken(token), userID, now.Add(ttl).Unix(), now.Unix())
	return token, err
}

func (s *Store) UserBySession(ctx context.Context, token string) (*User, error) {
	u := &User{}
	var isAdminSeat, mfaEnabled int
	err := s.db.QueryRowContext(ctx, `
		SELECT u.id, u.org_id, u.username, u.display_name, u.email, u.role, u.status, u.is_admin_seat, u.mfa_enabled, u.password_hash
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = ? AND s.expires_at > ? AND u.status = 'active'`, HashToken(token), time.Now().Unix()).
		Scan(&u.ID, &u.OrgID, &u.Username, &u.DisplayName, &u.Email, &u.Role, &u.Status, &isAdminSeat, &mfaEnabled, &u.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	u.IsAdminSeat = isAdminSeat == 1
	u.MFAEnabled = mfaEnabled == 1
	return u, err
}

func (s *Store) DeleteSession(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, HashToken(token))
	return err
}

func (s *Store) PurgeExpired(ctx context.Context) error {
	now := time.Now().UTC().Unix()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM enroll_tokens WHERE expires_at <= ?`, now); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM lockout_token_jtis WHERE expires_at <= ?`, now); err != nil {
		return err
	}
	return nil
}

// PurgeExpiredLockoutJTIs removes expired firewall lockout token JTIs.
func (s *Store) PurgeExpiredLockoutJTIs(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM lockout_token_jtis WHERE expires_at <= ?`, now.UTC().Unix())
	return err
}

// ---- enrollment tokens ----

func (s *Store) CreateEnrollToken(ctx context.Context, userID int64, ttl time.Duration) (string, time.Time, error) {
	token := RandomToken(24)
	exp := time.Now().Add(ttl)
	_, err := s.db.ExecContext(ctx, `INSERT INTO enroll_tokens (token_hash, created_by, expires_at) VALUES (?, ?, ?)`,
		HashToken(token), userID, exp.Unix())
	return token, exp, err
}

// ---- servers ----

type HostInfo struct {
	Addresses       HostAddresses `json:"-"`
	Hostname        string        `json:"hostname"`
	OS              string        `json:"os"`
	Platform        string        `json:"platform"`
	PlatformVersion string        `json:"platform_version"`
	KernelVersion   string        `json:"kernel_version"`
	Arch            string        `json:"arch"`
	CPUCores        uint32        `json:"cpu_cores"`
	MemTotal        uint64        `json:"mem_total"`
	IPAddrs         []string      `json:"ip_addrs"`
	AgentVersion    string        `json:"agent_version"`
	BootTime        int64         `json:"boot_time"`
	Capabilities    []string      `json:"capabilities,omitempty"`
}

type Server struct {
	HostAddresses
	OrgID              string   `json:"org_id,omitempty"`
	Mode               string   `json:"mode"`
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	GroupID            string   `json:"group_id"`
	Note               string   `json:"note"`
	SecretHash         string   `json:"-"`
	MTLSEnabled        bool     `json:"mtls_enabled"`
	ActiveCertSHA256   string   `json:"-"`
	Host               HostInfo `json:"host"`
	HostAddressSession string   `json:"-"`
	CreatedAt          int64    `json:"created_at"`
	LastSeenAt         *int64   `json:"last_seen_at"`
}

// ValidateEnrollToken performs a read-only check that token exists, has not
// been used, and has not expired. It never consumes the token.
func (s *Store) ValidateEnrollToken(ctx context.Context, token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM enroll_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		HashToken(token), time.Now().Unix(),
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// RegisterServer atomically consumes an enrollment token and creates a server
// record. Returns the new server and its plaintext secret.
func (s *Store) RegisterServer(ctx context.Context, token string, host HostInfo) (*Server, string, error) {
	return s.RegisterServerWithGuard(ctx, token, host, nil)
}

// RegisterServerWithGuard serializes host admission across all server-creation
// paths (agent registration and SSH server creation). When prepareGuard is
// non-nil, it resolves quota limits before starting the write transaction and
// validates the in-transaction server count before consuming the enroll token.
func (s *Store) RegisterServerWithGuard(ctx context.Context, token string, host HostInfo, prepareGuard func(context.Context) (func(used int) error, error)) (*Server, string, error) {
	s.serverAddMu.Lock()
	defer s.serverAddMu.Unlock()

	var checkUsage func(used int) error
	if prepareGuard != nil {
		var err error
		checkUsage, err = prepareGuard(ctx)
		if err != nil {
			return nil, "", err
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback()
	if err := tx.AdvisoryXactLock(ctx, pgServerQuotaLockKey); err != nil {
		return nil, "", err
	}

	now := time.Now().Unix()
	var tokenValid int
	if err := tx.QueryRowContext(ctx,
		`SELECT 1 FROM enroll_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		HashToken(token), now,
	).Scan(&tokenValid); errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrNotFound
	} else if err != nil {
		return nil, "", err
	}

	if checkUsage != nil {
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers`).Scan(&used); err != nil {
			return nil, "", err
		}
		if err := checkUsage(used); err != nil {
			return nil, "", err
		}
	}

	res, err := tx.ExecContext(ctx, `UPDATE enroll_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		now, HashToken(token), now)
	if err != nil {
		return nil, "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, "", ErrNotFound
	}

	hostJSON, _ := json.Marshal(host)
	secret := RandomToken(32)
	srv := &Server{
		HostAddresses: agentInventoryAddresses(host),
		Mode:          "agent",
		ID:            RandomToken(8),
		Name:          host.Hostname,
		Host:          host,
		CreatedAt:     now,
	}
	if srv.Name == "" {
		srv.Name = srv.ID
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO servers (id, name, secret_hash, host_json, created_at, mode, lan_ip, public_ip, public_ip_source) VALUES (?, ?, ?, ?, ?, 'agent', ?, ?, ?)`,
		srv.ID, srv.Name, HashToken(secret), string(hostJSON), srv.CreatedAt, srv.LANIP, srv.PublicIP, srv.PublicIPSource); err != nil {
		return nil, "", err
	}
	if err := tx.Commit(); err != nil {
		return nil, "", err
	}
	return srv, secret, nil
}

func scanServer(row interface{ Scan(...any) error }) (*Server, error) {
	srv := &Server{}
	var hostJSON string
	var lastSeen sql.NullInt64
	var groupID sql.NullString
	var mtlsEnabled int
	if err := row.Scan(&srv.ID, &srv.OrgID, &srv.Name, &srv.SecretHash, &hostJSON, &srv.CreatedAt, &lastSeen, &srv.Mode, &groupID, &mtlsEnabled, &srv.ActiveCertSHA256, &srv.Note,
		&srv.LANIP, &srv.PublicIP, &srv.PublicIPSource); err != nil {
		return nil, err
	}
	if srv.OrgID == "" {
		srv.OrgID = "default"
	}
	var host hostInventoryRow
	_ = json.Unmarshal([]byte(hostJSON), &host)
	srv.Host, srv.HostAddressSession = host.HostInfo, host.Session
	if srv.Mode == "agent" {
		srv.HostAddresses = withLegacyNICFallback(srv.HostAddresses, srv.Host)
	}
	if lastSeen.Valid {
		srv.LastSeenAt = &lastSeen.Int64
	}
	if groupID.Valid {
		srv.GroupID = groupID.String
	}
	srv.MTLSEnabled = mtlsEnabled == 1
	return srv, nil
}

const serverCols = `id, org_id, name, secret_hash, host_json, created_at, last_seen_at, mode, group_id, mtls_enabled, active_cert_sha256, note, lan_ip, public_ip, public_ip_source`

func (s *Store) GetServer(ctx context.Context, id string) (*Server, error) {
	srv, err := scanServer(s.db.QueryRowContext(ctx, `SELECT `+serverCols+` FROM servers WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return srv, err
}

func (s *Store) CountServers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers`).Scan(&n)
	return n, err
}

func (s *Store) ListServers(ctx context.Context) ([]*Server, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+serverCols+` FROM servers ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Server{}
	for rows.Next() {
		srv, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, srv)
	}
	return out, rows.Err()
}

// ListServersByOrg returns all servers belonging to orgID (defaulting empty to "default").
func (s *Store) ListServersByOrg(ctx context.Context, orgID string) ([]*Server, error) {
	if orgID == "" {
		orgID = "default"
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+serverCols+` FROM servers WHERE org_id = ? ORDER BY created_at`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Server{}
	for rows.Next() {
		srv, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, srv)
	}
	return out, rows.Err()
}

func (s *Store) UpdateServerHost(ctx context.Context, id string, host HostInfo) error {
	hostJSON, _ := json.Marshal(host)
	addresses := agentInventoryAddresses(host)
	_, err := s.db.ExecContext(ctx, `UPDATE servers SET host_json = ?, last_seen_at = ?, `+observedAddressAssignments+` WHERE id = ? AND mode='agent'`,
		string(hostJSON), time.Now().Unix(), addresses.LANIP, addresses.PublicIP, addresses.PublicIPSource, id)
	return err
}

func (s *Store) TouchServer(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE servers SET last_seen_at = ? WHERE id = ? AND mode='agent'`, time.Now().Unix(), id)
	return err
}

func (s *Store) RenameServer(ctx context.Context, id, name string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE servers SET name = ? WHERE id = ? AND mode='agent'`, name, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteServer(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM servers WHERE id = ? AND mode='agent'`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
