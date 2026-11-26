package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/bcrypt"

	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	setupdomain "opshub/internal/modules/setup/domain"
	platformconfig "opshub/internal/platform/config"
	platformdb "opshub/internal/platform/db"
	platformsecret "opshub/internal/platform/secret"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

const SetupLockFileName = "setup.lock"

// HandlerSwapper atomically swaps the live HTTP handler upon setup completion.
type HandlerSwapper interface {
	Swap(h http.Handler)
}

// Config configures the Setup Mode application service.
type Config struct {
	DataDir                string
	Edition                string
	Version                string
	Commit                 string
	CurrentListen          string
	CurrentDomain          string
	CurrentTLSCert         string
	CurrentTLSKey          string
	ExitAfterSetup         bool
	SecretBox              *secret.Box
	Token                  *TokenManager
	LicenseVerifier        entitlementdomain.LicenseVerifier
	ApplyEditionMigrations func(ctx context.Context, db *platformdb.DB) error
	ActivateNormalMode     func(ctx context.Context, resolved *platformconfig.ResolvedConfig) (http.Handler, error)
	OnRestartRequired      func()
	Swapper                HandlerSwapper
	Logger                 *slog.Logger
	Now                    func() time.Time
}

// Service orchestrates database connectivity probes and atomic first-time setup.
type Service struct {
	cfg       Config
	mu        sync.Mutex
	completed atomic.Bool
}

// NewService constructs a Setup Mode Service.
func NewService(cfg Config) *Service {
	if cfg.Edition == "" {
		cfg.Edition = "ce"
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.LicenseVerifier == nil {
		cfg.LicenseVerifier = entitlementdomain.NewEd25519LicenseVerifier(nil)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Service{cfg: cfg}
}

// IsCompleted reports whether setup has completed in this process.
func (s *Service) IsCompleted() bool {
	if s == nil {
		return true
	}
	return s.completed.Load()
}

// Edition returns the compile-time edition ("ce" or "ee").
func (s *Service) Edition() string {
	if s == nil || s.cfg.Edition == "" {
		return "ce"
	}
	return s.cfg.Edition
}

// Version returns version and commit strings for /api/version in Setup Mode.
func (s *Service) Version() (string, string) {
	if s == nil {
		return "dev", "unknown"
	}
	return s.cfg.Version, s.cfg.Commit
}

// VerifyToken checks X-Setup-Token with constant-time compare + IP rate limiting.
func (s *Service) VerifyToken(clientIP, token string) error {
	if s.IsCompleted() {
		return setupdomain.ErrSetupAlreadyCompleted
	}
	return s.cfg.Token.Verify(clientIP, token)
}

// TestDB probes connectivity, write permissions, server version (PG >= 14),
// and existing OpsHub user records without mutating schema or credentials.
func (s *Service) TestDB(ctx context.Context, in setupdomain.DBConfigInput) (*setupdomain.TestDBResult, error) {
	if s.IsCompleted() {
		return nil, setupdomain.ErrSetupAlreadyCompleted
	}
	driver, sqlitePath, pgDSN, err := setupdomain.NormalizeAndValidateDBInput(s.cfg.DataDir, in)
	if err != nil {
		return nil, err
	}
	if driver == "sqlite" {
		return s.testSQLite(ctx, sqlitePath)
	}
	return s.testPostgres(ctx, pgDSN)
}

func (s *Service) testSQLite(ctx context.Context, dbPath string) (*setupdomain.TestDBResult, error) {
	if info, err := os.Stat(dbPath); err == nil && info.IsDir() {
		return nil, &setupdomain.ValidationError{Field: "database.sqlite_path", Message: "sqlite_path points to a directory"}
	}
	parentDir := filepath.Dir(dbPath)
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return &setupdomain.TestDBResult{
			OK:       false,
			Driver:   "sqlite",
			Writable: false,
			Message:  fmt.Sprintf("cannot create database directory: %v", err),
		}, nil
	}
	// Verify directory writability with an ephemeral probe file.
	probe, err := os.CreateTemp(parentDir, ".opshub-setup-probe-*")
	if err != nil {
		return &setupdomain.TestDBResult{
			OK:       false,
			Driver:   "sqlite",
			Writable: false,
			Message:  fmt.Sprintf("database directory is not writable: %v", err),
		}, nil
	}
	probeName := probe.Name()
	_ = probe.Close()
	_ = os.Remove(probeName)

	hasExisting := false
	existingUsers := 0
	secretKeyCompatible := true
	msg := "SQLite path is writable and ready"
	if info, err := os.Stat(dbPath); err == nil && info.Size() > 0 {
		hasExisting = true
		cnt, keyOK, perr := probeSQLiteExistingState(ctx, dbPath, s.cfg.SecretBox)
		if perr != nil {
			return &setupdomain.TestDBResult{
				OK:                  false,
				Driver:              "sqlite",
				Writable:            true,
				HasExistingData:     true,
				SecretKeyCompatible: false,
				Message:             fmt.Sprintf("existing file is not a readable SQLite database: %v", perr),
			}, nil
		}
		existingUsers = cnt
		secretKeyCompatible = keyOK
		if !secretKeyCompatible {
			msg = "existing OpsHub encrypted records cannot be decrypted with current master key; configure the original OPSHUB_SECRET_KEY or copy the original secret.key before adopting this database"
		}
	}

	return &setupdomain.TestDBResult{
		OK:                  true,
		Driver:              "sqlite",
		ServerVersion:       "SQLite 3 (embedded)",
		Writable:            true,
		HasExistingData:     hasExisting || existingUsers > 0,
		ExistingUsersCount:  existingUsers,
		SecretKeyCompatible: secretKeyCompatible,
		Message:             msg,
	}, nil
}

func probeSQLiteExistingState(ctx context.Context, dbPath string, box *secret.Box) (userCount int, secretKeyCompatible bool, err error) {
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(3000)", dbPath)
	raw, err := sql.Open("sqlite", dsn)
	if err != nil {
		return 0, false, err
	}
	defer raw.Close()

	var tbl string
	qerr := raw.QueryRowContext(pctx, `SELECT name FROM sqlite_master WHERE type='table' AND name='users'`).Scan(&tbl)
	if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
		return 0, false, qerr
	}
	if qerr == nil {
		if err := raw.QueryRowContext(pctx, `SELECT COUNT(*) FROM users`).Scan(&userCount); err != nil {
			return 0, false, err
		}
	}
	compatible := probeSecretKeyCompatibility(pctx, raw, platformdb.DialectSQLite, box)
	return userCount, compatible, nil
}

func tableExistsInRawDB(ctx context.Context, raw *sql.DB, dialect platformdb.Dialect, table string) bool {
	if dialect == platformdb.DialectPostgres {
		var reg sql.NullString
		err := raw.QueryRowContext(ctx, `SELECT to_regclass($1)`, table).Scan(&reg)
		return err == nil && reg.Valid && reg.String != ""
	}
	var name string
	err := raw.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
	return err == nil && name != ""
}

// probeSecretKeyCompatibility samples existing encrypted columns across core
// OpsHub tables (pki_authorities, db_instances, sites, ssh_connections,
// user_mfa_secrets) and checks whether the active secret.Box can decrypt them.
// Returns true when no encrypted records exist or all sampled records decrypt
// cleanly; returns false on any decryption/authentication failure without ever
// exposing ciphertext or key material.
func probeSecretKeyCompatibility(ctx context.Context, raw *sql.DB, dialect platformdb.Dialect, box *secret.Box) bool {
	if raw == nil || box == nil {
		return true
	}

	// 1. pki_authorities.key_enc (enc:bound:v1: — present on every initialized OpsHub DB)
	if tableExistsInRawDB(ctx, raw, dialect, "pki_authorities") {
		rows, err := raw.QueryContext(ctx, `SELECT id, org_id, key_enc, revision, key_version FROM pki_authorities WHERE key_enc LIKE 'enc:bound:v1:%' LIMIT 3`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var id, orgID, keyEnc string
				var rev, kv int64
				if err := rows.Scan(&id, &orgID, &keyEnc, &rev, &kv); err != nil {
					continue
				}
				if orgID == "" {
					orgID = "default"
				}
				b := secret.Binding{
					Purpose:  fmt.Sprintf("pki_authority.kv%d", kv),
					ServerID: orgID + "_" + id,
					Revision: rev,
				}
				if _, derr := box.DecryptBound(b, keyEnc); derr != nil {
					return false
				}
			}
		}
	}

	// 2. db_instances.password (enc:v1:)
	if tableExistsInRawDB(ctx, raw, dialect, "db_instances") {
		rows, err := raw.QueryContext(ctx, `SELECT password FROM db_instances WHERE password LIKE 'enc:v1:%' LIMIT 3`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var enc string
				if err := rows.Scan(&enc); err != nil {
					continue
				}
				if _, derr := box.Decrypt(enc); derr != nil {
					return false
				}
			}
		}
	}

	// 3. sites.key_pem (enc:v1:)
	if tableExistsInRawDB(ctx, raw, dialect, "sites") {
		rows, err := raw.QueryContext(ctx, `SELECT key_pem FROM sites WHERE key_pem LIKE 'enc:v1:%' LIMIT 3`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var enc string
				if err := rows.Scan(&enc); err != nil {
					continue
				}
				if _, derr := box.Decrypt(enc); derr != nil {
					return false
				}
			}
		}
	}

	// 4. ssh_connections.encrypted_credential (enc:bound:v1:)
	if tableExistsInRawDB(ctx, raw, dialect, "ssh_connections") {
		rows, err := raw.QueryContext(ctx, `SELECT server_id, encrypted_credential, revision FROM ssh_connections WHERE encrypted_credential LIKE 'enc:bound:v1:%' LIMIT 3`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var serverID, enc string
				var rev int64
				if err := rows.Scan(&serverID, &enc, &rev); err != nil {
					continue
				}
				b := secret.Binding{
					Purpose:  "opshub.ssh-connection.v1",
					ServerID: serverID,
					Revision: rev,
				}
				if _, derr := box.DecryptBound(b, enc); derr != nil {
					return false
				}
			}
		}
	}

	// 5. user_mfa_secrets.secret_enc (enc:v2:)
	if tableExistsInRawDB(ctx, raw, dialect, "user_mfa_secrets") {
		if pbox, err := platformsecret.FromAEAD(box.AEAD()); err == nil {
			rows, qerr := raw.QueryContext(ctx, `SELECT user_id, secret_enc, revision FROM user_mfa_secrets WHERE secret_enc LIKE 'enc:v2:%' LIMIT 3`)
			if qerr == nil {
				defer rows.Close()
				for rows.Next() {
					var userID, rev int64
					var enc string
					if err := rows.Scan(&userID, &enc, &rev); err != nil {
						continue
					}
					aad, aerr := platformsecret.FormatAAD("user_mfa_secrets", strconv.FormatInt(userID, 10), "secret_enc", rev)
					if aerr != nil {
						continue
					}
					if _, derr := pbox.DecryptBound(aad, enc); derr != nil {
						return false
					}
				}
			}
		}
	}

	// 6. notification_channels.encrypted_config (enc:bound:v1:)
	if tableExistsInRawDB(ctx, raw, dialect, "notification_channels") {
		rows, err := raw.QueryContext(ctx, `SELECT id, provider, revision, encrypted_config FROM notification_channels WHERE encrypted_config LIKE 'enc:bound:v1:%' LIMIT 3`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var id, provider, enc string
				var rev int64
				if err := rows.Scan(&id, &provider, &rev, &enc); err != nil {
					continue
				}
				b := secret.Binding{
					Purpose:  "opshub.notification." + provider + ".v1",
					ServerID: id,
					Revision: rev,
				}
				if _, derr := box.DecryptBound(b, enc); derr != nil {
					return false
				}
			}
		}
	}

	// 7. backup_storages.config (enc:v1: stored directly or inside config JSON)
	if tableExistsInRawDB(ctx, raw, dialect, "backup_storages") {
		rows, err := raw.QueryContext(ctx, `SELECT config FROM backup_storages WHERE config LIKE '%enc:v1:%' LIMIT 3`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var cfg string
				if err := rows.Scan(&cfg); err != nil {
					continue
				}
				if strings.HasPrefix(cfg, "enc:v1:") {
					if _, derr := box.Decrypt(cfg); derr != nil {
						return false
					}
					continue
				}
				// Extract any embedded "enc:v1:<base64>" token inside JSON config.
				if idx := strings.Index(cfg, "enc:v1:"); idx >= 0 {
					sub := cfg[idx:]
					if end := strings.IndexAny(sub, "\" \t\r\n,}"); end > 0 {
						sub = sub[:end]
					}
					if _, derr := box.Decrypt(sub); derr != nil {
						return false
					}
				}
			}
		}
	}

	return true
}

func (s *Service) testPostgres(ctx context.Context, dsn string) (*setupdomain.TestDBResult, error) {
	redacted := platformdb.RedactDSN(dsn)
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	raw, err := sql.Open("pgx", dsn)
	if err != nil {
		return &setupdomain.TestDBResult{
			OK:      false,
			Driver:  "postgres",
			Message: fmt.Sprintf("failed to open postgres (%s): %s", redacted, sanitizePGError(err, dsn)),
		}, nil
	}
	defer raw.Close()
	raw.SetMaxOpenConns(2)

	if err := raw.PingContext(pctx); err != nil {
		return &setupdomain.TestDBResult{
			OK:      false,
			Driver:  "postgres",
			Message: fmt.Sprintf("cannot connect to postgres (%s): %s", redacted, sanitizePGError(err, dsn)),
		}, nil
	}

	var serverVer, verNumStr string
	if err := raw.QueryRowContext(pctx, `SHOW server_version`).Scan(&serverVer); err != nil {
		return &setupdomain.TestDBResult{
			OK:      false,
			Driver:  "postgres",
			Message: fmt.Sprintf("failed to query server_version: %s", sanitizePGError(err, dsn)),
		}, nil
	}
	if err := raw.QueryRowContext(pctx, `SHOW server_version_num`).Scan(&verNumStr); err == nil {
		if verNum, perr := strconv.Atoi(strings.TrimSpace(verNumStr)); perr == nil {
			major := verNum / 10000
			if major < setupdomain.MinPostgresMajorVersion {
				return &setupdomain.TestDBResult{
					OK:            false,
					Driver:        "postgres",
					ServerVersion: serverVer,
					Message:       fmt.Sprintf("PostgreSQL %d+ is required (connected to %s)", setupdomain.MinPostgresMajorVersion, serverVer),
				}, nil
			}
		}
	}

	// Verify schema CREATE permission and temp table creation.
	var canCreate bool
	if err := raw.QueryRowContext(pctx, `SELECT has_schema_privilege(current_user, current_schema(), 'CREATE')`).Scan(&canCreate); err != nil || !canCreate {
		msg := "current PostgreSQL user lacks CREATE privilege on target schema"
		if err != nil {
			msg = fmt.Sprintf("failed to check CREATE privilege: %s", sanitizePGError(err, dsn))
		}
		return &setupdomain.TestDBResult{
			OK:            false,
			Driver:        "postgres",
			ServerVersion: serverVer,
			Writable:      false,
			Message:       msg,
		}, nil
	}
	if _, err := raw.ExecContext(pctx, `CREATE TEMP TABLE _opshub_setup_probe (id INT); DROP TABLE _opshub_setup_probe;`); err != nil {
		return &setupdomain.TestDBResult{
			OK:            false,
			Driver:        "postgres",
			ServerVersion: serverVer,
			Writable:      false,
			Message:       fmt.Sprintf("failed temp table write test: %s", sanitizePGError(err, dsn)),
		}, nil
	}

	var regClass sql.NullString
	existingUsers := 0
	hasExisting := false
	if err := raw.QueryRowContext(pctx, `SELECT to_regclass('users')`).Scan(&regClass); err == nil && regClass.Valid && regClass.String != "" {
		hasExisting = true
		if err := raw.QueryRowContext(pctx, `SELECT COUNT(*) FROM users`).Scan(&existingUsers); err != nil {
			return &setupdomain.TestDBResult{
				OK:            false,
				Driver:        "postgres",
				ServerVersion: serverVer,
				Writable:      true,
				Message:       fmt.Sprintf("failed to inspect existing users table: %s", sanitizePGError(err, dsn)),
			}, nil
		}
	}
	var tableCount int
	if err := raw.QueryRowContext(pctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'`).Scan(&tableCount); err == nil && tableCount > 0 {
		hasExisting = true
	}

	secretKeyCompatible := true
	msg := "PostgreSQL connection and permissions verified"
	if hasExisting || existingUsers > 0 {
		secretKeyCompatible = probeSecretKeyCompatibility(pctx, raw, platformdb.DialectPostgres, s.cfg.SecretBox)
		if !secretKeyCompatible {
			msg = "existing OpsHub encrypted records cannot be decrypted with current master key; configure the original OPSHUB_SECRET_KEY or copy the original secret.key before adopting this database"
		}
	}

	return &setupdomain.TestDBResult{
		OK:                  true,
		Driver:              "postgres",
		ServerVersion:       serverVer,
		Writable:            true,
		HasExistingData:     hasExisting || existingUsers > 0,
		ExistingUsersCount:  existingUsers,
		SecretKeyCompatible: secretKeyCompatible,
		Message:             msg,
	}, nil
}

func sanitizePGError(err error, dsn string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	redacted := platformdb.RedactDSN(dsn)
	if dsn != "" && strings.Contains(msg, dsn) {
		msg = strings.ReplaceAll(msg, dsn, redacted)
	}
	return platformdb.RedactDSN(msg)
}

// Complete executes the full first-time setup transaction under an exclusive
// <dataDir>/setup.lock flock, persists encrypted config.yaml, cleans up
// setup.token, and atomically swaps in Normal Mode (or schedules graceful restart).
func (s *Service) Complete(ctx context.Context, req setupdomain.CompleteRequest) (*setupdomain.CompleteResult, error) {
	if s.IsCompleted() {
		return nil, setupdomain.ErrSetupAlreadyCompleted
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.IsCompleted() {
		return nil, setupdomain.ErrSetupAlreadyCompleted
	}

	if err := os.MkdirAll(s.cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("setup: ensure data dir: %w", err)
	}
	lockPath := filepath.Join(s.cfg.DataDir, SetupLockFileName)
	unlockFile, err := acquireSetupFileLock(ctx, lockPath)
	if err != nil {
		return nil, fmt.Errorf("setup: acquire setup lock: %w", err)
	}
	defer unlockFile()

	// Re-check persisted config.yaml after acquiring flock.
	if existingCfg, lerr := platformconfig.Load(s.cfg.DataDir); lerr == nil && existingCfg != nil && existingCfg.Initialized {
		s.completed.Store(true)
		return nil, setupdomain.ErrSetupAlreadyCompleted
	}

	// 1. Validate request fields before touching any DB or disk state.
	// [P0-3] When adopting an existing OpsHub database, defer credential validation
	// until we verify whether existingUsers > 0 (allowing empty admin fields when
	// adopting existing accounts, while still requiring valid credentials if empty).
	driver, sqlitePath, pgDSN, err := setupdomain.NormalizeAndValidateDBInput(s.cfg.DataDir, req.Database)
	if err != nil {
		return nil, err
	}
	if !req.AdoptsExistingDB() {
		if err := setupdomain.ValidateAdminCredentials(req.AdminUsername, req.AdminPassword); err != nil {
			return nil, err
		}
	}
	if err := setupdomain.ValidatePanelName(req.PanelName); err != nil {
		return nil, err
	}

	// 2. Pre-verify optional EE license BEFORE mutating the database so an
	// invalid or expired .lic leaves zero partial state and can be retried cleanly.
	licenseToken := strings.TrimSpace(req.LicenseToken)
	if licenseToken != "" {
		verified, verr := s.cfg.LicenseVerifier.Verify(licenseToken, s.cfg.Now())
		if verr != nil {
			return nil, &setupdomain.ValidationError{
				Field:   "license_token",
				Message: "invalid or malformed license token signature",
			}
		}
		if verified.Status == entitlementdomain.LicenseExpired {
			return nil, &setupdomain.ValidationError{
				Field:   "license_token",
				Message: "license token has already expired",
			}
		}
	}

	// 3. Pre-check target DB for existing users, non-empty tables, and master key compatibility BEFORE running migrations/writes.
	preExistingUsers := 0
	if driver == "sqlite" {
		if info, serr := os.Stat(sqlitePath); serr == nil && !info.IsDir() && info.Size() > 0 {
			existingUsers, keyOK, perr := probeSQLiteExistingState(ctx, sqlitePath, s.cfg.SecretBox)
			if perr != nil {
				return nil, &setupdomain.ValidationError{
					Field:   "database.sqlite_path",
					Message: fmt.Sprintf("existing sqlite file is unreadable: %v", perr),
				}
			}
			preExistingUsers = existingUsers
			if existingUsers > 0 {
				if !req.AdoptsExistingDB() {
					return nil, &setupdomain.DBNotEmptyError{ExistingUsersCount: existingUsers}
				}
				if !keyOK {
					return nil, setupdomain.ErrSecretKeyMismatch
				}
			} else {
				if !keyOK {
					return nil, setupdomain.ErrSecretKeyMismatch
				}
				if !req.AdoptsExistingDB() {
					return nil, &setupdomain.ValidationError{
						Field:   "database",
						Message: "target SQLite database is not empty; choose an empty path or confirm adopting existing data",
					}
				}
			}
		}
	} else {
		testRes, terr := s.testPostgres(ctx, pgDSN)
		if terr != nil {
			return nil, terr
		}
		if !testRes.OK {
			return nil, &setupdomain.ValidationError{
				Field:   "database",
				Message: testRes.Message,
			}
		}
		preExistingUsers = testRes.ExistingUsersCount
		if testRes.ExistingUsersCount > 0 {
			if !req.AdoptsExistingDB() {
				return nil, &setupdomain.DBNotEmptyError{ExistingUsersCount: testRes.ExistingUsersCount}
			}
			if !testRes.SecretKeyCompatible {
				return nil, setupdomain.ErrSecretKeyMismatch
			}
		} else if testRes.HasExistingData {
			if !testRes.SecretKeyCompatible {
				return nil, setupdomain.ErrSecretKeyMismatch
			}
			if !req.AdoptsExistingDB() {
				return nil, &setupdomain.ValidationError{
					Field:   "database",
					Message: "target PostgreSQL schema already contains existing tables; choose an empty database or confirm adopting existing data",
				}
			}
		}
	}

	// [P0-3] If target DB has zero users (even if caller set adopt_existing_data=true),
	// we MUST have valid initial owner credentials before running migrations.
	if preExistingUsers == 0 {
		if err := setupdomain.ValidateAdminCredentials(req.AdminUsername, req.AdminPassword); err != nil {
			return nil, err
		}
	}

	// 4. Open target store (runs all CE Core migrations under migration lock).
	if driver == "sqlite" {
		if err := os.MkdirAll(filepath.Dir(sqlitePath), 0o700); err != nil {
			return nil, fmt.Errorf("setup: create sqlite parent dir: %w", err)
		}
	}
	storeCfg := store.Config{
		Driver: platformdb.Dialect(driver),
		DSN:    sqlitePath,
	}
	if driver == "postgres" {
		storeCfg.DSN = pgDSN
	}
	st, err := store.OpenWithConfig(storeCfg)
	if err != nil {
		return nil, fmt.Errorf("setup: open & migrate database: %s", sanitizePGError(err, pgDSN))
	}

	// Apply EE migrations when built with -tags ee (no-op in CE).
	if s.cfg.ApplyEditionMigrations != nil {
		if err := s.cfg.ApplyEditionMigrations(ctx, st.PlatformDB()); err != nil {
			_ = st.Close()
			return nil, fmt.Errorf("setup: apply edition migrations: %w", err)
		}
	}

	// 5. Re-verify user count after opening store; NEVER overwrite existing admins.
	existingUsers, err := st.CountUsers(ctx)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("setup: check users: %w", err)
	}
	if existingUsers > 0 && !req.AdoptsExistingDB() {
		_ = st.Close()
		return nil, &setupdomain.DBNotEmptyError{ExistingUsersCount: existingUsers}
	}
	if existingUsers == 0 {
		hash, herr := bcrypt.GenerateFromPassword([]byte(req.AdminPassword), bcrypt.DefaultCost)
		if herr != nil {
			_ = st.Close()
			return nil, fmt.Errorf("setup: hash password: %w", herr)
		}
		if _, cerr := st.CreateUser(ctx, strings.TrimSpace(req.AdminUsername), string(hash)); cerr != nil {
			_ = st.Close()
			return nil, fmt.Errorf("setup: create owner admin: %w", cerr)
		}
	}

	// 6. Optional panel display name persisted into system_settings.
	// [P2-3] Never overwrite existing GeneralSettings when adopting a populated OpsHub database.
	if existingUsers == 0 {
		if panelName := strings.TrimSpace(req.PanelName); panelName != "" {
			gs := store.DefaultGeneralSettings()
			gs.PanelName = panelName
			if _, serr := st.SaveGeneralSettings(ctx, "default", gs); serr != nil {
				_ = st.Close()
				return nil, fmt.Errorf("setup: save panel name: %w", serr)
			}
		}
	}

	// 7. Optional EE license activation via formal entitlement service.
	if licenseToken != "" {
		entAdapter := entitlementinfra.NewStoreAdapter(st)
		entSvc := entitlementapp.NewService(
			entitlementapp.Config{Version: s.cfg.Version, Now: s.cfg.Now},
			s.cfg.LicenseVerifier,
			entAdapter,
			entAdapter,
		)
		actor := entitlementdomain.ActorSnapshot{
			OrgID:       "default",
			Role:        "owner",
			Permissions: []string{"*"},
		}
		if _, lerr := entSvc.InstallLicense(ctx, licenseToken, actor); lerr != nil {
			_ = st.Close()
			return nil, &setupdomain.ValidationError{
				Field:   "license_token",
				Message: lerr.Error(),
			}
		}
	}

	if err := st.Close(); err != nil {
		return nil, fmt.Errorf("setup: close setup store: %w", err)
	}

	// 8. Compute effective listener/TLS settings and whether restart is required.
	effListen := s.cfg.CurrentListen
	effDomain := s.cfg.CurrentDomain
	effTLSCert := s.cfg.CurrentTLSCert
	effTLSKey := s.cfg.CurrentTLSKey
	restartRequired := s.cfg.ExitAfterSetup

	if v := strings.TrimSpace(req.Listen); v != "" && v != effListen {
		effListen = v
		restartRequired = true
	}
	if v := strings.TrimSpace(req.Domain); v != "" && v != effDomain {
		effDomain = v
		restartRequired = true
	}
	if v := strings.TrimSpace(req.TLSCert); v != "" && v != effTLSCert {
		effTLSCert = v
		restartRequired = true
	}
	if v := strings.TrimSpace(req.TLSKey); v != "" && v != effTLSKey {
		effTLSKey = v
		restartRequired = true
	}

	completedAt := s.cfg.Now().UTC().Format(time.RFC3339)
	serverCfg := platformconfig.ServerConfig{
		Version:          platformconfig.CurrentVersion,
		Initialized:      true,
		Listen:           effListen,
		Domain:           effDomain,
		TLSCert:          effTLSCert,
		TLSKey:           effTLSKey,
		SetupCompletedAt: completedAt,
		Database: platformconfig.DatabaseConfig{
			Driver:     driver,
			SQLitePath: sqlitePath,
		},
	}

	// 9. Atomically persist config.yaml (with PG DSN encrypted via EncryptBound).
	if err := platformconfig.SaveAtomic(s.cfg.DataDir, serverCfg, s.cfg.SecretBox, pgDSN); err != nil {
		return nil, fmt.Errorf("setup: persist config.yaml: %w", err)
	}

	// 10. Hot-swap Normal Mode runtime when no restart is required.
	if !restartRequired && s.cfg.ActivateNormalMode != nil {
		resolved := &platformconfig.ResolvedConfig{
			DataDir:           s.cfg.DataDir,
			Version:           serverCfg.Version,
			Initialized:       true,
			Listen:            effListen,
			Domain:            effDomain,
			TLSCert:           effTLSCert,
			TLSKey:            effTLSKey,
			DBDriver:          driver,
			DBDSN:             sqlitePath,
			SQLitePath:        sqlitePath,
			SetupCompletedAt:  completedAt,
			ConfigFileExists:  true,
			ConfigInitialized: true,
		}
		if driver == "postgres" {
			resolved.DBDSN = pgDSN
		}
		normalHandler, err := s.cfg.ActivateNormalMode(ctx, resolved)
		if err != nil {
			// Roll back config.yaml so the user can diagnose and retry setup.
			_ = os.Remove(platformconfig.ConfigPath(s.cfg.DataDir))
			return nil, fmt.Errorf("setup: activate normal runtime: %w", err)
		}
		if s.cfg.Swapper != nil && normalHandler != nil {
			s.cfg.Swapper.Swap(normalHandler)
		}
	}

	// 11. Permanently close Setup Mode and delete <dataDir>/setup.token.
	s.completed.Store(true)
	if err := s.cfg.Token.Cleanup(); err != nil {
		s.cfg.Logger.Warn("failed to remove setup.token after completion", "error", err)
	}

	if restartRequired && s.cfg.OnRestartRequired != nil {
		time.AfterFunc(500*time.Millisecond, s.cfg.OnRestartRequired)
	}

	return &setupdomain.CompleteResult{
		Initialized:     true,
		RestartRequired: restartRequired,
		Redirect:        "/login",
	}, nil
}
