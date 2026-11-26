// Package config manages OpsHub server's persistent encrypted configuration
// (<dataDir>/config.yaml), 4-level configuration precedence resolution,
// Setup Mode vs Normal Mode startup decisions, and upgrade-state startup guards.
package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	platformdb "opshub/internal/platform/db"
	platformsecret "opshub/internal/platform/secret"
	"opshub/internal/server/secret"
)

const (
	// CurrentVersion is the schema version written to <dataDir>/config.yaml.
	CurrentVersion = 1

	// FileName is the canonical configuration filename inside <dataDir>.
	FileName = "config.yaml"

	// DefaultListenHTTP is the default HTTP listen address when no domain is configured.
	DefaultListenHTTP = ":8080"

	// DefaultListenHTTPS is the default HTTPS listen address when --domain is configured.
	DefaultListenHTTPS = ":443"

	dsnAADTable  = "server_config"
	dsnAADID     = "system"
	dsnAADColumn = "db_dsn"
	dsnAADRev    = 1
)

var (
	// ErrConfigNotFound is returned when <dataDir>/config.yaml does not exist.
	ErrConfigNotFound = errors.New("config: config.yaml not found")
	// ErrUnsupportedDriver is returned when a driver other than sqlite or postgres is requested.
	ErrUnsupportedDriver = errors.New("config: unsupported database driver (only sqlite and postgres are supported)")
	// ErrSecretBoxRequired is returned when encrypting or decrypting dsn_enc without a SecretBox.
	ErrSecretBoxRequired = errors.New("config: secret box is required for encrypted DSN")
)

// DatabaseConfig represents the persisted database section of config.yaml.
// PostgreSQL credentials are NEVER stored in plaintext; DSNEnc holds the
// AES-256-GCM AAD-bound ciphertext ("enc:v2:...").
type DatabaseConfig struct {
	Driver     string `yaml:"driver" json:"driver"`
	SQLitePath string `yaml:"sqlite_path,omitempty" json:"sqlite_path,omitempty"`
	DSNEnc     string `yaml:"dsn_enc,omitempty" json:"dsn_enc,omitempty"`
}

// ServerConfig is the on-disk YAML representation of <dataDir>/config.yaml.
type ServerConfig struct {
	Version          int            `yaml:"version" json:"version"`
	Initialized      bool           `yaml:"initialized" json:"initialized"`
	Listen           string         `yaml:"listen,omitempty" json:"listen,omitempty"`
	Domain           string         `yaml:"domain,omitempty" json:"domain,omitempty"`
	TLSCert          string         `yaml:"tls_cert,omitempty" json:"tls_cert,omitempty"`
	TLSKey           string         `yaml:"tls_key,omitempty" json:"tls_key,omitempty"`
	Database         DatabaseConfig `yaml:"database" json:"database"`
	SetupCompletedAt string         `yaml:"setup_completed_at,omitempty" json:"setup_completed_at,omitempty"`
}

// ResolvedConfig is the runtime-ready effective configuration after applying
// 4-level precedence (explicit CLI flags > env vars > config.yaml > defaults)
// and decrypting any stored database.dsn_enc.
type ResolvedConfig struct {
	DataDir          string
	Version          int
	Initialized      bool
	Listen           string
	Domain           string
	TLSCert          string
	TLSKey           string
	DBDriver         string
	DBDSN            string
	SQLitePath       string
	AutoInit         bool
	ExitAfterSetup   bool
	AdminPassword    string
	SetupCompletedAt string
	// Metadata tracking where configuration came from for mode decisions.
	ConfigFileExists  bool
	ConfigInitialized bool
	ExplicitDBDriver  bool
	ExplicitDBDSN     bool
}

// SafeSummary returns a log-safe string representation with any DB password redacted.
func (r ResolvedConfig) SafeSummary() string {
	return fmt.Sprintf("driver=%s dsn=%s listen=%s domain=%s initialized=%t",
		r.DBDriver, platformdb.RedactDSN(r.DBDSN), r.Listen, r.Domain, r.Initialized)
}

// CLIInput captures parsed CLI flags and the set of flags explicitly passed by
// the caller (populated via flag.FlagSet.Visit).
type CLIInput struct {
	DataDir        string
	Listen         string
	Domain         string
	TLSCert        string
	TLSKey         string
	DBDriver       string
	DBDSN          string
	AutoInit       bool
	ExitAfterSetup bool
	ExplicitFlags  map[string]bool
}

// StartupMode identifies whether opshub-server boots into Setup Mode or Normal Mode.
type StartupMode string

const (
	ModeSetup  StartupMode = "setup"
	ModeNormal StartupMode = "normal"
)

// StartupDecision summarizes the deterministic Setup vs Normal Mode outcome.
type StartupDecision struct {
	Mode                   StartupMode
	Reason                 string
	AutoInit               bool
	BackfillConfig         bool
	ExistingExternalPGUser bool
}

// ConfigPath returns the canonical path to <dataDir>/config.yaml.
func ConfigPath(dataDir string) string {
	return filepath.Join(dataDir, FileName)
}

// NormalizeDriver validates and canonicalizes a DB driver name.
// Strictly accepts only "sqlite" and "postgres" (plus "postgresql"/"pgx" aliases).
// Any other value (including "mysql") returns ErrUnsupportedDriver.
func NormalizeDriver(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	switch d {
	case "", string(platformdb.DialectSQLite):
		return string(platformdb.DialectSQLite), nil
	case string(platformdb.DialectPostgres), "postgresql", "pgx":
		return string(platformdb.DialectPostgres), nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedDriver, raw)
	}
}

func boundBoxFromServerSecret(box *secret.Box) (*platformsecret.Box, error) {
	if box == nil || box.AEAD() == nil {
		return nil, ErrSecretBoxRequired
	}
	return platformsecret.FromAEAD(box.AEAD())
}

// EncryptDSN encrypts a plaintext database DSN using AES-256-GCM with mandatory
// AAD binding ("server_config:system:db_dsn:1").
func EncryptDSN(box *secret.Box, plaintextDSN string) (string, error) {
	trimmed := strings.TrimSpace(plaintextDSN)
	if trimmed == "" {
		return "", nil
	}
	pbox, err := boundBoxFromServerSecret(box)
	if err != nil {
		return "", err
	}
	aad, err := platformsecret.FormatAAD(dsnAADTable, dsnAADID, dsnAADColumn, dsnAADRev)
	if err != nil {
		return "", err
	}
	return pbox.EncryptBound(pbox.CurrentKeyVersion(), aad, []byte(trimmed))
}

// DecryptDSN decrypts a database.dsn_enc ciphertext using the mandatory AAD binding.
func DecryptDSN(box *secret.Box, encDSN string) (string, error) {
	trimmed := strings.TrimSpace(encDSN)
	if trimmed == "" {
		return "", nil
	}
	pbox, err := boundBoxFromServerSecret(box)
	if err != nil {
		return "", err
	}
	aad, err := platformsecret.FormatAAD(dsnAADTable, dsnAADID, dsnAADColumn, dsnAADRev)
	if err != nil {
		return "", err
	}
	plain, err := pbox.DecryptBound(aad, trimmed)
	if err != nil {
		return "", fmt.Errorf("config: decrypt database.dsn_enc: %w", err)
	}
	return string(plain), nil
}

// Load reads and validates <dataDir>/config.yaml. Returns ErrConfigNotFound if missing.
func Load(dataDir string) (*ServerConfig, error) {
	p := ConfigPath(dataDir)
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrConfigNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", p, err)
	}
	var cfg ServerConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", p, err)
	}
	if cfg.Version == 0 {
		cfg.Version = CurrentVersion
	}
	if cfg.Database.Driver != "" {
		norm, err := NormalizeDriver(cfg.Database.Driver)
		if err != nil {
			return nil, err
		}
		cfg.Database.Driver = norm
	}
	return &cfg, nil
}

// SaveAtomic atomically writes <dataDir>/config.yaml with directory mode 0700
// and file mode 0600 using tmp file + fsync + os.Rename + directory fsync.
// If plainPostgresDSN is non-empty (and driver is postgres), it encrypts the DSN
// into cfg.Database.DSNEnc via box before serializing; plaintext passwords are
// never written to disk.
func SaveAtomic(dataDir string, cfg ServerConfig, box *secret.Box, plainPostgresDSN string) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("config: data directory is required")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("config: mkdir %s: %w", dataDir, err)
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		return fmt.Errorf("config: chmod %s: %w", dataDir, err)
	}

	if cfg.Version <= 0 {
		cfg.Version = CurrentVersion
	}
	driver, err := NormalizeDriver(cfg.Database.Driver)
	if err != nil {
		return err
	}
	cfg.Database.Driver = driver

	if driver == string(platformdb.DialectPostgres) {
		cfg.Database.SQLitePath = ""
		if strings.TrimSpace(plainPostgresDSN) != "" {
			enc, err := EncryptDSN(box, plainPostgresDSN)
			if err != nil {
				return err
			}
			cfg.Database.DSNEnc = enc
		}
		if strings.TrimSpace(cfg.Database.DSNEnc) == "" {
			return errors.New("config: postgres configuration requires encrypted DSN")
		}
	} else {
		cfg.Database.DSNEnc = ""
		if strings.TrimSpace(cfg.Database.SQLitePath) == "" {
			cfg.Database.SQLitePath = filepath.Join(dataDir, "opshub.db")
		}
	}

	if cfg.Initialized && strings.TrimSpace(cfg.SetupCompletedAt) == "" {
		cfg.SetupCompletedAt = time.Now().UTC().Format(time.RFC3339)
	}

	data, err := yaml.Marshal(&cfg)
	if err != nil {
		return fmt.Errorf("config: marshal yaml: %w", err)
	}

	target := ConfigPath(dataDir)
	tmp := target + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("config: create temp file: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("config: chmod temp file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("config: write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("config: sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("config: close temp file: %w", err)
	}
	if err := os.Rename(tmp, target); err != nil {
		return fmt.Errorf("config: atomic rename: %w", err)
	}
	ok = true
	if err := os.Chmod(target, 0o600); err != nil {
		return fmt.Errorf("config: chmod %s: %w", target, err)
	}
	// Best-effort directory fsync so the rename is durable across power loss.
	if dirF, derr := os.Open(dataDir); derr == nil {
		_ = dirF.Sync()
		_ = dirF.Close()
	}
	return nil
}

func envBool(getenv func(string) string, key string) (bool, bool) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return false, false
	}
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, true
	}
}

// Resolve merges configuration using strict 4-level precedence:
//  1. Explicitly supplied CLI flags (cli.ExplicitFlags[name] == true)
//  2. Environment variables (OPSHUB_*)
//  3. <dataDir>/config.yaml
//  4. Built-in defaults
//
// If getenv is nil, os.Getenv is used.
func Resolve(cli CLIInput, box *secret.Box, getenv func(string) string) (*ResolvedConfig, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	explicit := func(name string) bool {
		return cli.ExplicitFlags != nil && cli.ExplicitFlags[name]
	}

	dataDir := cli.DataDir
	if !explicit("data") {
		if env := strings.TrimSpace(getenv("OPSHUB_DATA")); env != "" {
			dataDir = env
		} else if dataDir == "" {
			dataDir = "./data"
		}
	}

	res := &ResolvedConfig{
		DataDir:    dataDir,
		Version:    CurrentVersion,
		DBDriver:   string(platformdb.DialectSQLite),
		SQLitePath: filepath.Join(dataDir, "opshub.db"),
	}

	// Level 3: <dataDir>/config.yaml (if present).
	fileCfg, err := Load(dataDir)
	if err != nil && !errors.Is(err, ErrConfigNotFound) {
		return nil, err
	}
	if fileCfg != nil {
		res.ConfigFileExists = true
		res.ConfigInitialized = fileCfg.Initialized
		res.Initialized = fileCfg.Initialized
		res.Version = fileCfg.Version
		res.SetupCompletedAt = fileCfg.SetupCompletedAt
		res.Listen = strings.TrimSpace(fileCfg.Listen)
		res.Domain = strings.TrimSpace(fileCfg.Domain)
		res.TLSCert = strings.TrimSpace(fileCfg.TLSCert)
		res.TLSKey = strings.TrimSpace(fileCfg.TLSKey)
		if fileCfg.Database.Driver != "" {
			res.DBDriver = fileCfg.Database.Driver
		}
		if strings.TrimSpace(fileCfg.Database.SQLitePath) != "" {
			res.SQLitePath = strings.TrimSpace(fileCfg.Database.SQLitePath)
		}
		if res.DBDriver == string(platformdb.DialectPostgres) && strings.TrimSpace(fileCfg.Database.DSNEnc) != "" {
			plain, derr := DecryptDSN(box, fileCfg.Database.DSNEnc)
			if derr != nil {
				return nil, derr
			}
			res.DBDSN = plain
		}
	}

	// Level 2: Environment variables override config.yaml.
	if v := strings.TrimSpace(getenv("OPSHUB_LISTEN")); v != "" {
		res.Listen = v
	}
	if v := strings.TrimSpace(getenv("OPSHUB_DOMAIN")); v != "" {
		res.Domain = v
	}
	if v := strings.TrimSpace(getenv("OPSHUB_TLS_CERT")); v != "" {
		res.TLSCert = v
	}
	if v := strings.TrimSpace(getenv("OPSHUB_TLS_KEY")); v != "" {
		res.TLSKey = v
	}
	if v := strings.TrimSpace(getenv("OPSHUB_DB_DRIVER")); v != "" {
		norm, nerr := NormalizeDriver(v)
		if nerr != nil {
			return nil, nerr
		}
		res.DBDriver = norm
		res.ExplicitDBDriver = true
	}
	if v := strings.TrimSpace(getenv("OPSHUB_DB_DSN")); v != "" {
		res.DBDSN = v
		res.ExplicitDBDSN = true
	}
	if b, ok := envBool(getenv, "OPSHUB_AUTO_INIT"); ok {
		res.AutoInit = b
	}
	if b, ok := envBool(getenv, "OPSHUB_EXIT_AFTER_SETUP"); ok {
		res.ExitAfterSetup = b
	}
	res.AdminPassword = getenv("OPSHUB_ADMIN_PASSWORD")

	// Level 1: Explicitly passed CLI flags override env vars and config.yaml.
	if explicit("listen") {
		res.Listen = strings.TrimSpace(cli.Listen)
	}
	if explicit("domain") {
		res.Domain = strings.TrimSpace(cli.Domain)
	}
	if explicit("tls-cert") {
		res.TLSCert = strings.TrimSpace(cli.TLSCert)
	}
	if explicit("tls-key") {
		res.TLSKey = strings.TrimSpace(cli.TLSKey)
	}
	if explicit("db-driver") {
		norm, nerr := NormalizeDriver(cli.DBDriver)
		if nerr != nil {
			return nil, nerr
		}
		res.DBDriver = norm
		res.ExplicitDBDriver = true
	}
	if explicit("db-dsn") {
		res.DBDSN = strings.TrimSpace(cli.DBDSN)
		res.ExplicitDBDSN = true
	}
	if explicit("auto-init") {
		res.AutoInit = cli.AutoInit
	}
	if explicit("exit-after-setup") {
		res.ExitAfterSetup = cli.ExitAfterSetup
	}

	// Infer postgres driver when an explicit postgres URI DSN is provided without explicit driver.
	if res.ExplicitDBDSN && !res.ExplicitDBDriver && !res.ConfigFileExists {
		lower := strings.ToLower(res.DBDSN)
		if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
			res.DBDriver = string(platformdb.DialectPostgres)
		}
	}

	// Level 4: Built-in defaults.
	if res.DBDriver == "" {
		res.DBDriver = string(platformdb.DialectSQLite)
	}
	if res.DBDriver == string(platformdb.DialectSQLite) {
		if res.DBDSN == "" {
			res.DBDSN = res.SQLitePath
		} else {
			res.SQLitePath = res.DBDSN
		}
	}
	if res.Listen == "" {
		if res.Domain != "" {
			res.Listen = DefaultListenHTTPS
		} else {
			res.Listen = DefaultListenHTTP
		}
	}
	return res, nil
}

// PGUserCountProber inspects an external PostgreSQL database to report how many
// OpsHub users already exist (0 if the users table does not exist yet).
type PGUserCountProber func(ctx context.Context, dsn string) (int, error)

// DefaultProbePostgresUserCount connects to PostgreSQL with a 5s timeout and
// returns the number of rows in public.users (0 if the table does not exist).
func DefaultProbePostgresUserCount(ctx context.Context, dsn string) (int, error) {
	pdb, err := platformdb.OpenPostgres(platformdb.PostgresConfig{DSN: dsn})
	if err != nil {
		return 0, err
	}
	defer pdb.Close()

	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var regClass *string
	if err := pdb.QueryRowContext(pctx, `SELECT to_regclass('users')`).Scan(&regClass); err != nil {
		return 0, fmt.Errorf("probe postgres schema: %w", err)
	}
	if regClass == nil || strings.TrimSpace(*regClass) == "" {
		return 0, nil
	}
	var count int
	if err := pdb.QueryRowContext(pctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return 0, fmt.Errorf("probe postgres users count: %w", err)
	}
	return count, nil
}

// DecideStartupMode implements the deterministic Setup Mode vs Normal Mode
// decision tree specified in CTO RFC Section 1.2:
//  1. config.yaml exists with initialized: true -> Normal Mode.
//  2. config.yaml absent, but <dataDir>/opshub.db exists (v2.0.0 upgrade)
//     -> Normal Mode (and silently backfill config.yaml when running on SQLite).
//  3. External PostgreSQL DSN explicitly supplied:
//     - If PG already contains users (> 0) -> Normal Mode (NEVER Setup Mode,
//       NEVER create bypass SQLite, NEVER reset admin).
//     - If PG is empty and (AutoInit || AdminPassword != "") -> Normal Mode (auto-init).
//  4. Explicit --auto-init / OPSHUB_AUTO_INIT=1 -> Normal Mode (auto-init).
//  5. Otherwise (clean fresh installation) -> Setup Mode (do not create DB or admin).
func DecideStartupMode(ctx context.Context, res *ResolvedConfig, probePG PGUserCountProber) (StartupDecision, error) {
	if res == nil {
		return StartupDecision{}, errors.New("config: resolved config is nil")
	}
	if probePG == nil {
		probePG = DefaultProbePostgresUserCount
	}

	// Rule 1: Persisted initialized config.yaml -> Normal Mode.
	if res.ConfigFileExists && res.ConfigInitialized {
		return StartupDecision{
			Mode:   ModeNormal,
			Reason: "config_initialized",
		}, nil
	}

	// Rule 3 (checked before local SQLite fallback when caller explicitly configured PG):
	// External PostgreSQL explicitly configured via CLI/Env.
	if res.DBDriver == string(platformdb.DialectPostgres) && strings.TrimSpace(res.DBDSN) != "" {
		users, err := probePG(ctx, res.DBDSN)
		if err != nil {
			return StartupDecision{}, fmt.Errorf("probe external postgres (%s): %w", platformdb.RedactDSN(res.DBDSN), err)
		}
		if users > 0 {
			return StartupDecision{
				Mode:                   ModeNormal,
				Reason:                 "external_postgres_existing_users",
				BackfillConfig:         true,
				ExistingExternalPGUser: true,
			}, nil
		}
		if res.AutoInit || strings.TrimSpace(res.AdminPassword) != "" {
			return StartupDecision{
				Mode:           ModeNormal,
				Reason:         "external_postgres_auto_init",
				AutoInit:       true,
				BackfillConfig: true,
			}, nil
		}
		return StartupDecision{
			Mode:   ModeSetup,
			Reason: "external_postgres_empty_requires_setup",
		}, nil
	}

	// Rule 2: Legacy v2.0.0 seamless upgrade: config.yaml missing, but non-empty opshub.db exists.
	sqliteTarget := res.SQLitePath
	if sqliteTarget == "" {
		sqliteTarget = filepath.Join(res.DataDir, "opshub.db")
	}
	if info, err := os.Stat(sqliteTarget); err == nil && !info.IsDir() && info.Size() > 0 {
		return StartupDecision{
			Mode:           ModeNormal,
			Reason:         "legacy_sqlite_detected",
			BackfillConfig: true,
		}, nil
	}

	// Rule 4: Unattended --auto-init / OPSHUB_AUTO_INIT=1.
	if res.AutoInit {
		return StartupDecision{
			Mode:           ModeNormal,
			Reason:         "auto_init",
			AutoInit:       true,
			BackfillConfig: true,
		}, nil
	}

	// Rule 5: Clean fresh environment -> Setup Mode.
	return StartupDecision{
		Mode:   ModeSetup,
		Reason: "fresh_install_requires_setup",
	}, nil
}
