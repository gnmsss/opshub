package infra

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"opshub/internal/modules/sysupgrade/domain"
	platformconfig "opshub/internal/platform/config"
	platformdb "opshub/internal/platform/db"
)

const (
	MinRequiredDiskBytes uint64 = 512 << 20 // 512 MiB
)

// FileSHA256 computes the lowercase hex SHA-256 digest and byte size of path.
func FileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// CopyFileAtomic copies src to dst atomically via temp file + fsync + os.Rename.
func CopyFileAtomic(src, dst string, mode os.FileMode) (string, int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()

	parent := filepath.Dir(dst)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", 0, err
	}
	tmp, err := os.CreateTemp(parent, ".opshub-copy-*")
	if err != nil {
		return "", 0, err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), in)
	if err != nil {
		return "", 0, err
	}
	if err := tmp.Chmod(mode); err != nil {
		return "", 0, err
	}
	if err := tmp.Sync(); err != nil {
		return "", 0, err
	}
	if err := tmp.Close(); err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return "", 0, err
	}
	ok = true
	_ = os.Chmod(dst, mode)
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// PGToolRunner abstracts invoking pg_dump / pg_restore so fault-injection tests
// can test missing tools, version mismatches, and restore failures deterministically.
type PGToolRunner interface {
	LookPath(name string) (string, error)
	Run(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
}

// ExecPGToolRunner executes real OS pg_dump / pg_restore binaries.
type ExecPGToolRunner struct{}

func (ExecPGToolRunner) LookPath(name string) (string, error) {
	return exec.LookPath(name)
}

func (ExecPGToolRunner) Run(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	return cmd.CombinedOutput()
}

var pgVersionRe = regexp.MustCompile(`(\d+)\.(\d+)`)

func parsePGMajorVersion(raw string) (int, error) {
	m := pgVersionRe.FindStringSubmatch(raw)
	if len(m) < 2 {
		return 0, fmt.Errorf("cannot parse postgres version from %q", strings.TrimSpace(raw))
	}
	return strconv.Atoi(m[1])
}

// PreflightOptions configures upgrade Pre-Flight checks.
type PreflightOptions struct {
	DataDir          string
	BinaryPath       string
	DBDriver         string
	DBDSN            string
	IsHAMode         bool
	DiskSpaceFn      func(path string) (uint64, error)
	PGTools          PGToolRunner
	PGServerMajorFn  func(ctx context.Context, dsn string) (int, error)
}

// RunPreflight executes all mandatory Pre-Flight checks (disk space, directory
// writability & atomic rename, and PostgreSQL pg_dump/pg_restore major version).
func RunPreflight(ctx context.Context, opts PreflightOptions) domain.PreflightResult {
	res := domain.PreflightResult{
		Passed:   true,
		DBDriver: opts.DBDriver,
		IsHAMode: opts.IsHAMode,
	}
	if opts.IsHAMode {
		res.HAWarning = "检测到 EE PostgreSQL HA 多副本集群：将采用全群维护窗口互斥升级（约 15–60s 短暂停写，写请求返回 503 SYSTEM_UPGRADING），仅持租约节点执行单次 pg_dump 与库迁移，全副本版本一致后再恢复写入。"
	}

	diskFn := opts.DiskSpaceFn
	if diskFn == nil {
		diskFn = AvailableDiskBytes
	}
	pgTools := opts.PGTools
	if pgTools == nil {
		pgTools = ExecPGToolRunner{}
	}

	// 1. Estimate required disk space: max(512 MiB, 3 * dbSize + 3 * binSize).
	var dbSize, binSize uint64
	if opts.DBDriver == "sqlite" && opts.DBDSN != "" {
		if info, err := os.Stat(opts.DBDSN); err == nil {
			dbSize = uint64(info.Size())
		}
	}
	if opts.BinaryPath != "" {
		if info, err := os.Stat(opts.BinaryPath); err == nil {
			binSize = uint64(info.Size())
		}
	}
	required := 3*dbSize + 3*binSize
	if required < MinRequiredDiskBytes {
		required = MinRequiredDiskBytes
	}
	res.RequiredDiskBytes = required

	avail, derr := diskFn(opts.DataDir)
	res.AvailableDiskBytes = avail
	if derr != nil {
		res.Passed = false
		res.Checks = append(res.Checks, domain.PreflightCheck{
			Name:    "disk_space",
			Passed:  false,
			Message: fmt.Sprintf("failed to inspect disk space on %s: %v", opts.DataDir, derr),
		})
	} else if avail < required {
		res.Passed = false
		res.Checks = append(res.Checks, domain.PreflightCheck{
			Name:    "disk_space",
			Passed:  false,
			Message: fmt.Sprintf("insufficient free space: available %d MiB < required %d MiB", avail>>20, required>>20),
		})
	} else {
		res.Checks = append(res.Checks, domain.PreflightCheck{
			Name:    "disk_space",
			Passed:  true,
			Message: fmt.Sprintf("available %d MiB >= required %d MiB", avail>>20, required>>20),
		})
	}

	// 2. Check <dataDir>/upgrades/ & binary directory writable + atomic rename.
	upgradesDir := filepath.Join(opts.DataDir, UpgradesDirName)
	if err := checkDirAtomicWritable(upgradesDir); err != nil {
		res.Passed = false
		res.Checks = append(res.Checks, domain.PreflightCheck{
			Name:    "upgrades_dir_writable",
			Passed:  false,
			Message: fmt.Sprintf("upgrades directory not writable: %v", err),
		})
	} else {
		res.Checks = append(res.Checks, domain.PreflightCheck{
			Name:    "upgrades_dir_writable",
			Passed:  true,
			Message: "upgrades directory writable and supports atomic rename",
		})
	}

	binDir := filepath.Dir(opts.BinaryPath)
	if opts.BinaryPath == "" {
		res.Passed = false
		res.Checks = append(res.Checks, domain.PreflightCheck{
			Name:    "binary_dir_writable",
			Passed:  false,
			Message: "target opshub-server binary path unknown",
		})
	} else if err := checkDirAtomicWritable(binDir); err != nil {
		res.Passed = false
		res.Checks = append(res.Checks, domain.PreflightCheck{
			Name:    "binary_dir_writable",
			Passed:  false,
			Message: fmt.Sprintf("binary directory %s not writable: %v", binDir, err),
		})
	} else {
		res.Checks = append(res.Checks, domain.PreflightCheck{
			Name:    "binary_dir_writable",
			Passed:  true,
			Message: fmt.Sprintf("binary directory %s writable and supports atomic swap", binDir),
		})
	}

	// 3. Database backup tool preflight.
	if opts.DBDriver == "postgres" {
		serverMajorFn := opts.PGServerMajorFn
		if serverMajorFn == nil {
			serverMajorFn = queryPGServerMajorVersion
		}
		serverMajor, serr := serverMajorFn(ctx, opts.DBDSN)
		if serr != nil {
			res.Passed = false
			res.Checks = append(res.Checks, domain.PreflightCheck{
				Name:    "postgres_backup_tools",
				Passed:  false,
				Message: fmt.Sprintf("failed to query PostgreSQL server version: %v", serr),
			})
		} else {
			toolErr := verifyPGBackupTools(ctx, pgTools, serverMajor)
			if toolErr != nil {
				res.Passed = false
				res.Checks = append(res.Checks, domain.PreflightCheck{
					Name:    "postgres_backup_tools",
					Passed:  false,
					Message: toolErr.Error(),
				})
			} else {
				res.Checks = append(res.Checks, domain.PreflightCheck{
					Name:    "postgres_backup_tools",
					Passed:  true,
					Message: fmt.Sprintf("pg_dump and pg_restore verified compatible with PostgreSQL %d", serverMajor),
				})
			}
		}
	} else {
		res.Checks = append(res.Checks, domain.PreflightCheck{
			Name:    "sqlite_backup_ready",
			Passed:  true,
			Message: "SQLite VACUUM INTO consistent snapshot ready",
		})
	}

	return res
}

func checkDirAtomicWritable(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f1, err := os.CreateTemp(dir, ".opshub-preflight-a-*")
	if err != nil {
		return err
	}
	p1 := f1.Name()
	_ = f1.Close()
	p2 := p1 + ".renamed"
	defer func() {
		_ = os.Remove(p1)
		_ = os.Remove(p2)
	}()
	return os.Rename(p1, p2)
}

func queryPGServerMajorVersion(ctx context.Context, dsn string) (int, error) {
	pdb, err := platformdb.OpenPostgres(platformdb.PostgresConfig{DSN: dsn})
	if err != nil {
		return 0, err
	}
	defer pdb.Close()
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var verNumStr string
	if err := pdb.QueryRowContext(pctx, `SHOW server_version_num`).Scan(&verNumStr); err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(verNumStr))
	if err != nil {
		return 0, err
	}
	return n / 10000, nil
}

func verifyPGBackupTools(ctx context.Context, tools PGToolRunner, serverMajor int) error {
	for _, bin := range []string{"pg_dump", "pg_restore"} {
		if _, err := tools.LookPath(bin); err != nil {
			return fmt.Errorf("%s not found in PATH; PostgreSQL upgrades require pg_dump & pg_restore (refusing unbacked upgrade)", bin)
		}
		out, err := tools.Run(ctx, nil, bin, "--version")
		if err != nil {
			return fmt.Errorf("%s --version failed: %v", bin, err)
		}
		major, perr := parsePGMajorVersion(string(out))
		if perr != nil {
			return fmt.Errorf("parse %s version: %w", bin, perr)
		}
		if major < serverMajor {
			return fmt.Errorf("%s major version %d is older than PostgreSQL server major version %d", bin, major, serverMajor)
		}
	}
	return nil
}

// SnapshotOptions configures consistent pre-upgrade snapshot creation.
type SnapshotOptions struct {
	UpgradeID     string
	FromVersion   string
	TargetVersion string
	DataDir       string
	BinaryPath    string
	AgentsDir     string
	DBDriver      string
	DBDSN         string
	DB            *platformdb.DB // optional active DB handle for migration lock / schema version
	PGTools       PGToolRunner
}

// CreateSnapshot builds a complete consistent pre-upgrade snapshot under
// <dataDir>/upgrades/<upgradeID>/ with mode 0700 (dir) and 0600 (files).
func CreateSnapshot(ctx context.Context, store *StateStore, opts SnapshotOptions) (*domain.BackupManifest, error) {
	upgDir := store.UpgradeDir(opts.UpgradeID)
	if err := os.MkdirAll(upgDir, 0o700); err != nil {
		return nil, fmt.Errorf("create upgrade dir: %w", err)
	}
	_ = os.Chmod(upgDir, 0o700)

	manifest := &domain.BackupManifest{
		UpgradeID:        opts.UpgradeID,
		CreatedAt:        time.Now().UTC().Format(time.RFC3339),
		FromVersion:      opts.FromVersion,
		TargetVersion:    opts.TargetVersion,
		DBDriver:         opts.DBDriver,
		ServerBinaryPath: opts.BinaryPath,
	}

	// 1. Back up active opshub-server binary -> opshub-server.prev (mode 0755 so it can exec upgrade-supervisor).
	prevBin := filepath.Join(upgDir, "opshub-server.prev")
	binSHA, binSize, err := CopyFileAtomic(opts.BinaryPath, prevBin, 0o755)
	if err != nil {
		return nil, fmt.Errorf("backup server binary: %w", err)
	}
	manifest.ServerBackupPath = prevBin
	manifest.ServerBackupSHA256 = binSHA
	manifest.Artifacts = append(manifest.Artifacts, domain.BackupArtifactEntry{
		Name: "opshub-server.prev", Path: prevBin, SHA256: binSHA, Size: binSize,
	})

	// 2. Back up config.yaml -> config.yaml.prev (0600) if present.
	cfgPath := platformconfig.ConfigPath(opts.DataDir)
	if _, err := os.Stat(cfgPath); err == nil {
		dst := filepath.Join(upgDir, "config.yaml.prev")
		sha, sz, cerr := CopyFileAtomic(cfgPath, dst, 0o600)
		if cerr != nil {
			return nil, fmt.Errorf("backup config.yaml: %w", cerr)
		}
		manifest.ConfigBackupPath = dst
		manifest.ConfigBackupSHA256 = sha
		manifest.Artifacts = append(manifest.Artifacts, domain.BackupArtifactEntry{
			Name: "config.yaml.prev", Path: dst, SHA256: sha, Size: sz,
		})
	}

	// 3. Back up secret.key -> secret.key.prev (0600) if present.
	secPath := filepath.Join(opts.DataDir, "secret.key")
	if _, err := os.Stat(secPath); err == nil {
		dst := filepath.Join(upgDir, "secret.key.prev")
		sha, sz, cerr := CopyFileAtomic(secPath, dst, 0o600)
		if cerr != nil {
			return nil, fmt.Errorf("backup secret.key: %w", cerr)
		}
		manifest.SecretBackupPath = dst
		manifest.SecretBackupSHA256 = sha
		manifest.Artifacts = append(manifest.Artifacts, domain.BackupArtifactEntry{
			Name: "secret.key.prev", Path: dst, SHA256: sha, Size: sz,
		})
	}

	// 4. Back up agents directory if present and non-empty.
	agentsDir := opts.AgentsDir
	if agentsDir == "" {
		agentsDir = filepath.Join(opts.DataDir, "agents")
	}
	if entries, err := os.ReadDir(agentsDir); err == nil && len(entries) > 0 {
		dstDir := filepath.Join(upgDir, "agents.prev")
		if err := os.MkdirAll(dstDir, 0o700); err != nil {
			return nil, fmt.Errorf("create agents.prev: %w", err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			mode := os.FileMode(0o755)
			if strings.HasSuffix(e.Name(), ".sha256") {
				mode = 0o644
			}
			sha, sz, cerr := CopyFileAtomic(filepath.Join(agentsDir, e.Name()), filepath.Join(dstDir, e.Name()), mode)
			if cerr != nil {
				return nil, fmt.Errorf("backup agent %s: %w", e.Name(), cerr)
			}
			manifest.Artifacts = append(manifest.Artifacts, domain.BackupArtifactEntry{
				Name: "agents.prev/" + e.Name(), Path: filepath.Join(dstDir, e.Name()), SHA256: sha, Size: sz,
			})
		}
		manifest.AgentsBackupDir = dstDir
	}

	// 5. Consistent database snapshot.
	if opts.DBDriver == "postgres" {
		pgTools := opts.PGTools
		if pgTools == nil {
			pgTools = ExecPGToolRunner{}
		}
		dumpPath := filepath.Join(upgDir, "opshub.pg.dump")
		schemaVer, eeMigs, err := QueryDBVersions(ctx, opts.DB, opts.DBDriver, opts.DBDSN)
		if err != nil {
			return nil, fmt.Errorf("read postgres schema versions: %w", err)
		}
		manifest.SchemaVersion = schemaVer
		manifest.EEMigrations = eeMigs

		if err := dumpPostgresConsistent(ctx, pgTools, opts.DBDSN, dumpPath); err != nil {
			return nil, err
		}
		sha, sz, err := FileSHA256(dumpPath)
		if err != nil {
			return nil, err
		}
		manifest.DBBackupFile = dumpPath
		manifest.DBBackupSHA256 = sha
		manifest.Artifacts = append(manifest.Artifacts, domain.BackupArtifactEntry{
			Name: "opshub.pg.dump", Path: dumpPath, SHA256: sha, Size: sz,
		})
	} else {
		// SQLite: VACUUM INTO under AcquireMigrationLock -> verify PRAGMA integrity_check == "ok"
		bakPath := filepath.Join(upgDir, "opshub.db.bak")
		schemaVer, eeMigs, err := backupSQLiteConsistent(ctx, opts.DB, opts.DBDSN, bakPath)
		if err != nil {
			return nil, err
		}
		sha, sz, err := FileSHA256(bakPath)
		if err != nil {
			return nil, err
		}
		manifest.SchemaVersion = schemaVer
		manifest.EEMigrations = eeMigs
		manifest.DBBackupFile = bakPath
		manifest.DBBackupSHA256 = sha
		manifest.Artifacts = append(manifest.Artifacts, domain.BackupArtifactEntry{
			Name: "opshub.db.bak", Path: bakPath, SHA256: sha, Size: sz,
		})
	}

	if err := store.SaveBackupManifest(opts.UpgradeID, manifest); err != nil {
		return nil, fmt.Errorf("save backup-manifest.json: %w", err)
	}
	return manifest, nil
}

func backupSQLiteConsistent(ctx context.Context, activeDB *platformdb.DB, dbPath, bakPath string) (int, map[string]int, error) {
	pdb := activeDB
	closeLater := false
	if pdb == nil {
		var err error
		pdb, err = platformdb.OpenSQLite(dbPath)
		if err != nil {
			return 0, nil, fmt.Errorf("open sqlite for snapshot: %w", err)
		}
		closeLater = true
	}
	if closeLater {
		defer pdb.Close()
	}

	conn, release, err := pdb.AcquireMigrationLock(ctx, 746192837461)
	if err != nil {
		return 0, nil, fmt.Errorf("acquire sqlite lock for VACUUM INTO: %w", err)
	}
	defer release()

	_ = os.Remove(bakPath)
	escaped := strings.ReplaceAll(bakPath, "'", "''")
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escaped)); err != nil {
		return 0, nil, fmt.Errorf("sqlite VACUUM INTO: %w", err)
	}
	if err := os.Chmod(bakPath, 0o600); err != nil {
		return 0, nil, fmt.Errorf("chmod sqlite backup: %w", err)
	}

	// Verify integrity_check == "ok" on the read-only snapshot file.
	if err := VerifySQLiteIntegrity(ctx, bakPath); err != nil {
		return 0, nil, err
	}

	schemaVer, eeMigs, err := querySchemaVersionsFromConn(ctx, conn, platformdb.DialectSQLite)
	if err != nil {
		return 0, nil, err
	}
	return schemaVer, eeMigs, nil
}

// VerifySQLiteIntegrity opens dbPath read-only and asserts PRAGMA integrity_check == "ok".
func VerifySQLiteIntegrity(ctx context.Context, dbPath string) error {
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)", dbPath)
	raw, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open sqlite backup for integrity_check: %w", err)
	}
	defer raw.Close()
	var result string
	if err := raw.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&result); err != nil {
		return fmt.Errorf("sqlite PRAGMA integrity_check query: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(result), "ok") {
		return fmt.Errorf("sqlite integrity_check failed: %s", result)
	}
	return nil
}

type pgConnParams struct {
	Host        string
	Port        string
	User        string
	Password    string
	Database    string
	SSLMode     string
	SSLRootCert string
	SSLCert     string
	SSLKey      string
	SSLCRL      string
}

func parsePostgresDSN(raw string) (pgConnParams, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return pgConnParams{}, errors.New("empty postgres DSN")
	}
	p := pgConnParams{Host: "127.0.0.1", Port: "5432"}
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return pgConnParams{}, fmt.Errorf("parse postgres URL: %w", err)
		}
		if h := u.Hostname(); h != "" {
			p.Host = h
		}
		if pt := u.Port(); pt != "" {
			p.Port = pt
		}
		if u.User != nil {
			p.User = u.User.Username()
			if pw, ok := u.User.Password(); ok {
				p.Password = pw
			}
		}
		p.Database = strings.TrimPrefix(u.Path, "/")
		q := u.Query()
		if ssl := q.Get("sslmode"); ssl != "" {
			p.SSLMode = ssl
		}
		if v := q.Get("sslrootcert"); v != "" {
			p.SSLRootCert = v
		}
		if v := q.Get("sslcert"); v != "" {
			p.SSLCert = v
		}
		if v := q.Get("sslkey"); v != "" {
			p.SSLKey = v
		}
		if v := q.Get("sslcrl"); v != "" {
			p.SSLCRL = v
		}
		if pw := q.Get("password"); pw != "" && p.Password == "" {
			p.Password = pw
		}
		return p, nil
	}
	// key=value libpq conninfo format (supports single/double quoted values containing spaces & escapes)
	for _, kv := range parsePGKeywordValuePairs(trimmed) {
		switch strings.ToLower(kv.key) {
		case "host":
			p.Host = kv.val
		case "port":
			p.Port = kv.val
		case "user":
			p.User = kv.val
		case "password":
			p.Password = kv.val
		case "dbname":
			p.Database = kv.val
		case "sslmode":
			p.SSLMode = kv.val
		case "sslrootcert":
			p.SSLRootCert = kv.val
		case "sslcert":
			p.SSLCert = kv.val
		case "sslkey":
			p.SSLKey = kv.val
		case "sslcrl":
			p.SSLCRL = kv.val
		}
	}
	return p, nil
}

type pgKV struct {
	key string
	val string
}

// parsePGKeywordValuePairs tokenizes libpq keyword=value conninfo strings
// preserving spaces and backslash escapes inside single- or double-quoted values.
func parsePGKeywordValuePairs(s string) []pgKV {
	var out []pgKV
	i := 0
	n := len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
			i++
		}
		if i >= n {
			break
		}
		keyStart := i
		for i < n && s[i] != '=' && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		key := strings.TrimSpace(s[keyStart:i])
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= n || s[i] != '=' {
			for i < n && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			continue
		}
		i++ // skip '='
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		var valBuf strings.Builder
		if i < n && (s[i] == '\'' || s[i] == '"') {
			quote := s[i]
			i++
			for i < n {
				if s[i] == '\\' && i+1 < n {
					valBuf.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == quote {
					i++
					break
				}
				valBuf.WriteByte(s[i])
				i++
			}
		} else {
			for i < n && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r' {
				if s[i] == '\\' && i+1 < n {
					valBuf.WriteByte(s[i+1])
					i += 2
					continue
				}
				valBuf.WriteByte(s[i])
				i++
			}
		}
		if key != "" {
			out = append(out, pgKV{key: key, val: valBuf.String()})
		}
	}
	return out
}

func escapePGPassField(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `:`, `\:`)
	return s
}

// writeTempPGPass creates a mode-0600 temporary .pgpass file inside a dedicated
// mode-0700 private directory (parentDir when provided, else a private 0700 tempdir)
// so passwords are NEVER passed on pg_dump / pg_restore argv or exposed in shared /tmp.
func writeTempPGPass(p pgConnParams, parentDir string) (string, func(), error) {
	baseDir := strings.TrimSpace(parentDir)
	if baseDir != "" {
		if err := os.MkdirAll(baseDir, 0o700); err != nil {
			return "", nil, err
		}
	}
	privDir, err := os.MkdirTemp(baseDir, ".opshub-pgpass-*")
	if err != nil {
		return "", nil, err
	}
	if err := os.Chmod(privDir, 0o700); err != nil {
		_ = os.RemoveAll(privDir)
		return "", nil, err
	}
	path := filepath.Join(privDir, "pgpass")
	cleanup := func() { _ = os.RemoveAll(privDir) }
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		cleanup()
		return "", nil, err
	}
	line := fmt.Sprintf("%s:%s:%s:%s:%s\n",
		escapePGPassField(p.Host),
		escapePGPassField(p.Port),
		escapePGPassField(p.Database),
		escapePGPassField(p.User),
		escapePGPassField(p.Password),
	)
	if _, err := f.WriteString(line); err != nil {
		_ = f.Close()
		cleanup()
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}

func pgToolEnv(p pgConnParams, pgpassPath string) []string {
	env := []string{"PGPASSFILE=" + pgpassPath}
	if p.SSLMode != "" {
		env = append(env, "PGSSLMODE="+p.SSLMode)
	}
	if p.SSLRootCert != "" {
		env = append(env, "PGSSLROOTCERT="+p.SSLRootCert)
	}
	if p.SSLCert != "" {
		env = append(env, "PGSSLCERT="+p.SSLCert)
	}
	if p.SSLKey != "" {
		env = append(env, "PGSSLKEY="+p.SSLKey)
	}
	if p.SSLCRL != "" {
		env = append(env, "PGSSLCRL="+p.SSLCRL)
	}
	return env
}

func dumpPostgresConsistent(ctx context.Context, tools PGToolRunner, dsn, dumpPath string) error {
	p, err := parsePostgresDSN(dsn)
	if err != nil {
		return err
	}
	pgpass, cleanup, err := writeTempPGPass(p, filepath.Dir(dumpPath))
	if err != nil {
		return fmt.Errorf("create temp .pgpass: %w", err)
	}
	defer cleanup()

	args := []string{
		"--format=custom",
		"--no-owner",
		"--no-privileges",
		"--host=" + p.Host,
		"--port=" + p.Port,
		"--username=" + p.User,
		"--dbname=" + p.Database,
		"--file=" + dumpPath,
	}
	out, err := tools.Run(ctx, pgToolEnv(p, pgpass), "pg_dump", args...)
	if err != nil {
		return fmt.Errorf("pg_dump failed: %v (%s)", err, platformdb.RedactDSN(strings.TrimSpace(string(out))))
	}
	_ = os.Chmod(dumpPath, 0o600)

	// Verify archive integrity & non-emptiness with pg_restore --list.
	listOut, err := tools.Run(ctx, nil, "pg_restore", "--list", dumpPath)
	if err != nil {
		return fmt.Errorf("pg_restore --list verification failed: %v (%s)", err, strings.TrimSpace(string(listOut)))
	}
	if len(bytes.TrimSpace(listOut)) == 0 {
		return errors.New("pg_restore --list returned empty archive TOC")
	}
	return nil
}

// QueryDBVersions returns the current CE Core schema_version and EE module migration versions.
func QueryDBVersions(ctx context.Context, activeDB *platformdb.DB, driver, dsn string) (int, map[string]int, error) {
	pdb := activeDB
	closeLater := false
	if pdb == nil {
		var err error
		if driver == "postgres" {
			pdb, err = platformdb.OpenPostgres(platformdb.PostgresConfig{DSN: dsn})
		} else {
			pdb, err = platformdb.OpenSQLite(dsn)
		}
		if err != nil {
			return 0, nil, err
		}
		closeLater = true
	}
	if closeLater {
		defer pdb.Close()
	}
	conn, err := pdb.Conn(ctx)
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	return querySchemaVersionsFromConn(ctx, conn, pdb.Dialect())
}

func querySchemaVersionsFromConn(ctx context.Context, conn *platformdb.Conn, dialect platformdb.Dialect) (int, map[string]int, error) {
	var schemaVer int
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&schemaVer); err != nil {
		return 0, nil, err
	}
	eeMigs := map[string]int{}
	// Check whether ee_schema_migrations exists before querying.
	hasEE := false
	if dialect == platformdb.DialectPostgres {
		var reg sql.NullString
		if err := conn.QueryRowContext(ctx, `SELECT to_regclass('public.ee_schema_migrations')`).Scan(&reg); err == nil && reg.Valid && reg.String != "" {
			hasEE = true
		}
	} else {
		var name string
		if err := conn.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name='ee_schema_migrations'`).Scan(&name); err == nil && name != "" {
			hasEE = true
		}
	}
	if hasEE {
		rows, err := conn.QueryContext(ctx, `SELECT module, MAX(version) FROM ee_schema_migrations GROUP BY module`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var mod string
				var ver int
				if err := rows.Scan(&mod, &ver); err == nil {
					eeMigs[mod] = ver
				}
			}
		}
	}
	return schemaVer, eeMigs, nil
}

// RestoreOptions configures full binary/config/secret/database rollback from a BackupManifest.
type RestoreOptions struct {
	DataDir           string
	AgentsDir         string
	DBDSN             string
	Manifest          *domain.BackupManifest
	PGTools           PGToolRunner
	ForcePGRestore    bool
	QueryDBVersionsFn func(ctx context.Context, driver, dsn string) (int, map[string]int, error)
	CleanPGSchemaFn   func(ctx context.Context, dsn string) error
}

// RestoreSnapshot verifies backup SHA-256 digests and atomically restores the
// previous binary, config.yaml, secret.key, agents, and database snapshot.
func RestoreSnapshot(ctx context.Context, opts RestoreOptions) error {
	m := opts.Manifest
	if m == nil {
		return errors.New("backup manifest is nil")
	}

	// 1. Verify SHA-256 of opshub-server.prev and DB snapshot BEFORE touching live files!
	if err := verifyFileDigest(m.ServerBackupPath, m.ServerBackupSHA256, "opshub-server.prev"); err != nil {
		return err
	}
	if err := verifyFileDigest(m.DBBackupFile, m.DBBackupSHA256, "database snapshot"); err != nil {
		return err
	}
	if m.ConfigBackupPath != "" && m.ConfigBackupSHA256 != "" {
		if err := verifyFileDigest(m.ConfigBackupPath, m.ConfigBackupSHA256, "config.yaml.prev"); err != nil {
			return err
		}
	}
	if m.SecretBackupPath != "" && m.SecretBackupSHA256 != "" {
		if err := verifyFileDigest(m.SecretBackupPath, m.SecretBackupSHA256, "secret.key.prev"); err != nil {
			return err
		}
	}

	// 2. Atomically restore opshub-server binary.
	if _, _, err := CopyFileAtomic(m.ServerBackupPath, m.ServerBinaryPath, 0o755); err != nil {
		return fmt.Errorf("restore opshub-server binary: %w", err)
	}

	// 3. Atomically restore config.yaml and secret.key if backed up.
	if m.ConfigBackupPath != "" {
		if _, _, err := CopyFileAtomic(m.ConfigBackupPath, platformconfig.ConfigPath(opts.DataDir), 0o600); err != nil {
			return fmt.Errorf("restore config.yaml: %w", err)
		}
	}
	if m.SecretBackupPath != "" {
		if _, _, err := CopyFileAtomic(m.SecretBackupPath, filepath.Join(opts.DataDir, "secret.key"), 0o600); err != nil {
			return fmt.Errorf("restore secret.key: %w", err)
		}
	}

	// 4. Restore agents if backed up.
	if m.AgentsBackupDir != "" {
		agentsDir := opts.AgentsDir
		if agentsDir == "" {
			agentsDir = filepath.Join(opts.DataDir, "agents")
		}
		if entries, err := os.ReadDir(m.AgentsBackupDir); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				mode := os.FileMode(0o755)
				if strings.HasSuffix(e.Name(), ".sha256") {
					mode = 0o644
				}
				if _, _, cerr := CopyFileAtomic(filepath.Join(m.AgentsBackupDir, e.Name()), filepath.Join(agentsDir, e.Name()), mode); cerr != nil {
					return fmt.Errorf("restore agent %s: %w", e.Name(), cerr)
				}
			}
		}
	}

	// 5. Restore database.
	if m.DBDriver == "postgres" {
		return restorePostgresSnapshot(ctx, opts)
	}
	return restoreSQLiteSnapshot(ctx, opts.DBDSN, m.DBBackupFile)
}

func verifyFileDigest(path, expectedSHA, label string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("%s path missing in backup manifest", label)
	}
	actual, _, err := FileSHA256(path)
	if err != nil {
		return fmt.Errorf("verify %s (%s): %w", label, path, err)
	}
	if expectedSHA != "" && !strings.EqualFold(actual, expectedSHA) {
		return fmt.Errorf("%s sha256 mismatch: expected %s got %s", label, expectedSHA, actual)
	}
	return nil
}

func restoreSQLiteSnapshot(ctx context.Context, dbPath, bakPath string) error {
	if err := VerifySQLiteIntegrity(ctx, bakPath); err != nil {
		return fmt.Errorf("sqlite backup corrupted before restore: %w", err)
	}
	// Remove new DB and WAL/SHM companions before atomic copy-in.
	for _, p := range []string{dbPath + "-wal", dbPath + "-shm", dbPath} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", p, err)
		}
	}
	if _, _, err := CopyFileAtomic(bakPath, dbPath, 0o600); err != nil {
		return fmt.Errorf("restore sqlite db: %w", err)
	}
	if err := VerifySQLiteIntegrity(ctx, dbPath); err != nil {
		return fmt.Errorf("restored sqlite integrity check failed: %w", err)
	}
	return nil
}

func eeMigrationsEqual(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

type pgSchemaObject struct {
	RelKind string // "r" (table), "p" (partitioned table), "v" (view), "m" (matview), "S" (sequence)
	Name    string
}

func quotePGIdent(ident string) string {
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

// buildCleanPGSchemaStatements builds safely-quoted DROP IF EXISTS ... CASCADE
// statements for all user objects in schema so post-snapshot orphan tables created
// by a failed upgrade migration are completely purged before pg_restore ([BUG-V21-06]).
func buildCleanPGSchemaStatements(schema string, objs []pgSchemaObject) []string {
	qSchema := quotePGIdent(schema)
	stmts := make([]string, 0, len(objs))
	// Drop views & matviews first, then tables, then remaining standalone sequences.
	order := []struct {
		kinds map[string]bool
		verb  string
	}{
		{map[string]bool{"m": true}, "DROP MATERIALIZED VIEW IF EXISTS"},
		{map[string]bool{"v": true}, "DROP VIEW IF EXISTS"},
		{map[string]bool{"r": true, "p": true}, "DROP TABLE IF EXISTS"},
		{map[string]bool{"S": true}, "DROP SEQUENCE IF EXISTS"},
	}
	for _, grp := range order {
		for _, obj := range objs {
			if !grp.kinds[obj.RelKind] || strings.TrimSpace(obj.Name) == "" {
				continue
			}
			stmts = append(stmts, fmt.Sprintf("%s %s.%s CASCADE", grp.verb, qSchema, quotePGIdent(obj.Name)))
		}
	}
	return stmts
}

func cleanPostgresCurrentSchema(ctx context.Context, dsn string) error {
	pdb, err := platformdb.OpenPostgres(platformdb.PostgresConfig{DSN: dsn})
	if err != nil {
		return fmt.Errorf("open postgres for pre-restore schema cleanup: %w", err)
	}
	defer pdb.Close()

	conn, err := pdb.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire postgres connection for pre-restore schema cleanup: %w", err)
	}
	defer conn.Close()

	var schema string
	if err := conn.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		return fmt.Errorf("resolve postgres current_schema(): %w", err)
	}
	schema = strings.TrimSpace(schema)
	if schema == "" {
		schema = "public"
	}

	rows, err := conn.QueryContext(ctx, `
		SELECT c.relkind::text, c.relname
		FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1
		  AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
		  AND NOT EXISTS (
			SELECT 1 FROM pg_catalog.pg_depend d
			WHERE d.objid = c.oid AND d.deptype = 'e'
		  )
		ORDER BY c.relname`, schema)
	if err != nil {
		return fmt.Errorf("list user objects in schema %q: %w", schema, err)
	}
	var objs []pgSchemaObject
	for rows.Next() {
		var o pgSchemaObject
		if serr := rows.Scan(&o.RelKind, &o.Name); serr != nil {
			_ = rows.Close()
			return fmt.Errorf("scan user object in schema %q: %w", schema, serr)
		}
		objs = append(objs, o)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	stmts := buildCleanPGSchemaStatements(schema, objs)
	if len(stmts) == 0 {
		return nil
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin pre-restore schema cleanup tx: %w", err)
	}
	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("pre-restore cleanup %s: %w", stmt, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit pre-restore schema cleanup: %w", err)
	}
	return nil
}

func restorePostgresSnapshot(ctx context.Context, opts RestoreOptions) error {
	m := opts.Manifest
	queryVers := opts.QueryDBVersionsFn
	if queryVers == nil {
		queryVers = func(qctx context.Context, driver, dsn string) (int, map[string]int, error) {
			return QueryDBVersions(qctx, nil, driver, dsn)
		}
	}
	// Check whether PostgreSQL schema_version & ee_schema_migrations remained unchanged
	// (e.g. transactional DDL rolled back cleanly on migrate failure).
	if !opts.ForcePGRestore {
		curVer, curEE, err := queryVers(ctx, "postgres", opts.DBDSN)
		if err == nil && curVer == m.SchemaVersion && eeMigrationsEqual(curEE, m.EEMigrations) {
			return nil
		}
	}

	pgTools := opts.PGTools
	if pgTools == nil {
		pgTools = ExecPGToolRunner{}
	}
	p, err := parsePostgresDSN(opts.DBDSN)
	if err != nil {
		return err
	}

	// [BUG-V21-06] Verify archive TOC with `pg_restore --list` BEFORE dropping any live objects!
	listOut, lerr := pgTools.Run(ctx, nil, "pg_restore", "--list", m.DBBackupFile)
	if lerr != nil {
		return fmt.Errorf("pg_restore --list verification failed before restore: %v (%s)", lerr, strings.TrimSpace(string(listOut)))
	}
	if len(bytes.TrimSpace(listOut)) == 0 {
		return errors.New("pg_restore --list returned empty archive TOC before restore")
	}

	pgpass, cleanup, err := writeTempPGPass(p, filepath.Dir(m.DBBackupFile))
	if err != nil {
		return fmt.Errorf("create temp .pgpass for restore: %w", err)
	}
	defer cleanup()

	rctx, rcancel := context.WithTimeout(ctx, 5*time.Minute)
	defer rcancel()

	// [BUG-V21-06] Purge all user tables/views/sequences in current_schema() so
	// post-snapshot orphan tables created by a failed upgrade migration never survive rollback!
	cleanFn := opts.CleanPGSchemaFn
	if cleanFn == nil {
		cleanFn = cleanPostgresCurrentSchema
	}
	if err := cleanFn(rctx, opts.DBDSN); err != nil {
		return fmt.Errorf("clean postgres schema before restore: %w", err)
	}

	args := []string{
		"--clean",
		"--if-exists",
		"--single-transaction",
		"--no-owner",
		"--no-privileges",
		"--exit-on-error",
		"--host=" + p.Host,
		"--port=" + p.Port,
		"--username=" + p.User,
		"--dbname=" + p.Database,
		m.DBBackupFile,
	}
	out, err := pgTools.Run(rctx, pgToolEnv(p, pgpass), "pg_restore", args...)
	if err != nil {
		redactedOut := platformdb.RedactDSN(strings.TrimSpace(string(out)))
		if errors.Is(rctx.Err(), context.DeadlineExceeded) || strings.Contains(strings.ToLower(redactedOut), "lock") || strings.Contains(strings.ToLower(redactedOut), "being accessed by other users") {
			return fmt.Errorf("pg_restore failed (active peer connections may be holding locks; stop peer replicas and retry): %v (%s)", err, redactedOut)
		}
		return fmt.Errorf("pg_restore failed: %v (%s)", err, redactedOut)
	}
	// Verify BOTH CE Core schema_version AND EE ee_schema_migrations match pre-upgrade snapshot.
	curVer, curEE, err := queryVers(ctx, "postgres", opts.DBDSN)
	if err != nil {
		return fmt.Errorf("verify postgres schema versions after restore: %w", err)
	}
	if curVer != m.SchemaVersion {
		return fmt.Errorf("postgres schema_version after restore=%d, want %d", curVer, m.SchemaVersion)
	}
	if !eeMigrationsEqual(curEE, m.EEMigrations) {
		return fmt.Errorf("postgres ee_schema_migrations after restore=%v, want %v", curEE, m.EEMigrations)
	}
	return nil
}
