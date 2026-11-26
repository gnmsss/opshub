package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"opshub/internal/server/secret"
)

func testSecretBox(t *testing.T, dataDir string) *secret.Box {
	t.Helper()
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	box, err := secret.Open(dataDir)
	if err != nil {
		t.Fatalf("secret.Open: %v", err)
	}
	return box
}

func TestSaveAtomicEncryptsPostgresDSNAndHardensPermissions(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "opshub-data")
	box := testSecretBox(t, dataDir)

	plainDSN := "postgres://opshub:SuperSecretPass!42@10.0.0.5:5432/opshub?sslmode=require"
	err := SaveAtomic(dataDir, ServerConfig{
		Initialized: true,
		Listen:      ":8443",
		Domain:      "ops.example.com",
		Database: DatabaseConfig{
			Driver: "postgres",
		},
	}, box, plainDSN)
	if err != nil {
		t.Fatalf("SaveAtomic: %v", err)
	}

	dirInfo, err := os.Stat(dataDir)
	if err != nil {
		t.Fatalf("stat dataDir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("dataDir perm=%#o, want 0700", perm)
	}

	cfgPath := ConfigPath(dataDir)
	fileInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat config.yaml: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config.yaml perm=%#o, want 0600", perm)
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config.yaml: %v", err)
	}
	if strings.Contains(string(raw), "SuperSecretPass!42") || strings.Contains(string(raw), "10.0.0.5") {
		t.Fatalf("config.yaml leaked plaintext PG DSN:\n%s", string(raw))
	}
	if !strings.Contains(string(raw), "enc:v2:") {
		t.Fatalf("expected enc:v2: ciphertext in config.yaml:\n%s", string(raw))
	}

	loaded, err := Load(dataDir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !loaded.Initialized || loaded.Version != 1 || loaded.Database.Driver != "postgres" {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}
	dec, err := DecryptDSN(box, loaded.Database.DSNEnc)
	if err != nil {
		t.Fatalf("DecryptDSN: %v", err)
	}
	if dec != plainDSN {
		t.Fatalf("decrypted DSN=%q, want %q", dec, plainDSN)
	}
}

func TestSaveAtomicRejectsMySQL(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	box := testSecretBox(t, dataDir)
	err := SaveAtomic(dataDir, ServerConfig{
		Initialized: true,
		Database:    DatabaseConfig{Driver: "mysql"},
	}, box, "")
	if !errors.Is(err, ErrUnsupportedDriver) {
		t.Fatalf("expected ErrUnsupportedDriver for mysql, got %v", err)
	}
}

func TestResolveFourLevelPrecedence(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	box := testSecretBox(t, dataDir)

	fileDSN := "postgres://fileuser:filepass@10.0.0.1:5432/filedb"
	if err := SaveAtomic(dataDir, ServerConfig{
		Initialized: true,
		Listen:      ":9000",
		Domain:      "file.example.com",
		Database:    DatabaseConfig{Driver: "postgres"},
	}, box, fileDSN); err != nil {
		t.Fatalf("SaveAtomic: %v", err)
	}

	// 1. Default (non-explicit) CLI flags must NOT overwrite config.yaml!
	res, err := Resolve(CLIInput{
		DataDir:       dataDir,
		Listen:        ":8080",  // default flag value, NOT in ExplicitFlags
		DBDriver:      "sqlite", // default flag value, NOT in ExplicitFlags
		ExplicitFlags: map[string]bool{"data": true},
	}, box, func(string) string { return "" })
	if err != nil {
		t.Fatalf("Resolve (file): %v", err)
	}
	if res.Listen != ":9000" || res.Domain != "file.example.com" || res.DBDriver != "postgres" || res.DBDSN != fileDSN {
		t.Fatalf("non-explicit CLI defaults clobbered config.yaml: %+v", res)
	}
	if strings.Contains(res.SafeSummary(), "filepass") {
		t.Fatalf("SafeSummary leaked password: %s", res.SafeSummary())
	}

	// 2. Environment variables override config.yaml.
	envMap := map[string]string{
		"OPSHUB_LISTEN": ":9100",
		"OPSHUB_DB_DSN": "postgres://envuser:envpass@10.0.0.2:5432/envdb",
	}
	resEnv, err := Resolve(CLIInput{
		DataDir:       dataDir,
		Listen:        ":8080",
		ExplicitFlags: map[string]bool{"data": true},
	}, box, func(k string) string { return envMap[k] })
	if err != nil {
		t.Fatalf("Resolve (env): %v", err)
	}
	if resEnv.Listen != ":9100" || resEnv.DBDSN != envMap["OPSHUB_DB_DSN"] || resEnv.Domain != "file.example.com" {
		t.Fatalf("env did not override config.yaml properly: %+v", resEnv)
	}

	// 3. Explicit CLI flags override both env vars and config.yaml.
	resCLI, err := Resolve(CLIInput{
		DataDir:  dataDir,
		Listen:   ":9200",
		DBDriver: "sqlite",
		DBDSN:    filepath.Join(dataDir, "custom.db"),
		ExplicitFlags: map[string]bool{
			"data":      true,
			"listen":    true,
			"db-driver": true,
			"db-dsn":    true,
		},
	}, box, func(k string) string { return envMap[k] })
	if err != nil {
		t.Fatalf("Resolve (cli): %v", err)
	}
	if resCLI.Listen != ":9200" || resCLI.DBDriver != "sqlite" || resCLI.DBDSN != filepath.Join(dataDir, "custom.db") {
		t.Fatalf("explicit CLI did not override env/file: %+v", resCLI)
	}
}

func TestDecideStartupModeMatrix(t *testing.T) {
	ctx := context.Background()

	t.Run("fresh_clean_enters_setup", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "fresh")
		box := testSecretBox(t, dataDir)
		res, err := Resolve(CLIInput{DataDir: dataDir, ExplicitFlags: map[string]bool{"data": true}}, box, func(string) string { return "" })
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		dec, err := DecideStartupMode(ctx, res, nil)
		if err != nil {
			t.Fatalf("DecideStartupMode: %v", err)
		}
		if dec.Mode != ModeSetup {
			t.Fatalf("expected ModeSetup, got %+v", dec)
		}
	})

	t.Run("legacy_v2_sqlite_seamless_normal_mode", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "legacy")
		box := testSecretBox(t, dataDir)
		if err := os.WriteFile(filepath.Join(dataDir, "opshub.db"), []byte("sqlite-placeholder"), 0o600); err != nil {
			t.Fatalf("write legacy db: %v", err)
		}
		res, err := Resolve(CLIInput{DataDir: dataDir, ExplicitFlags: map[string]bool{"data": true}}, box, func(string) string { return "" })
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		dec, err := DecideStartupMode(ctx, res, nil)
		if err != nil {
			t.Fatalf("DecideStartupMode: %v", err)
		}
		if dec.Mode != ModeNormal || !dec.BackfillConfig || dec.Reason != "legacy_sqlite_detected" {
			t.Fatalf("expected legacy Normal Mode + BackfillConfig, got %+v", dec)
		}
	})

	t.Run("external_pg_with_existing_users_skips_setup", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "extpg")
		box := testSecretBox(t, dataDir)
		envMap := map[string]string{
			"OPSHUB_DB_DRIVER": "postgres",
			"OPSHUB_DB_DSN":    "postgres://u:p@127.0.0.1:5432/opshub",
		}
		res, err := Resolve(CLIInput{DataDir: dataDir, ExplicitFlags: map[string]bool{"data": true}}, box, func(k string) string { return envMap[k] })
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		dec, err := DecideStartupMode(ctx, res, func(context.Context, string) (int, error) {
			return 2, nil
		})
		if err != nil {
			t.Fatalf("DecideStartupMode: %v", err)
		}
		if dec.Mode != ModeNormal || !dec.ExistingExternalPGUser || !dec.BackfillConfig {
			t.Fatalf("external PG with users must enter Normal Mode directly: %+v", dec)
		}
		// Must NOT have created any bypass opshub.db!
		if _, statErr := os.Stat(filepath.Join(dataDir, "opshub.db")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("must not create bypass opshub.db for external PG")
		}
	})

	t.Run("external_pg_empty_with_auto_init", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "extpg-auto")
		box := testSecretBox(t, dataDir)
		envMap := map[string]string{
			"OPSHUB_DB_DRIVER": "postgres",
			"OPSHUB_DB_DSN":    "postgres://u:p@127.0.0.1:5432/opshub",
			"OPSHUB_AUTO_INIT": "1",
		}
		res, err := Resolve(CLIInput{DataDir: dataDir, ExplicitFlags: map[string]bool{"data": true}}, box, func(k string) string { return envMap[k] })
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		dec, err := DecideStartupMode(ctx, res, func(context.Context, string) (int, error) {
			return 0, nil
		})
		if err != nil {
			t.Fatalf("DecideStartupMode: %v", err)
		}
		if dec.Mode != ModeNormal || !dec.AutoInit || !dec.BackfillConfig {
			t.Fatalf("expected auto-init Normal Mode, got %+v", dec)
		}
	})

	t.Run("external_pg_empty_without_auto_init_enters_setup", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "extpg-empty")
		box := testSecretBox(t, dataDir)
		envMap := map[string]string{
			"OPSHUB_DB_DRIVER": "postgres",
			"OPSHUB_DB_DSN":    "postgres://u:p@127.0.0.1:5432/opshub",
		}
		res, err := Resolve(CLIInput{DataDir: dataDir, ExplicitFlags: map[string]bool{"data": true}}, box, func(k string) string { return envMap[k] })
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		dec, err := DecideStartupMode(ctx, res, func(context.Context, string) (int, error) {
			return 0, nil
		})
		if err != nil {
			t.Fatalf("DecideStartupMode: %v", err)
		}
		if dec.Mode != ModeSetup {
			t.Fatalf("expected ModeSetup for empty PG without auto-init, got %+v", dec)
		}
	})

	t.Run("auto_init_sqlite_enters_normal", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "auto-sqlite")
		box := testSecretBox(t, dataDir)
		res, err := Resolve(CLIInput{
			DataDir:       dataDir,
			AutoInit:      true,
			ExplicitFlags: map[string]bool{"data": true, "auto-init": true},
		}, box, func(string) string { return "" })
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		dec, err := DecideStartupMode(ctx, res, nil)
		if err != nil {
			t.Fatalf("DecideStartupMode: %v", err)
		}
		if dec.Mode != ModeNormal || !dec.AutoInit || !dec.BackfillConfig {
			t.Fatalf("expected auto-init Normal Mode, got %+v", dec)
		}
	})
}

func TestUpgradeStateGuardBlocksDirtyStates(t *testing.T) {
	dataDir := t.TempDir()
	// Absent file -> allowed
	if err := CheckUpgradeStateGuard(dataDir); err != nil {
		t.Fatalf("absent upgrade-state.json should pass: %v", err)
	}

	// Safe states -> allowed
	for _, st := range []string{UpgradeStateIdle, UpgradeStateCommitted, UpgradeStateRolledBack} {
		if err := os.WriteFile(UpgradeStatePath(dataDir), []byte(`{"upgrade_id":"u1","state":"`+st+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := CheckUpgradeStateGuard(dataDir); err != nil {
			t.Fatalf("state %s should pass, got %v", st, err)
		}
	}

	// Dirty/halted states -> blocked
	for _, st := range []string{UpgradeStateRollbackFailedHalt, UpgradeStateSwapping, UpgradeStateRollingBack} {
		if err := os.WriteFile(UpgradeStatePath(dataDir), []byte(`{"upgrade_id":"u2","state":"`+st+`","backup_dir":"/var/lib/opshub/upgrades/u2","error":"disk full"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		err := CheckUpgradeStateGuard(dataDir)
		if !errors.Is(err, ErrUpgradeDirtyState) {
			t.Fatalf("state %s expected ErrUpgradeDirtyState, got %v", st, err)
		}
		if !strings.Contains(err.Error(), "/var/lib/opshub/upgrades/u2") {
			t.Fatalf("diagnostic error missing backup_dir: %v", err)
		}
	}
}
