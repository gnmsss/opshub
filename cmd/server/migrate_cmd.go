package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"opshub/internal/app"
	platformconfig "opshub/internal/platform/config"
	platformdb "opshub/internal/platform/db"
	"opshub/internal/server/secret"
)

// runMigrate implements `opshub-server migrate --data <dataDir> [--db-driver ...] [--db-dsn ...]`.
// It resolves configuration (CLI > Env > config.yaml > defaults), runs all CE Core
// migrations and (in -tags ee builds) all EE extension migrations, then exits 0.
func runMigrate(args []string) error {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("OPSHUB_DATA", "./data"), "data directory")
	dbDriver := fs.String("db-driver", envOr("OPSHUB_DB_DRIVER", "sqlite"), "database driver: sqlite (default) or postgres")
	dbDSN := fs.String("db-dsn", envOr("OPSHUB_DB_DSN", ""), "database DSN (default: <data>/opshub.db for sqlite; required for postgres)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	effDataDir := *dataDir
	if !explicit["data"] {
		if env := os.Getenv("OPSHUB_DATA"); env != "" {
			effDataDir = env
		}
	}
	if err := os.MkdirAll(effDataDir, 0o700); err != nil {
		return fmt.Errorf("migrate: ensure data dir: %w", err)
	}
	if err := os.Chmod(effDataDir, 0o700); err != nil {
		return fmt.Errorf("migrate: chmod data dir: %w", err)
	}
	box, err := secret.Open(effDataDir)
	if err != nil {
		return fmt.Errorf("migrate: secret key: %w", err)
	}

	resolved, err := platformconfig.Resolve(platformconfig.CLIInput{
		DataDir:       effDataDir,
		DBDriver:      *dbDriver,
		DBDSN:         *dbDSN,
		ExplicitFlags: explicit,
	}, box, os.Getenv)
	if err != nil {
		return fmt.Errorf("migrate: resolve config: %w", err)
	}

	st, err := openStore(resolved.DataDir, resolved.DBDriver, resolved.DBDSN)
	if err != nil {
		return fmt.Errorf("migrate: core migrations (%s, %s): %w", resolved.DBDriver, platformdb.RedactDSN(resolved.DBDSN), err)
	}
	defer st.Close()

	if err := app.ApplyEditionMigrations(context.Background(), st.PlatformDB()); err != nil {
		return fmt.Errorf("migrate: edition migrations: %w", err)
	}
	return nil
}
