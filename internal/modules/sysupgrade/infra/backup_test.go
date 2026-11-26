package infra

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opshub/internal/modules/sysupgrade/domain"
)

type spyPGTools struct {
	missingBins   map[string]bool
	versionOutput map[string]string
	calls         []spyPGCall
	pgpassSeen    []string
	pgpassModes   []os.FileMode
	pgpassContent []string
	onDump        func(args []string) error
	onRestore     func(args []string) error
}

type spyPGCall struct {
	Name string
	Args []string
	Env  []string
}

func (s *spyPGTools) LookPath(name string) (string, error) {
	if s.missingBins[name] {
		return "", errors.New("not found")
	}
	return "/usr/bin/" + name, nil
}

func (s *spyPGTools) Run(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
	s.calls = append(s.calls, spyPGCall{Name: name, Args: append([]string(nil), args...), Env: append([]string(nil), env...)})
	for _, e := range env {
		if strings.HasPrefix(e, "PGPASSFILE=") {
			p := strings.TrimPrefix(e, "PGPASSFILE=")
			s.pgpassSeen = append(s.pgpassSeen, p)
			if info, err := os.Stat(p); err == nil {
				s.pgpassModes = append(s.pgpassModes, info.Mode().Perm())
			}
			if raw, err := os.ReadFile(p); err == nil {
				s.pgpassContent = append(s.pgpassContent, string(raw))
			}
		}
	}
	if len(args) == 1 && args[0] == "--version" {
		if v, ok := s.versionOutput[name]; ok {
			return []byte(v), nil
		}
		return []byte(name + " (PostgreSQL) 16.4\n"), nil
	}
	if name == "pg_dump" {
		for _, a := range args {
			if strings.HasPrefix(a, "--file=") {
				f := strings.TrimPrefix(a, "--file=")
				_ = os.WriteFile(f, []byte("PGDMP-custom-archive-bytes"), 0o600)
			}
		}
		if s.onDump != nil {
			if err := s.onDump(args); err != nil {
				return []byte(err.Error()), err
			}
		}
		return []byte("ok"), nil
	}
	if name == "pg_restore" && len(args) >= 1 && args[0] == "--list" {
		return []byte("; Archive created\n1; 1259 16384 TABLE public users opshub\n"), nil
	}
	if name == "pg_restore" {
		if s.onRestore != nil {
			if err := s.onRestore(args); err != nil {
				return []byte(err.Error()), err
			}
		}
		return []byte("restored"), nil
	}
	return nil, nil
}

func TestPreflightDiskSpaceAndPostgresTools(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "opshub-server")
	if err := os.WriteFile(binPath, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Insufficient disk space must fail.
	res := RunPreflight(context.Background(), PreflightOptions{
		DataDir:     tmp,
		BinaryPath:  binPath,
		DBDriver:    "sqlite",
		DiskSpaceFn: func(string) (uint64, error) { return 100 << 20, nil },
	})
	if res.Passed {
		t.Fatalf("expected preflight failure on insufficient disk space, got passed")
	}

	// 2. Sufficient disk space on SQLite passes.
	res = RunPreflight(context.Background(), PreflightOptions{
		DataDir:     tmp,
		BinaryPath:  binPath,
		DBDriver:    "sqlite",
		DiskSpaceFn: func(string) (uint64, error) { return 2 << 30, nil },
	})
	if !res.Passed {
		t.Fatalf("expected sqlite preflight pass, got checks=%+v", res.Checks)
	}

	// 3. PostgreSQL missing pg_dump must fail.
	res = RunPreflight(context.Background(), PreflightOptions{
		DataDir:         tmp,
		BinaryPath:      binPath,
		DBDriver:        "postgres",
		DBDSN:           "postgres://u:p@127.0.0.1:5432/opshub",
		IsHAMode:        true,
		DiskSpaceFn:     func(string) (uint64, error) { return 2 << 30, nil },
		PGServerMajorFn: func(context.Context, string) (int, error) { return 16, nil },
		PGTools:         &spyPGTools{missingBins: map[string]bool{"pg_dump": true}},
	})
	if res.Passed || res.HAWarning == "" {
		t.Fatalf("expected missing pg_dump failure + HAWarning, got passed=%v warn=%q", res.Passed, res.HAWarning)
	}

	// 4. PostgreSQL pg_dump major 14 < server major 16 must fail.
	res = RunPreflight(context.Background(), PreflightOptions{
		DataDir:         tmp,
		BinaryPath:      binPath,
		DBDriver:        "postgres",
		DBDSN:           "postgres://u:p@127.0.0.1:5432/opshub",
		DiskSpaceFn:     func(string) (uint64, error) { return 2 << 30, nil },
		PGServerMajorFn: func(context.Context, string) (int, error) { return 16, nil },
		PGTools: &spyPGTools{versionOutput: map[string]string{
			"pg_dump":    "pg_dump (PostgreSQL) 14.9",
			"pg_restore": "pg_restore (PostgreSQL) 16.4",
		}},
	})
	if res.Passed {
		t.Fatalf("expected pg_dump major 14 < server 16 failure")
	}

	// 5. PostgreSQL pg_dump 16.4 + pg_restore 16.4 vs server 16 passes.
	res = RunPreflight(context.Background(), PreflightOptions{
		DataDir:         tmp,
		BinaryPath:      binPath,
		DBDriver:        "postgres",
		DBDSN:           "postgres://u:p@127.0.0.1:5432/opshub",
		DiskSpaceFn:     func(string) (uint64, error) { return 2 << 30, nil },
		PGServerMajorFn: func(context.Context, string) (int, error) { return 16, nil },
		PGTools:         &spyPGTools{},
	})
	if !res.Passed {
		t.Fatalf("expected compatible PG tools preflight pass, got checks=%+v", res.Checks)
	}
}

func TestFaultInjection_PostgresDumpAndRestoreTempPGPassZeroArgvLeak(t *testing.T) {
	tmp := t.TempDir()
	secretPass := "S3cr3t:Pass\\Word99!"
	dsn := "postgres://opshub_admin:S3cr3t%3APass%5CWord99%21@pg.internal:5432/opshub_prod?sslmode=require"

	spy := &spyPGTools{}
	dumpPath := filepath.Join(tmp, "opshub.pg.dump")
	if err := dumpPostgresConsistent(context.Background(), spy, dsn, dumpPath); err != nil {
		t.Fatalf("dumpPostgresConsistent: %v", err)
	}

	// Verify pg_dump + pg_restore --list were called, password NEVER appeared in argv,
	// PGPASSFILE had mode 0600 with escaped password, and was deleted after return!
	if len(spy.calls) != 2 || spy.calls[0].Name != "pg_dump" || spy.calls[1].Name != "pg_restore" {
		t.Fatalf("unexpected pg tool calls: %+v", spy.calls)
	}
	for _, c := range spy.calls {
		for _, a := range c.Args {
			if strings.Contains(a, secretPass) || strings.Contains(a, "S3cr3t") {
				t.Fatalf("SECURITY VIOLATION: password leaked in %s argv: %q", c.Name, a)
			}
		}
	}
	if len(spy.pgpassSeen) != 1 {
		t.Fatalf("expected 1 PGPASSFILE during pg_dump, got %d", len(spy.pgpassSeen))
	}
	if spy.pgpassModes[0] != 0o600 {
		t.Fatalf("PGPASSFILE mode=%o, want 0600", spy.pgpassModes[0])
	}
	if !strings.Contains(spy.pgpassContent[0], `pg.internal:5432:opshub_prod:opshub_admin:S3cr3t\:Pass\\Word99!`) {
		t.Fatalf("unexpected .pgpass content: %q", spy.pgpassContent[0])
	}
	if _, err := os.Stat(spy.pgpassSeen[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temp .pgpass was NOT cleaned up after pg_dump: err=%v", err)
	}

	// Prepare binary & manifest for RestoreSnapshot PG tests.
	liveBin := filepath.Join(tmp, "opshub-server")
	prevBin := filepath.Join(tmp, "opshub-server.prev")
	if err := os.WriteFile(liveBin, []byte("new-broken-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prevBin, []byte("old-good-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	binSHA, _, _ := FileSHA256(prevBin)
	dumpSHA, _, _ := FileSHA256(dumpPath)
	manifest := &domain.BackupManifest{
		UpgradeID:          "upg-pg-1",
		DBDriver:           "postgres",
		DBBackupFile:       dumpPath,
		DBBackupSHA256:     dumpSHA,
		SchemaVersion:      14,
		EEMigrations:       map[string]int{"ha": 3},
		ServerBinaryPath:   liveBin,
		ServerBackupPath:   prevBin,
		ServerBackupSHA256: binSHA,
	}

	// Case A: Transactional DDL rollback kept schema_version == 14 -> skip destructive pg_restore.
	spyNoop := &spyPGTools{}
	if err := RestoreSnapshot(context.Background(), RestoreOptions{
		DataDir:  tmp,
		DBDSN:    dsn,
		Manifest: manifest,
		PGTools:  spyNoop,
		QueryDBVersionsFn: func(context.Context, string, string) (int, map[string]int, error) {
			return 14, map[string]int{"ha": 3}, nil
		},
	}); err != nil {
		t.Fatalf("RestoreSnapshot (tx unchanged): %v", err)
	}
	if len(spyNoop.calls) != 0 {
		t.Fatalf("expected 0 pg_restore calls when schema unchanged, got %d", len(spyNoop.calls))
	}

	// Case B: Schema changed (14 -> 15) -> must verify --list, clean schema, then invoke pg_restore!
	restoredSchema := 15
	cleanedSchema := false
	spyRestore := &spyPGTools{
		onRestore: func(args []string) error {
			restoredSchema = 14
			return nil
		},
	}
	if err := RestoreSnapshot(context.Background(), RestoreOptions{
		DataDir:  tmp,
		DBDSN:    dsn,
		Manifest: manifest,
		PGTools:  spyRestore,
		CleanPGSchemaFn: func(context.Context, string) error {
			cleanedSchema = true
			return nil
		},
		QueryDBVersionsFn: func(context.Context, string, string) (int, map[string]int, error) {
			return restoredSchema, map[string]int{"ha": 3}, nil
		},
	}); err != nil {
		t.Fatalf("RestoreSnapshot (schema changed): %v", err)
	}
	if !cleanedSchema {
		t.Fatalf("expected CleanPGSchemaFn to run before pg_restore")
	}
	if len(spyRestore.calls) != 2 || spyRestore.calls[0].Name != "pg_restore" || spyRestore.calls[0].Args[0] != "--list" || spyRestore.calls[1].Name != "pg_restore" {
		t.Fatalf("expected pg_restore --list followed by pg_restore, got %+v", spyRestore.calls)
	}
	joined := strings.Join(spyRestore.calls[1].Args, " ")
	for _, flag := range []string{"--clean", "--if-exists", "--single-transaction", "--no-owner", "--no-privileges", "--exit-on-error"} {
		if !strings.Contains(joined, flag) {
			t.Fatalf("pg_restore missing required flag %s in args=%q", flag, joined)
		}
	}
	if strings.Contains(joined, "S3cr3t") {
		t.Fatalf("SECURITY VIOLATION: password leaked in pg_restore argv: %q", joined)
	}
	if len(spyRestore.pgpassSeen) != 1 || spyRestore.pgpassModes[0] != 0o600 {
		t.Fatalf("expected mode 0600 PGPASSFILE for pg_restore")
	}
	if _, err := os.Stat(spyRestore.pgpassSeen[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temp .pgpass was NOT cleaned up after pg_restore")
	}
	gotBin, _ := os.ReadFile(liveBin)
	if string(gotBin) != "old-good-bin" {
		t.Fatalf("binary not restored: got %q", string(gotBin))
	}
}

func TestSnapshotRetentionPrunesToLatestThree(t *testing.T) {
	tmp := t.TempDir()
	st := NewStateStore(tmp)
	ids := []string{"upg-1", "upg-2", "upg-3", "upg-4", "upg-5"}
	base := time.Now().Add(-5 * time.Hour)
	for i, id := range ids {
		dir := st.UpgradeDir(id)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		ts := base.Add(time.Duration(i) * time.Hour)
		_ = os.Chtimes(dir, ts, ts)
	}
	if err := st.PruneOldSnapshots(3, nil); err != nil {
		t.Fatalf("PruneOldSnapshots: %v", err)
	}
	for _, oldID := range []string{"upg-1", "upg-2"} {
		if _, err := os.Stat(st.UpgradeDir(oldID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s to be pruned", oldID)
		}
	}
	for _, keepID := range []string{"upg-3", "upg-4", "upg-5"} {
		if _, err := os.Stat(st.UpgradeDir(keepID)); err != nil {
			t.Fatalf("expected %s to be retained: %v", keepID, err)
		}
	}
}

func TestParsePostgresDSNQuotedSpacesAndEEMigrationsRestoreVerification(t *testing.T) {
	// [P1-4] Quoted password containing spaces & escaped quotes must parse cleanly.
	p, err := parsePostgresDSN(`host=pg.prod.internal port=5433 user=opshub password='my secret \'pass\' 2026' dbname=opshub_ee sslmode=verify-full`)
	if err != nil {
		t.Fatalf("parsePostgresDSN: %v", err)
	}
	if p.Host != "pg.prod.internal" || p.Port != "5433" || p.User != "opshub" ||
		p.Password != `my secret 'pass' 2026` || p.Database != "opshub_ee" || p.SSLMode != "verify-full" {
		t.Fatalf("unexpected parsed PG params: %+v", p)
	}

	// [P1-4] .pgpass must live in a 0700 private subdir of the upgrade dir, NOT global /tmp.
	tmp := t.TempDir()
	dumpPath := filepath.Join(tmp, "opshub.pg.dump")
	spy := &spyPGTools{}
	if err := dumpPostgresConsistent(context.Background(), spy, "postgres://u:p@127.0.0.1:5432/opshub", dumpPath); err != nil {
		t.Fatalf("dumpPostgresConsistent: %v", err)
	}
	if len(spy.pgpassSeen) != 1 || !strings.HasPrefix(spy.pgpassSeen[0], tmp+string(filepath.Separator)) {
		t.Fatalf("expected .pgpass inside private subdir of %s, got %v", tmp, spy.pgpassSeen)
	}
	if _, err := os.Stat(filepath.Dir(spy.pgpassSeen[0])); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected private .pgpass dir to be deleted on cleanup")
	}

	// [P1-4] RestoreSnapshot MUST fail if ee_schema_migrations drifted after pg_restore!
	liveBin := filepath.Join(tmp, "opshub-server")
	prevBin := filepath.Join(tmp, "opshub-server.prev")
	_ = os.WriteFile(liveBin, []byte("new"), 0o755)
	_ = os.WriteFile(prevBin, []byte("old"), 0o755)
	binSHA, _, _ := FileSHA256(prevBin)
	dumpSHA, _, _ := FileSHA256(dumpPath)
	m := &domain.BackupManifest{
		UpgradeID:          "upg-pg-ee-check",
		DBDriver:           "postgres",
		DBBackupFile:       dumpPath,
		DBBackupSHA256:     dumpSHA,
		SchemaVersion:      14,
		EEMigrations:       map[string]int{"ha": 3},
		ServerBinaryPath:   liveBin,
		ServerBackupPath:   prevBin,
		ServerBackupSHA256: binSHA,
	}
	err = RestoreSnapshot(context.Background(), RestoreOptions{
		DataDir:         tmp,
		DBDSN:           "postgres://u:p@127.0.0.1:5432/opshub",
		Manifest:        m,
		PGTools:         &spyPGTools{},
		ForcePGRestore:  true,
		CleanPGSchemaFn: func(context.Context, string) error { return nil },
		QueryDBVersionsFn: func(context.Context, string, string) (int, map[string]int, error) {
			// Core matches (14), but EE ha version drifted to 4!
			return 14, map[string]int{"ha": 4}, nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "ee_schema_migrations") {
		t.Fatalf("expected ee_schema_migrations mismatch error, got %v", err)
	}
}

// [BUG-V21-06] Verifies safe identifier quoting, orphan-table cleanup SQL generation
// for custom search_path schemas, and strict order: pg_restore --list -> clean -> pg_restore.
func TestBUGV2106_CleanPGSchemaSQLQuotingAndOrphanCleanupOrder(t *testing.T) {
	if got := quotePGIdent(`custom"schema;DROP`); got != `"custom""schema;DROP"` {
		t.Fatalf("quotePGIdent unsafe escaping: %s", got)
	}
	stmts := buildCleanPGSchemaStatements("ops_custom", []pgSchemaObject{
		{RelKind: "r", Name: "qa_pg_dirty_mig_probe"},
		{RelKind: "p", Name: "audit_partitions"},
		{RelKind: "v", Name: "v_active_hosts"},
		{RelKind: "m", Name: "mv_metrics_rollup"},
		{RelKind: "S", Name: "custom_seq"},
	})
	want := []string{
		`DROP MATERIALIZED VIEW IF EXISTS "ops_custom"."mv_metrics_rollup" CASCADE`,
		`DROP VIEW IF EXISTS "ops_custom"."v_active_hosts" CASCADE`,
		`DROP TABLE IF EXISTS "ops_custom"."qa_pg_dirty_mig_probe" CASCADE`,
		`DROP TABLE IF EXISTS "ops_custom"."audit_partitions" CASCADE`,
		`DROP SEQUENCE IF EXISTS "ops_custom"."custom_seq" CASCADE`,
	}
	if len(stmts) != len(want) {
		t.Fatalf("got %d statements %v, want %d", len(stmts), stmts, len(want))
	}
	for i := range want {
		if stmts[i] != want[i] {
			t.Fatalf("stmt[%d] = %q, want %q", i, stmts[i], want[i])
		}
	}

	// Verify strict execution order: --list -> clean -> pg_restore!
	tmp := t.TempDir()
	liveBin := filepath.Join(tmp, "opshub-server")
	prevBin := filepath.Join(tmp, "opshub-server.prev")
	dumpPath := filepath.Join(tmp, "opshub.pg.dump")
	_ = os.WriteFile(liveBin, []byte("new"), 0o755)
	_ = os.WriteFile(prevBin, []byte("old"), 0o755)
	_ = os.WriteFile(dumpPath, []byte("PGDMP-valid"), 0o600)
	binSHA, _, _ := FileSHA256(prevBin)
	dumpSHA, _, _ := FileSHA256(dumpPath)
	m := &domain.BackupManifest{
		UpgradeID:          "upg-pg-order",
		DBDriver:           "postgres",
		DBBackupFile:       dumpPath,
		DBBackupSHA256:     dumpSHA,
		SchemaVersion:      14,
		ServerBinaryPath:   liveBin,
		ServerBackupPath:   prevBin,
		ServerBackupSHA256: binSHA,
	}

	var order []string
	spy := &spyPGTools{
		onRestore: func(args []string) error {
			order = append(order, "pg_restore")
			return nil
		},
	}
	if err := RestoreSnapshot(context.Background(), RestoreOptions{
		DataDir:        tmp,
		DBDSN:          "postgres://u:p@127.0.0.1:5432/opshub",
		Manifest:       m,
		PGTools:        spy,
		ForcePGRestore: true,
		CleanPGSchemaFn: func(context.Context, string) error {
			if len(spy.calls) != 1 || spy.calls[0].Args[0] != "--list" {
				t.Fatalf("CleanPGSchemaFn ran before pg_restore --list verification! calls=%+v", spy.calls)
			}
			order = append(order, "clean_schema")
			return nil
		},
		QueryDBVersionsFn: func(context.Context, string, string) (int, map[string]int, error) {
			return 14, nil, nil
		},
	}); err != nil {
		t.Fatalf("RestoreSnapshot order test failed: %v", err)
	}
	if strings.Join(order, "->") != "clean_schema->pg_restore" {
		t.Fatalf("unexpected execution order: %v", order)
	}
}

// [BUG-V21-10] Verifies full PostgreSQL TLS certificate parameter parsing
// (sslmode, sslrootcert, sslcert, sslkey, sslcrl) for BOTH URL and keyword=value
// DSNs (including quoted paths with spaces) and complete env propagation into
// pg_dump and pg_restore with zero password leakage in argv.
func TestBUGV2110_PostgresTLSParamsPropagationForDumpAndRestore(t *testing.T) {
	assertEnvHas := func(t *testing.T, tool string, env []string, want map[string]string) {
		t.Helper()
		got := make(map[string]string, len(env))
		for _, kv := range env {
			if k, v, ok := strings.Cut(kv, "="); ok {
				got[k] = v
			}
		}
		for k, wv := range want {
			if got[k] != wv {
				t.Fatalf("%s missing/mismatched env %s: got %q, want %q (all env=%v)", tool, k, got[k], wv, env)
			}
		}
	}
	assertNoSecretInArgs := func(t *testing.T, calls []spyPGCall, secret string) {
		t.Helper()
		for _, c := range calls {
			for _, a := range c.Args {
				if strings.Contains(a, secret) {
					t.Fatalf("SECURITY VIOLATION: password leaked in %s argv: %q", c.Name, a)
				}
			}
		}
	}

	cases := []struct {
		name      string
		dsn       string
		secret    string
		wantTLS   map[string]string
		wantHost  string
		wantPort  string
		wantDB    string
	}{
		{
			name:   "URL_DSN_VerifyFull_AllTLSCerts",
			dsn:    "postgres://opshub_tls:TopS3cr3t%21Pg@pg-tls.internal:5432/opshub_ha?sslmode=verify-full&sslrootcert=/etc/opshub/pg-ca.crt&sslcert=/etc/opshub/client.crt&sslkey=/etc/opshub/client.key&sslcrl=/etc/opshub/pg-ca.crl",
			secret: "TopS3cr3t",
			wantTLS: map[string]string{
				"PGSSLMODE":     "verify-full",
				"PGSSLROOTCERT": "/etc/opshub/pg-ca.crt",
				"PGSSLCERT":     "/etc/opshub/client.crt",
				"PGSSLKEY":      "/etc/opshub/client.key",
				"PGSSLCRL":      "/etc/opshub/pg-ca.crl",
			},
			wantHost: "pg-tls.internal",
			wantPort: "5432",
			wantDB:   "opshub_ha",
		},
		{
			name:   "KeywordValue_DSN_QuotedPaths_AllTLSCerts",
			dsn:    `host=pg-kv.internal port=5433 user=opshub_kv password='KV S3cr3t Pass!' dbname=opshub_ee sslmode=verify-full sslrootcert='/etc/opshub/tls certs/pg-ca.crt' sslcert="/etc/opshub/tls certs/client.crt" sslkey='/etc/opshub/tls certs/client.key' sslcrl=/etc/opshub/pg-ca.crl`,
			secret: "S3cr3t",
			wantTLS: map[string]string{
				"PGSSLMODE":     "verify-full",
				"PGSSLROOTCERT": "/etc/opshub/tls certs/pg-ca.crt",
				"PGSSLCERT":     "/etc/opshub/tls certs/client.crt",
				"PGSSLKEY":      "/etc/opshub/tls certs/client.key",
				"PGSSLCRL":      "/etc/opshub/pg-ca.crl",
			},
			wantHost: "pg-kv.internal",
			wantPort: "5433",
			wantDB:   "opshub_ee",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := parsePostgresDSN(tc.dsn)
			if err != nil {
				t.Fatalf("parsePostgresDSN: %v", err)
			}
			if p.Host != tc.wantHost || p.Port != tc.wantPort || p.Database != tc.wantDB {
				t.Fatalf("parsed conn mismatch: got %+v", p)
			}
			if p.SSLMode != tc.wantTLS["PGSSLMODE"] ||
				p.SSLRootCert != tc.wantTLS["PGSSLROOTCERT"] ||
				p.SSLCert != tc.wantTLS["PGSSLCERT"] ||
				p.SSLKey != tc.wantTLS["PGSSLKEY"] ||
				p.SSLCRL != tc.wantTLS["PGSSLCRL"] {
				t.Fatalf("parsed TLS fields mismatch: got %+v, want %+v", p, tc.wantTLS)
			}

			tmp := t.TempDir()
			dumpPath := filepath.Join(tmp, "opshub.pg.dump")
			dumpSpy := &spyPGTools{}
			if err := dumpPostgresConsistent(context.Background(), dumpSpy, tc.dsn, dumpPath); err != nil {
				t.Fatalf("dumpPostgresConsistent: %v", err)
			}
			if len(dumpSpy.calls) != 2 || dumpSpy.calls[0].Name != "pg_dump" {
				t.Fatalf("unexpected pg_dump calls: %+v", dumpSpy.calls)
			}
			assertEnvHas(t, "pg_dump", dumpSpy.calls[0].Env, tc.wantTLS)
			assertNoSecretInArgs(t, dumpSpy.calls, tc.secret)

			liveBin := filepath.Join(tmp, "opshub-server")
			prevBin := filepath.Join(tmp, "opshub-server.prev")
			_ = os.WriteFile(liveBin, []byte("new"), 0o755)
			_ = os.WriteFile(prevBin, []byte("old"), 0o755)
			binSHA, _, _ := FileSHA256(prevBin)
			dumpSHA, _, _ := FileSHA256(dumpPath)
			manifest := &domain.BackupManifest{
				UpgradeID:          "upg-tls-restore",
				DBDriver:           "postgres",
				DBBackupFile:       dumpPath,
				DBBackupSHA256:     dumpSHA,
				SchemaVersion:      14,
				ServerBinaryPath:   liveBin,
				ServerBackupPath:   prevBin,
				ServerBackupSHA256: binSHA,
			}

			restoreSpy := &spyPGTools{}
			if err := RestoreSnapshot(context.Background(), RestoreOptions{
				DataDir:         tmp,
				DBDSN:           tc.dsn,
				Manifest:        manifest,
				PGTools:         restoreSpy,
				ForcePGRestore:  true,
				CleanPGSchemaFn: func(context.Context, string) error { return nil },
				QueryDBVersionsFn: func(context.Context, string, string) (int, map[string]int, error) {
					return 14, nil, nil
				},
			}); err != nil {
				t.Fatalf("RestoreSnapshot: %v", err)
			}
			if len(restoreSpy.calls) != 2 || restoreSpy.calls[1].Name != "pg_restore" {
				t.Fatalf("unexpected pg_restore calls: %+v", restoreSpy.calls)
			}
			assertEnvHas(t, "pg_restore", restoreSpy.calls[1].Env, tc.wantTLS)
			assertNoSecretInArgs(t, restoreSpy.calls, tc.secret)
		})
	}
}
