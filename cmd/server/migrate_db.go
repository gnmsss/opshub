package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"opshub/internal/app"
	platformdb "opshub/internal/platform/db"
	"opshub/internal/server/store"
)

const migrateSampleSideLimit = 50

// MigrateDBOptions configures SQLite-to-PostgreSQL 16 lossless migration.
type MigrateDBOptions struct {
	FromSQLite string
	ToPostgres string
	DryRun     bool
	VerifyOnly bool
	Out        io.Writer
}

// TableMigrationResult captures per-table migration & verification metrics.
type TableMigrationResult struct {
	Table            string `json:"table"`
	SQLiteRows       int64  `json:"sqlite_rows"`
	PostgresRows     int64  `json:"postgres_rows"`
	SampledRows      int    `json:"sampled_rows"`
	SQLiteChecksum   string `json:"sqlite_checksum,omitempty"`
	PostgresChecksum string `json:"postgres_checksum,omitempty"`
	ChecksumMatch    bool   `json:"checksum_match"`
	Status           string `json:"status"` // planned | verified | mismatch
}

// MigrateReport is the structured JSON verification report emitted by migrate-db.
type MigrateReport struct {
	Mode               string                 `json:"mode"` // migrate | dry_run | verify_only
	EditionBuild       string                 `json:"edition_build"`
	FromSQLite         string                 `json:"from_sqlite"`
	ToPostgres         string                 `json:"to_postgres"`
	WALCheckpointed    bool                   `json:"wal_checkpointed"`
	TablesTotal        int                    `json:"tables_total"`
	TotalSQLiteRows    int64                  `json:"total_sqlite_rows"`
	TotalPostgresRows  int64                  `json:"total_postgres_rows"`
	SequencesAdvanced  int                    `json:"sequences_advanced"`
	Verified           bool                   `json:"verified"`
	DurationMs         int64                  `json:"duration_ms"`
	Tables             []TableMigrationResult `json:"tables"`
}

func migrateDB(args []string) error {
	fs := flag.NewFlagSet("migrate-db", flag.ContinueOnError)
	fromSQLite := fs.String("from-sqlite", "", "path to source SQLite database (e.g. ./data/opshub.db)")
	toPostgres := fs.String("to-postgres", "", "target PostgreSQL 16 DSN (e.g. postgres://user:pass@host:5432/opshub?sslmode=disable)")
	dryRun := fs.Bool("dry-run", false, "checkpoint and inspect source/target without writing to PostgreSQL")
	verifyOnly := fs.Bool("verify-only", false, "verify row counts and sample checksums between SQLite and PostgreSQL without modifying data")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dryRun && *verifyOnly {
		return errors.New("--dry-run and --verify-only are mutually exclusive")
	}
	report, err := RunMigrateDB(context.Background(), MigrateDBOptions{
		FromSQLite: *fromSQLite,
		ToPostgres: *toPostgres,
		DryRun:     *dryRun,
		VerifyOnly: *verifyOnly,
		Out:        os.Stdout,
	})
	if report != nil {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	}
	return err
}

// RunMigrateDB executes SQLite -> PostgreSQL 16 lossless migration, dry-run
// inspection, or post-migration parity verification.
func RunMigrateDB(ctx context.Context, opts MigrateDBOptions) (*MigrateReport, error) {
	started := time.Now()
	sqlitePath := strings.TrimSpace(opts.FromSQLite)
	pgDSN := strings.TrimSpace(opts.ToPostgres)
	if sqlitePath == "" {
		return nil, errors.New("--from-sqlite is required")
	}
	if pgDSN == "" {
		return nil, errors.New("--to-postgres is required")
	}
	if info, err := os.Stat(sqlitePath); err != nil {
		return nil, fmt.Errorf("source sqlite %q: %w", sqlitePath, err)
	} else if info.IsDir() {
		return nil, fmt.Errorf("source sqlite %q is a directory", sqlitePath)
	}

	mode := "migrate"
	if opts.DryRun {
		mode = "dry_run"
	} else if opts.VerifyOnly {
		mode = "verify_only"
	}
	report := &MigrateReport{
		Mode:         mode,
		EditionBuild: app.BuildEdition,
		FromSQLite:   sqlitePath,
		ToPostgres:   platformdb.RedactDSN(pgDSN),
	}

	// Step 1: Open source SQLite and run PRAGMA wal_checkpoint(TRUNCATE) for a
	// consistent, self-contained snapshot.
	sqliteDB, err := platformdb.OpenSQLite(sqlitePath)
	if err != nil {
		return report, fmt.Errorf("open source sqlite: %w", err)
	}
	defer sqliteDB.Close()

	if _, err := sqliteDB.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return report, fmt.Errorf("sqlite wal_checkpoint(TRUNCATE): %w", err)
	}
	report.WALCheckpointed = true

	sqliteTables, err := listSQLiteTables(ctx, sqliteDB)
	if err != nil {
		return report, fmt.Errorf("list sqlite tables: %w", err)
	}

	if opts.DryRun {
		pgCheck, err := platformdb.OpenPostgres(platformdb.PostgresConfig{DSN: pgDSN})
		if err != nil {
			return report, fmt.Errorf("connect target postgres: %w", err)
		}
		_ = pgCheck.Close()

		for _, tbl := range sqliteTables {
			cnt, cerr := countTableRows(ctx, sqliteDB, tbl)
			if cerr != nil {
				return report, fmt.Errorf("count sqlite %s: %w", tbl, cerr)
			}
			report.TotalSQLiteRows += cnt
			report.Tables = append(report.Tables, TableMigrationResult{
				Table:      tbl,
				SQLiteRows: cnt,
				Status:     "planned",
			})
		}
		report.TablesTotal = len(report.Tables)
		report.Verified = true
		report.DurationMs = time.Since(started).Milliseconds()
		return report, nil
	}

	// Step 2: Open target PostgreSQL. In migrate mode, initialize v1_baseline_pg.sql
	// and any compiled EE migrations (-tags ee). In verify-only mode, open read-only
	// without mutating target schema.
	var pgDB *platformdb.DB
	if opts.VerifyOnly {
		pgDB, err = platformdb.OpenPostgres(platformdb.PostgresConfig{DSN: pgDSN})
		if err != nil {
			return report, fmt.Errorf("open target postgres: %w", err)
		}
		defer pgDB.Close()
	} else {
		pgStore, err := store.OpenPostgres(pgDSN)
		if err != nil {
			return report, fmt.Errorf("init target postgres schema: %w", err)
		}
		defer pgStore.Close()
		pgDB = pgStore.PlatformDB()
		if err := app.ApplyEditionMigrations(ctx, pgDB); err != nil {
			return report, fmt.Errorf("apply target postgres EE migrations: %w", err)
		}
	}

	pgTables, err := listPostgresTables(ctx, pgDB)
	if err != nil {
		return report, fmt.Errorf("list postgres tables: %w", err)
	}

	commonSet := make(map[string]bool)
	pgSet := make(map[string]bool, len(pgTables))
	for _, t := range pgTables {
		pgSet[t] = true
	}
	for _, t := range sqliteTables {
		if pgSet[t] {
			commonSet[t] = true
		}
	}

	orderedTables, err := topoSortPostgresTables(ctx, pgDB, commonSet)
	if err != nil {
		return report, fmt.Errorf("topological sort tables: %w", err)
	}
	report.TablesTotal = len(orderedTables)

	if opts.VerifyOnly {
		allOK, verr := verifyTables(ctx, sqliteDB, pgDB, orderedTables, report)
		report.Verified = allOK
		report.DurationMs = time.Since(started).Milliseconds()
		if verr != nil {
			return report, verr
		}
		if !allOK {
			return report, errors.New("migrate-db verification failed: row count or checksum mismatch")
		}
		return report, nil
	}

	// Guard against clobbering an already-populated target PostgreSQL DB.
	var existingUsers, existingServers int64
	_ = pgDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&existingUsers)
	_ = pgDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers`).Scan(&existingServers)
	if existingUsers > 0 || existingServers > 0 {
		return report, fmt.Errorf("target postgres database is not empty (users=%d, servers=%d); aborting to prevent data loss", existingUsers, existingServers)
	}

	// Step 3: Copy ALL tables in topological foreign-key order inside a single
	// PostgreSQL transaction, advance sequences, and verify parity before Commit!
	tx, err := pgDB.BeginTx(ctx, nil)
	if err != nil {
		return report, fmt.Errorf("begin postgres transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Clear idempotent baseline seed rows inserted by v1_baseline_pg.sql so
	// SQLite's exact terminal_snippets, organizations, roles, backup_storages,
	// and alert_rules rows are restored without PK conflicts or duplicate defaults.
	for _, seedTable := range []string{"terminal_snippets", "alert_rules", "backup_storages", "roles", "organizations"} {
		if commonSet[seedTable] {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+quoteIdent(seedTable)); err != nil {
				return report, fmt.Errorf("clear baseline seed table %s: %w", seedTable, err)
			}
		}
	}

	for _, tbl := range orderedTables {
		cols, err := commonTableColumns(ctx, sqliteDB, pgDB, tbl)
		if err != nil {
			return report, fmt.Errorf("inspect columns for %s: %w", tbl, err)
		}
		if len(cols) == 0 {
			continue
		}
		if err := copyTableData(ctx, sqliteDB, tx, tbl, cols); err != nil {
			return report, fmt.Errorf("copy table %s: %w", tbl, err)
		}
	}

	// Advance ALL owned PostgreSQL sequences via setval(...) so subsequent inserts
	// never collide with migrated primary keys.
	seqCount, err := advancePostgresSequences(ctx, tx, commonSet)
	if err != nil {
		return report, fmt.Errorf("advance postgres sequences: %w", err)
	}
	report.SequencesAdvanced = seqCount

	// Step 4: Post-migration row-count + sample SHA-256 checksum verification
	// across EVERY migrated table BEFORE committing the transaction!
	allOK, verr := verifyTables(ctx, sqliteDB, tx, orderedTables, report)
	report.Verified = allOK
	if verr != nil {
		return report, fmt.Errorf("verify migrated tables: %w", verr)
	}
	if !allOK {
		return report, errors.New("post-migration verification mismatch; transaction rolled back")
	}

	if err := tx.Commit(); err != nil {
		return report, fmt.Errorf("commit postgres migration: %w", err)
	}
	report.DurationMs = time.Since(started).Milliseconds()
	return report, nil
}

type queryExecutor interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type columnMeta struct {
	Name       string
	PGDataType string
}

func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func isIgnoredMetaTable(name string) bool {
	switch name {
	case "schema_version", "ee_schema_migrations":
		return true
	default:
		return strings.HasPrefix(name, "sqlite_")
	}
}

func listSQLiteTables(ctx context.Context, db *platformdb.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		if !isIgnoredMetaTable(name) {
			out = append(out, name)
		}
	}
	return out, rows.Err()
}

func listPostgresTables(ctx context.Context, db *platformdb.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT table_name
		FROM information_schema.tables
		WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
		ORDER BY table_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		if !isIgnoredMetaTable(name) {
			out = append(out, name)
		}
	}
	return out, rows.Err()
}

// topoSortPostgresTables sorts commonTables in parent-before-child order using
// PostgreSQL's live pg_constraint foreign-key graph (Kahn's algorithm).
func topoSortPostgresTables(ctx context.Context, pgDB *platformdb.DB, commonTables map[string]bool) ([]string, error) {
	inDegree := make(map[string]int, len(commonTables))
	children := make(map[string]map[string]bool, len(commonTables))
	for t := range commonTables {
		inDegree[t] = 0
		children[t] = make(map[string]bool)
	}

	rows, err := pgDB.QueryContext(ctx, `
		SELECT child.relname AS child_table, parent.relname AS parent_table
		FROM pg_constraint c
		JOIN pg_class child ON child.oid = c.conrelid
		JOIN pg_namespace cn ON cn.oid = child.relnamespace
		JOIN pg_class parent ON parent.oid = c.confrelid
		JOIN pg_namespace pn ON pn.oid = parent.relnamespace
		WHERE c.contype = 'f' AND cn.nspname = 'public' AND pn.nspname = 'public'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var child, parent string
		if err := rows.Scan(&child, &parent); err != nil {
			return nil, err
		}
		if child == parent || !commonTables[child] || !commonTables[parent] {
			continue
		}
		if !children[parent][child] {
			children[parent][child] = true
			inDegree[child]++
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var queue []string
	for t, deg := range inDegree {
		if deg == 0 {
			queue = append(queue, t)
		}
	}
	sort.Strings(queue)

	ordered := make([]string, 0, len(commonTables))
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		ordered = append(ordered, curr)

		var nextReady []string
		for ch := range children[curr] {
			inDegree[ch]--
			if inDegree[ch] == 0 {
				nextReady = append(nextReady, ch)
			}
		}
		if len(nextReady) > 0 {
			queue = append(queue, nextReady...)
			sort.Strings(queue)
		}
	}

	// Append any remaining tables (only possible in mutual FK cycles) deterministically.
	if len(ordered) < len(commonTables) {
		seen := make(map[string]bool, len(ordered))
		for _, t := range ordered {
			seen[t] = true
		}
		var rem []string
		for t := range commonTables {
			if !seen[t] {
				rem = append(rem, t)
			}
		}
		sort.Strings(rem)
		ordered = append(ordered, rem...)
	}
	return ordered, nil
}

func commonTableColumns(ctx context.Context, sqliteDB, pgDB *platformdb.DB, table string) ([]columnMeta, error) {
	sRows, err := sqliteDB.QueryContext(ctx, `PRAGMA table_info(`+quoteIdent(table)+`)`)
	if err != nil {
		return nil, err
	}
	defer sRows.Close()
	sqliteCols := make(map[string]bool)
	for sRows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := sRows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		sqliteCols[name] = true
	}
	if err := sRows.Err(); err != nil {
		return nil, err
	}

	pRows, err := pgDB.QueryContext(ctx, `
		SELECT column_name, data_type
		FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = ?
		ORDER BY ordinal_position`, table)
	if err != nil {
		return nil, err
	}
	defer pRows.Close()
	var out []columnMeta
	for pRows.Next() {
		var cm columnMeta
		if err := pRows.Scan(&cm.Name, &cm.PGDataType); err != nil {
			return nil, err
		}
		if sqliteCols[cm.Name] {
			out = append(out, cm)
		}
	}
	return out, pRows.Err()
}

func primaryKeyColumns(ctx context.Context, pgExec queryExecutor, table string) ([]string, error) {
	rows, err := pgExec.QueryContext(ctx, `
		SELECT a.attname
		FROM pg_index i
		JOIN pg_class t ON t.oid = i.indrelid
		JOIN pg_namespace n ON n.oid = t.relnamespace
		JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true
		JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = k.attnum
		WHERE i.indisprimary AND n.nspname = 'public' AND t.relname = ?
		ORDER BY k.ord`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		cols = append(cols, c)
	}
	return cols, rows.Err()
}

func convertForPostgres(val any, pgType string) any {
	if val == nil {
		return nil
	}
	if strings.EqualFold(pgType, "bytea") {
		switch v := val.(type) {
		case []byte:
			return v
		case string:
			return []byte(v)
		}
	}
	if b, ok := val.([]byte); ok && (strings.Contains(strings.ToLower(pgType), "text") || strings.Contains(strings.ToLower(pgType), "char")) {
		return string(b)
	}
	return val
}

func copyTableData(ctx context.Context, sqliteDB *platformdb.DB, tx *platformdb.Tx, table string, cols []columnMeta) error {
	quotedCols := make([]string, len(cols))
	placeholders := make([]string, len(cols))
	for i, c := range cols {
		quotedCols[i] = quoteIdent(c.Name)
		placeholders[i] = "?"
	}
	selectSQL := fmt.Sprintf("SELECT %s FROM %s", strings.Join(quotedCols, ", "), quoteIdent(table))
	insertSQL := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)",
		quoteIdent(table), strings.Join(quotedCols, ", "), strings.Join(placeholders, ", "))

	rows, err := sqliteDB.QueryContext(ctx, selectSQL)
	if err != nil {
		return err
	}
	defer rows.Close()

	rawVals := make([]any, len(cols))
	scanPtrs := make([]any, len(cols))
	for i := range rawVals {
		scanPtrs[i] = &rawVals[i]
	}

	for rows.Next() {
		if err := rows.Scan(scanPtrs...); err != nil {
			return err
		}
		args := make([]any, len(cols))
		for i := range cols {
			args[i] = convertForPostgres(rawVals[i], cols[i].PGDataType)
		}
		if _, err := tx.ExecContext(ctx, insertSQL, args...); err != nil {
			return err
		}
	}
	return rows.Err()
}

func advancePostgresSequences(ctx context.Context, tx *platformdb.Tx, migratedTables map[string]bool) (int, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT t.relname AS table_name, a.attname AS column_name, s.relname AS seq_name
		FROM pg_class s
		JOIN pg_depend d ON d.objid = s.oid AND d.deptype = 'a'
		JOIN pg_class t ON d.refobjid = t.oid
		JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = d.refobjsubid
		JOIN pg_namespace n ON n.oid = t.relnamespace
		WHERE s.relkind = 'S' AND n.nspname = 'public'
		ORDER BY t.relname, s.relname`)
	if err != nil {
		return 0, err
	}
	type seqInfo struct {
		table  string
		column string
		seq    string
	}
	var seqs []seqInfo
	for rows.Next() {
		var si seqInfo
		if err := rows.Scan(&si.table, &si.column, &si.seq); err != nil {
			rows.Close()
			return 0, err
		}
		if migratedTables[si.table] {
			seqs = append(seqs, si)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	advanced := 0
	for _, si := range seqs {
		var maxVal sql.NullInt64
		q := fmt.Sprintf(`SELECT MAX(%s) FROM %s`, quoteIdent(si.column), quoteIdent(si.table))
		if err := tx.QueryRowContext(ctx, q).Scan(&maxVal); err != nil {
			return advanced, fmt.Errorf("max(%s.%s): %w", si.table, si.column, err)
		}
		if maxVal.Valid && maxVal.Int64 > 0 {
			if _, err := tx.ExecContext(ctx, `SELECT setval(?, ?, true)`, si.seq, maxVal.Int64); err != nil {
				return advanced, fmt.Errorf("setval(%s): %w", si.seq, err)
			}
		} else {
			if _, err := tx.ExecContext(ctx, `SELECT setval(?, 1, false)`, si.seq); err != nil {
				return advanced, fmt.Errorf("setval(%s, empty): %w", si.seq, err)
			}
		}
		advanced++
	}
	return advanced, nil
}

func countTableRows(ctx context.Context, exec queryExecutor, table string) (int64, error) {
	var cnt int64
	err := exec.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+quoteIdent(table)).Scan(&cnt)
	return cnt, err
}

func verifyTables(ctx context.Context, sqliteDB *platformdb.DB, pgExec queryExecutor, tables []string, report *MigrateReport) (bool, error) {
	allOK := true
	report.Tables = make([]TableMigrationResult, 0, len(tables))
	report.TotalSQLiteRows = 0
	report.TotalPostgresRows = 0

	// Determine a *platformdb.DB handle for inspecting information_schema columns.
	for _, tbl := range tables {
		sCnt, err := countTableRows(ctx, sqliteDB, tbl)
		if err != nil {
			return false, fmt.Errorf("count sqlite %s: %w", tbl, err)
		}
		pCnt, err := countTableRows(ctx, pgExec, tbl)
		if err != nil {
			return false, fmt.Errorf("count postgres %s: %w", tbl, err)
		}
		report.TotalSQLiteRows += sCnt
		report.TotalPostgresRows += pCnt

		cols, err := commonTableColumnsFromExec(ctx, sqliteDB, pgExec, tbl)
		if err != nil {
			return false, fmt.Errorf("columns %s: %w", tbl, err)
		}
		pkCols, err := primaryKeyColumns(ctx, pgExec, tbl)
		if err != nil {
			return false, fmt.Errorf("pk %s: %w", tbl, err)
		}
		if len(pkCols) == 0 && len(cols) > 0 {
			pkCols = []string{cols[0].Name}
		}

		sSum, sSampled, err := computeTableSampleChecksum(ctx, sqliteDB, tbl, cols, pkCols, sCnt)
		if err != nil {
			return false, fmt.Errorf("checksum sqlite %s: %w", tbl, err)
		}
		pSum, _, err := computeTableSampleChecksum(ctx, pgExec, tbl, cols, pkCols, pCnt)
		if err != nil {
			return false, fmt.Errorf("checksum postgres %s: %w", tbl, err)
		}

		matched := sCnt == pCnt && sSum == pSum
		st := "verified"
		if !matched {
			st = "mismatch"
			allOK = false
		}
		report.Tables = append(report.Tables, TableMigrationResult{
			Table:            tbl,
			SQLiteRows:       sCnt,
			PostgresRows:     pCnt,
			SampledRows:      sSampled,
			SQLiteChecksum:   sSum,
			PostgresChecksum: pSum,
			ChecksumMatch:    matched,
			Status:           st,
		})
	}
	return allOK, nil
}

func commonTableColumnsFromExec(ctx context.Context, sqliteDB *platformdb.DB, pgExec queryExecutor, table string) ([]columnMeta, error) {
	sRows, err := sqliteDB.QueryContext(ctx, `PRAGMA table_info(`+quoteIdent(table)+`)`)
	if err != nil {
		return nil, err
	}
	defer sRows.Close()
	sqliteCols := make(map[string]bool)
	for sRows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := sRows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		sqliteCols[name] = true
	}
	if err := sRows.Err(); err != nil {
		return nil, err
	}

	pRows, err := pgExec.QueryContext(ctx, `
		SELECT column_name, data_type
		FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = ?
		ORDER BY ordinal_position`, table)
	if err != nil {
		return nil, err
	}
	defer pRows.Close()
	var out []columnMeta
	for pRows.Next() {
		var cm columnMeta
		if err := pRows.Scan(&cm.Name, &cm.PGDataType); err != nil {
			return nil, err
		}
		if sqliteCols[cm.Name] {
			out = append(out, cm)
		}
	}
	return out, pRows.Err()
}

func computeTableSampleChecksum(ctx context.Context, exec queryExecutor, table string, cols []columnMeta, orderCols []string, totalRows int64) (string, int, error) {
	h := sha256.New()
	if totalRows == 0 || len(cols) == 0 {
		return hex.EncodeToString(h.Sum(nil)), 0, nil
	}
	quotedCols := make([]string, len(cols))
	for i, c := range cols {
		quotedCols[i] = quoteIdent(c.Name)
	}
	ascOrder := make([]string, len(orderCols))
	descOrder := make([]string, len(orderCols))
	for i, c := range orderCols {
		q := quoteIdent(c)
		ascOrder[i] = q + " ASC"
		descOrder[i] = q + " DESC"
	}

	hashRows := func(query string) (int, error) {
		rows, err := exec.QueryContext(ctx, query)
		if err != nil {
			return 0, err
		}
		defer rows.Close()
		rawVals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range rawVals {
			ptrs[i] = &rawVals[i]
		}
		n := 0
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				return n, err
			}
			for i := range cols {
				_, _ = io.WriteString(h, canonicalValue(rawVals[i], cols[i].PGDataType))
				_, _ = h.Write([]byte{0x1f})
			}
			_, _ = h.Write([]byte{0x1e})
			n++
		}
		return n, rows.Err()
	}

	if totalRows <= int64(2*migrateSampleSideLimit) {
		q := fmt.Sprintf("SELECT %s FROM %s ORDER BY %s", strings.Join(quotedCols, ", "), quoteIdent(table), strings.Join(ascOrder, ", "))
		n, err := hashRows(q)
		return hex.EncodeToString(h.Sum(nil)), n, err
	}

	// Deterministic head + tail sampling for large tables.
	headQ := fmt.Sprintf("SELECT %s FROM %s ORDER BY %s LIMIT %d",
		strings.Join(quotedCols, ", "), quoteIdent(table), strings.Join(ascOrder, ", "), migrateSampleSideLimit)
	nHead, err := hashRows(headQ)
	if err != nil {
		return "", nHead, err
	}
	tailQ := fmt.Sprintf("SELECT %s FROM %s ORDER BY %s LIMIT %d",
		strings.Join(quotedCols, ", "), quoteIdent(table), strings.Join(descOrder, ", "), migrateSampleSideLimit)
	nTail, err := hashRows(tailQ)
	return hex.EncodeToString(h.Sum(nil)), nHead + nTail, err
}

func canonicalValue(v any, pgType string) string {
	if v == nil {
		return "<NULL>"
	}
	lowerType := strings.ToLower(pgType)
	switch x := v.(type) {
	case int64:
		if lowerType == "real" || lowerType == "double precision" {
			return formatFloatCanonical(float64(x))
		}
		return "i:" + strconv.FormatInt(x, 10)
	case int32:
		return "i:" + strconv.FormatInt(int64(x), 10)
	case int:
		return "i:" + strconv.Itoa(x)
	case float64:
		return formatFloatCanonical(x)
	case float32:
		return formatFloatCanonical(float64(x))
	case []byte:
		if lowerType == "bytea" {
			return "b:" + hex.EncodeToString(x)
		}
		return "s:" + string(x)
	case string:
		if lowerType == "bytea" {
			return "b:" + hex.EncodeToString([]byte(x))
		}
		return "s:" + x
	case bool:
		if x {
			return "i:1"
		}
		return "i:0"
	default:
		return fmt.Sprintf("v:%v", x)
	}
}

func formatFloatCanonical(f float64) string {
	if math.IsNaN(f) {
		return "f:NaN"
	}
	if math.IsInf(f, 1) {
		return "f:+Inf"
	}
	if math.IsInf(f, -1) {
		return "f:-Inf"
	}
	if f == 0 {
		return "f:0"
	}
	return "f:" + strconv.FormatFloat(f, 'g', 6, 64)
}
