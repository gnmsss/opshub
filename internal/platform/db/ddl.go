package db

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	pragmaStmtRe          = regexp.MustCompile(`(?im)^\s*PRAGMA\b[^;]*;?\s*$`)
	strftimeEpochRe       = regexp.MustCompile(`(?i)strftime\s*\(\s*'%s'\s*,\s*'now'\s*\)`)
	datetimeNowRe         = regexp.MustCompile(`(?i)datetime\s*\(\s*'now'\s*\)`)
	lengthCastBlobRe      = regexp.MustCompile(`(?i)length\s*\(\s*CAST\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+AS\s+BLOB\s*\)\s*\)`)
	intPKAutoIncRe        = regexp.MustCompile(`(?i)\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b`)
	bareIDIntPKRe         = regexp.MustCompile(`(?i)(\bid\s+)INTEGER\s+PRIMARY\s+KEY(\s*[,)])`)
	standaloneIntegerRe   = regexp.MustCompile(`(?i)\bINTEGER\b`)
	standaloneBlobRe      = regexp.MustCompile(`(?i)\bBLOB\b`)
	withoutRowidRe        = regexp.MustCompile(`(?i)\s*\bWITHOUT\s+ROWID\b`)
	sqliteTriggerRe       = regexp.MustCompile(`(?is)CREATE\s+TRIGGER\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s+(BEFORE|AFTER)\s+(INSERT|DELETE|UPDATE(?:\s+OF\s+[a-zA-Z0-9_,\s]+?)?)\s+ON\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+(?:FOR\s+EACH\s+ROW\s+)?(?:WHEN\s+(.*?)\s+)?BEGIN\s+(.*?)\s*END\s*;`)
	sqliteRaiseAbortRe    = regexp.MustCompile(`(?is)SELECT\s+RAISE\s*\(\s*ABORT\s*,\s*('(?:''|[^'])*')\s*\)`)
	sqliteIsNotColRe      = regexp.MustCompile(`(?i)\b((?:NEW|OLD)\.[a-zA-Z_][a-zA-Z0-9_]*)\s+IS\s+NOT\s+((?:NEW|OLD)\.[a-zA-Z_][a-zA-Z0-9_]*)\b`)
	sqliteIsColRe         = regexp.MustCompile(`(?i)\b((?:NEW|OLD)\.[a-zA-Z_][a-zA-Z0-9_]*)\s+IS\s+((?:NEW|OLD)\.[a-zA-Z_][a-zA-Z0-9_]*)\b`)
)

// TranslateDDL translates OpsHub's portable SQLite-authored DDL migrations into
// dialect-native DDL. On SQLite it returns sqlText verbatim. On PostgreSQL it
// translates AUTOINCREMENT / bare id INTEGER PRIMARY KEY to BIGSERIAL PRIMARY KEY,
// INTEGER to BIGINT (avoiding 32-bit Unix timestamp / byte-size / revision overflow),
// BLOB to BYTEA, length(CAST(col AS BLOB)) to octet_length(col), removes WITHOUT ROWID
// and PRAGMA statements, translates strftime('%s','now') / datetime('now'), and converts
// SQLite CREATE TRIGGER ... BEGIN ... END; blocks into PL/pgSQL trigger functions.
func TranslateDDL(dialect Dialect, sqlText string) string {
	if dialect != DialectPostgres {
		return sqlText
	}

	// 1. Extract and translate triggers first so inner trigger statements aren't
	// corrupted by column-type replacements.
	type triggerReplacement struct {
		placeholder string
		pgSQL       string
	}
	var triggers []triggerReplacement
	out := sqliteTriggerRe.ReplaceAllStringFunc(sqlText, func(match string) string {
		sub := sqliteTriggerRe.FindStringSubmatch(match)
		if len(sub) < 7 {
			return match
		}
		name := strings.TrimSpace(sub[1])
		timing := strings.ToUpper(strings.TrimSpace(sub[2]))
		event := strings.TrimSpace(sub[3])
		table := strings.TrimSpace(sub[4])
		whenCond := strings.TrimSpace(sub[5])
		body := strings.TrimSpace(sub[6])

		pgTrig := buildPostgresTrigger(name, timing, event, table, whenCond, body)
		ph := fmt.Sprintf("/*__PG_TRIGGER_%d__*/", len(triggers))
		triggers = append(triggers, triggerReplacement{placeholder: ph, pgSQL: pgTrig})
		return ph
	})

	// 2. Strip PRAGMA lines.
	out = pragmaStmtRe.ReplaceAllString(out, "")

	// 3. Translate SQLite built-in functions and expressions.
	out = strftimeEpochRe.ReplaceAllString(out, "CAST(EXTRACT(EPOCH FROM NOW()) AS BIGINT)")
	out = datetimeNowRe.ReplaceAllString(out, "NOW()")
	out = lengthCastBlobRe.ReplaceAllString(out, "octet_length($1)")

	// 4. Translate primary keys and types.
	out = intPKAutoIncRe.ReplaceAllString(out, "BIGSERIAL PRIMARY KEY")
	out = bareIDIntPKRe.ReplaceAllString(out, "${1}BIGSERIAL PRIMARY KEY${2}")
	out = standaloneIntegerRe.ReplaceAllString(out, "BIGINT")
	out = standaloneBlobRe.ReplaceAllString(out, "BYTEA")
	out = withoutRowidRe.ReplaceAllString(out, "")

	// 5. Re-insert translated triggers.
	for _, tr := range triggers {
		out = strings.Replace(out, tr.placeholder, tr.pgSQL, 1)
	}
	return out
}

func buildPostgresTrigger(name, timing, event, table, whenCond, body string) string {
	fnName := name + "_fn"

	pgBody := sqliteRaiseAbortRe.ReplaceAllString(body, "RAISE EXCEPTION $1")
	pgBody = strings.TrimSpace(pgBody)
	if !strings.HasSuffix(pgBody, ";") {
		pgBody += ";"
	}

	retExpr := "NEW"
	if strings.HasPrefix(strings.ToUpper(event), "DELETE") {
		retExpr = "OLD"
	}

	var fnBody string
	if whenCond != "" {
		pgCond := sqliteIsNotColRe.ReplaceAllString(whenCond, "$1 IS DISTINCT FROM $2")
		pgCond = sqliteIsColRe.ReplaceAllString(pgCond, "$1 IS NOT DISTINCT FROM $2")
		fnBody = fmt.Sprintf("IF (%s) THEN\n  %s\nEND IF;\nRETURN %s;", pgCond, pgBody, retExpr)
	} else {
		fnBody = fmt.Sprintf("%s\nRETURN %s;", pgBody, retExpr)
	}

	return fmt.Sprintf(`CREATE OR REPLACE FUNCTION %s() RETURNS TRIGGER AS $opshub_trig$
BEGIN
%s
END;
$opshub_trig$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS %s ON %s;
CREATE TRIGGER %s %s %s ON %s FOR EACH ROW EXECUTE FUNCTION %s();`,
		fnName, fnBody, name, table, name, timing, event, table, fnName)
}
