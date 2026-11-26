package database

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	MaxSQLConsoleRows    = 500
	MaxSQLConsoleTimeout = 15 * time.Second
)

var (
	ErrSQLViewerWriteDenied = errors.New("只读角色（viewer）禁止执行写操作或多语句 SQL")
	ErrSQLEmpty             = errors.New("SQL 语句不能为空")
	ErrSQLMultiStatement    = errors.New("在线查询台不允许同时执行多条分号堆叠的 SQL 语句")
)

// SQLAnalysis describes the safety classification of a SQL query string.
type SQLAnalysis struct {
	FirstKeyword     string `json:"first_keyword"`
	IsReadOnly       bool   `json:"is_read_only"`
	IsMultiStatement bool   `json:"is_multi_statement"`
	NormalizedSQL    string `json:"normalized_sql"`
}

var (
	readOnlyLeadKeywords = map[string]bool{
		"SELECT":   true,
		"SHOW":     true,
		"EXPLAIN":  true,
		"DESCRIBE": true,
		"DESC":     true,
		"WITH":     true,
	}
	mutatingKeywords = map[string]bool{
		"INSERT":     true,
		"UPDATE":     true,
		"DELETE":     true,
		"DROP":       true,
		"ALTER":      true,
		"TRUNCATE":   true,
		"CREATE":     true,
		"GRANT":      true,
		"REVOKE":     true,
		"SET":        true,
		"REPLACE":    true,
		"MERGE":      true,
		"CALL":       true,
		"EXEC":       true,
		"EXECUTE":    true,
		"DO":         true,
		"LOAD":       true,
		"COPY":       true,
		"FLUSH":      true,
		"RESET":      true,
		"PURGE":      true,
		"KILL":       true,
		"SHUTDOWN":   true,
		"RENAME":     true,
		"LOCK":       true,
		"UNLOCK":     true,
		"PREPARE":    true,
		"DEALLOCATE": true,
		"OUTFILE":    true,
		"DUMPFILE":   true,
		"VACUUM":     true,
		"REINDEX":    true,
		"COMMENT":    true,
		"INTO":       true,
	}
)

type sqlToken struct {
	kind  string // word | semi | lparen | rparen | other
	text  string
	upper string
	start int
	end   int
	depth int // parenthesis depth before token
}

// tokenizeSQL scans SQL while skipping comments and quoted string/identifier literals.
func tokenizeSQL(s string) []sqlToken {
	var tokens []sqlToken
	n := len(s)
	i := 0
	depth := 0
	for i < n {
		c := s[i]
		// Skip whitespace
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' {
			i++
			continue
		}
		// Line comment: -- or #
		if (c == '-' && i+1 < n && s[i+1] == '-') || c == '#' {
			for i < n && s[i] != '\n' {
				i++
			}
			continue
		}
		// Block comment: /* ... */
		if c == '/' && i+1 < n && s[i+1] == '*' {
			i += 2
			for i+1 < n && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			continue
		}
		// Single-quoted string
		if c == '\'' {
			start := i
			i++
			for i < n {
				if s[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if s[i] == '\'' {
					if i+1 < n && s[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			tokens = append(tokens, sqlToken{kind: "other", text: s[start:i], start: start, end: i, depth: depth})
			continue
		}
		// Double-quoted or backtick identifier
		if c == '"' || c == '`' {
			q := c
			start := i
			i++
			for i < n {
				if s[i] == q {
					if i+1 < n && s[i+1] == q {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			tokens = append(tokens, sqlToken{kind: "other", text: s[start:i], start: start, end: i, depth: depth})
			continue
		}
		// PostgreSQL dollar-quoted string: $tag$...$tag$
		if c == '$' {
			endTag := i + 1
			for endTag < n && (isIdentChar(s[endTag])) {
				endTag++
			}
			if endTag < n && s[endTag] == '$' {
				tag := s[i : endTag+1]
				start := i
				i = endTag + 1
				idx := strings.Index(s[i:], tag)
				if idx >= 0 {
					i += idx + len(tag)
				} else {
					i = n
				}
				tokens = append(tokens, sqlToken{kind: "other", text: s[start:i], start: start, end: i, depth: depth})
				continue
			}
		}
		if c == ';' {
			tokens = append(tokens, sqlToken{kind: "semi", text: ";", start: i, end: i + 1, depth: depth})
			i++
			continue
		}
		if c == '(' {
			tokens = append(tokens, sqlToken{kind: "lparen", text: "(", start: i, end: i + 1, depth: depth})
			depth++
			i++
			continue
		}
		if c == ')' {
			if depth > 0 {
				depth--
			}
			tokens = append(tokens, sqlToken{kind: "rparen", text: ")", start: i, end: i + 1, depth: depth})
			i++
			continue
		}
		if isWordStart(c) {
			start := i
			i++
			for i < n && isIdentChar(s[i]) {
				i++
			}
			txt := s[start:i]
			tokens = append(tokens, sqlToken{kind: "word", text: txt, upper: strings.ToUpper(txt), start: start, end: i, depth: depth})
			continue
		}
		// Numbers or operators
		start := i
		i++
		tokens = append(tokens, sqlToken{kind: "other", text: s[start:i], start: start, end: i, depth: depth})
	}
	return tokens
}

func isWordStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentChar(c byte) bool {
	return isWordStart(c) || (c >= '0' && c <= '9')
}

// AnalyzeSQL classifies a SQL input for read-only vs write and multi-statement safety.
func AnalyzeSQL(raw string) (SQLAnalysis, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return SQLAnalysis{}, ErrSQLEmpty
	}
	tokens := tokenizeSQL(trimmed)
	if len(tokens) == 0 {
		return SQLAnalysis{}, ErrSQLEmpty
	}

	// Detect multi-statement: any semicolon followed by another token.
	multi := false
	lastEnd := len(trimmed)
	for idx, tok := range tokens {
		if tok.kind == "semi" {
			if idx < len(tokens)-1 {
				multi = true
				break
			}
			lastEnd = tok.start
		}
	}
	normalized := strings.TrimSpace(trimmed[:lastEnd])
	if normalized == "" {
		return SQLAnalysis{}, ErrSQLEmpty
	}

	firstWord := ""
	for _, tok := range tokens {
		if tok.kind == "word" {
			firstWord = tok.upper
			break
		}
		if tok.kind != "lparen" {
			break
		}
	}

	isRO := !multi && readOnlyLeadKeywords[firstWord]
	if isRO {
		for _, tok := range tokens {
			if tok.kind == "word" && mutatingKeywords[tok.upper] {
				// Allow `EXPLAIN` only if it does not contain mutating statements (e.g. EXPLAIN ANALYZE DELETE).
				isRO = false
				break
			}
		}
	}

	return SQLAnalysis{
		FirstKeyword:     firstWord,
		IsReadOnly:       isRO,
		IsMultiStatement: multi,
		NormalizedSQL:    normalized,
	}, nil
}

var trailingLimitRe = regexp.MustCompile(`(?is)\bLIMIT\s+(\d+)(?:\s*,\s*(\d+)|\s+OFFSET\s+\d+)?\s*$`)

// PrepareBoundedSQL validates RBAC read-only constraints and enforces LIMIT maxRows
// on SELECT / WITH read queries so unbounded table scans cannot OOM the database or browser.
func PrepareBoundedSQL(rawSQL string, allowWrite bool, maxRows int) (string, SQLAnalysis, error) {
	if maxRows <= 0 || maxRows > MaxSQLConsoleRows {
		maxRows = MaxSQLConsoleRows
	}
	analysis, err := AnalyzeSQL(rawSQL)
	if err != nil {
		return "", analysis, err
	}
	if analysis.IsMultiStatement {
		if !allowWrite {
			return "", analysis, ErrSQLViewerWriteDenied
		}
		return "", analysis, ErrSQLMultiStatement
	}
	if !allowWrite && !analysis.IsReadOnly {
		return "", analysis, ErrSQLViewerWriteDenied
	}

	effective := analysis.NormalizedSQL
	if analysis.IsReadOnly && (analysis.FirstKeyword == "SELECT" || analysis.FirstKeyword == "WITH") {
		effective = enforceSelectLimit(effective, maxRows)
	}
	return effective, analysis, nil
}

func enforceSelectLimit(sql string, maxRows int) string {
	tokens := tokenizeSQL(sql)
	hasTopLevelLimit := false
	for _, tok := range tokens {
		if tok.depth == 0 && tok.kind == "word" && tok.upper == "LIMIT" {
			hasTopLevelLimit = true
			break
		}
	}
	if !hasTopLevelLimit {
		return fmt.Sprintf("%s LIMIT %d", sql, maxRows)
	}
	// If top-level LIMIT already exists, check whether its row count exceeds maxRows.
	if m := trailingLimitRe.FindStringSubmatch(sql); len(m) >= 2 {
		if m[2] != "" {
			// MySQL LIMIT offset, count
			if cnt, err := strconv.Atoi(m[2]); err == nil && cnt <= maxRows {
				return sql
			}
		} else {
			if cnt, err := strconv.Atoi(m[1]); err == nil && cnt <= maxRows {
				return sql
			}
		}
	}
	// Wrap to guarantee <= maxRows even for complex LIMIT/OFFSET clauses.
	return fmt.Sprintf("SELECT * FROM (%s) AS _opshub_limited LIMIT %d", sql, maxRows)
}

// SQLQueryResult is the structured result returned by ExecuteSQLConsole.
type SQLQueryResult struct {
	Columns      []string   `json:"columns"`
	Rows         [][]string `json:"rows"`
	RowCount     int        `json:"row_count"`
	Truncated    bool       `json:"truncated"`
	DurationMS   int64      `json:"duration_ms"`
	EffectiveSQL string     `json:"effective_sql"`
	ReadOnly     bool       `json:"read_only"`
}

// ExecuteSQLConsole executes a validated SQL statement against MySQL or PostgreSQL
// with a hard 15s timeout and a hard 500-row cap.
func (c Client) ExecuteSQLConsole(ctx context.Context, dbName, rawSQL string, allowWrite bool) (*SQLQueryResult, error) {
	if c.Inst.Type != "mysql" && c.Inst.Type != "postgres" {
		return nil, errors.New("在线 SQL 查询台仅支持 MySQL 与 PostgreSQL 实例")
	}
	if dbName != "" {
		if err := ValidName(dbName); err != nil {
			return nil, err
		}
	}
	effectiveSQL, analysis, err := PrepareBoundedSQL(rawSQL, allowWrite, MaxSQLConsoleRows)
	if err != nil {
		return nil, err
	}

	qctx, cancel := context.WithTimeout(ctx, MaxSQLConsoleTimeout)
	defer cancel()

	start := time.Now()
	var out string
	switch c.Inst.Type {
	case "mysql":
		args := []string{"-B", "--raw"}
		if dbName != "" {
			args = append(args, "-D", dbName)
		}
		out, err = c.execWithTimeout(qctx, "mysql", args, effectiveSQL+";\n", MaxSQLConsoleTimeout)
	case "postgres":
		targetDB := dbName
		if targetDB == "" {
			targetDB = "postgres"
		}
		args := []string{"-d", targetDB, "-A", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-P", "footer=off"}
		stmt := fmt.Sprintf("SET statement_timeout = '%dms';\n%s;\n", MaxSQLConsoleTimeout.Milliseconds(), effectiveSQL)
		if !allowWrite {
			stmt = fmt.Sprintf("BEGIN READ ONLY; SET LOCAL statement_timeout = '%dms';\n%s;\nCOMMIT;\n", MaxSQLConsoleTimeout.Milliseconds(), effectiveSQL)
		}
		out, err = c.execWithTimeout(qctx, "psql", args, stmt, MaxSQLConsoleTimeout)
	}
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return nil, err
	}

	cols, rows, truncated := parseTabResultWithHeader(out, MaxSQLConsoleRows)
	return &SQLQueryResult{
		Columns:      cols,
		Rows:         rows,
		RowCount:     len(rows),
		Truncated:    truncated,
		DurationMS:   dur,
		EffectiveSQL: effectiveSQL,
		ReadOnly:     analysis.IsReadOnly,
	}, nil
}

func parseTabResultWithHeader(out string, maxRows int) ([]string, [][]string, bool) {
	trimmed := strings.TrimRight(out, "\r\n")
	if trimmed == "" {
		return []string{}, [][]string{}, false
	}
	lines := strings.Split(trimmed, "\n")
	// Skip psql command status banners like "BEGIN", "SET", "COMMIT".
	cleanLines := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimRight(l, "\r")
		if l == "BEGIN" || l == "SET" || l == "COMMIT" || l == "ROLLBACK" {
			continue
		}
		cleanLines = append(cleanLines, l)
	}
	if len(cleanLines) == 0 {
		return []string{}, [][]string{}, false
	}
	cols := strings.Split(cleanLines[0], "\t")
	rows := make([][]string, 0, min(len(cleanLines)-1, maxRows))
	truncated := false
	for _, line := range cleanLines[1:] {
		if len(rows) >= maxRows {
			truncated = true
			break
		}
		rows = append(rows, strings.Split(line, "\t"))
	}
	return cols, rows, truncated
}

// FormatSQLResultCSV renders a SQLQueryResult as UTF-8 BOM CSV with formula-injection
// neutralization (preventing Excel/Sheets formula execution for =, +, -, @, tab, CR).
func FormatSQLResultCSV(res *SQLQueryResult) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF}) // UTF-8 BOM
	w := csv.NewWriter(&buf)
	if len(res.Columns) > 0 {
		hdr := make([]string, len(res.Columns))
		for i, c := range res.Columns {
			hdr[i] = neutralizeCSVCell(c)
		}
		_ = w.Write(hdr)
	}
	for _, row := range res.Rows {
		safe := make([]string, len(row))
		for i, cell := range row {
			safe[i] = neutralizeCSVCell(cell)
		}
		_ = w.Write(safe)
	}
	w.Flush()
	return buf.Bytes()
}

func neutralizeCSVCell(s string) string {
	trimmed := strings.TrimLeftFunc(s, unicode.IsSpace)
	if trimmed == "" {
		return s
	}
	switch trimmed[0] {
	case '=', '+', '-', '@':
		return "'" + s
	}
	if s[0] == '\t' || s[0] == '\r' {
		return "'" + s
	}
	return s
}

// ---- Table & Column Schema Explorer ----

type TableInfo struct {
	Name   string `json:"name"`
	Rows   int64  `json:"rows"`
	Size   int64  `json:"size"`
	Engine string `json:"engine,omitempty"`
}

type ColumnInfo struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Nullable bool   `json:"nullable"`
	Key      string `json:"key,omitempty"`
	Default  string `json:"default,omitempty"`
	Extra    string `json:"extra,omitempty"`
}

func (c Client) Tables(ctx context.Context, dbName string) ([]TableInfo, error) {
	if err := ValidName(dbName); err != nil {
		return nil, err
	}
	out := []TableInfo{}
	switch c.Inst.Type {
	case "mysql":
		q := fmt.Sprintf(`SELECT table_name, COALESCE(table_rows, 0), COALESCE(data_length + index_length, 0), COALESCE(engine, '')
			FROM information_schema.tables WHERE table_schema = '%s' ORDER BY table_name;`, dbName)
		rows, err := c.Query(ctx, q)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if len(r) < 4 {
				continue
			}
			rc, _ := strconv.ParseInt(r[1], 10, 64)
			sz, _ := strconv.ParseInt(r[2], 10, 64)
			out = append(out, TableInfo{Name: r[0], Rows: rc, Size: sz, Engine: r[3]})
		}
	case "postgres":
		q := `SELECT schemaname || '.' || tablename,
			COALESCE((SELECT reltuples::bigint FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = schemaname AND c.relname = tablename), 0),
			COALESCE(pg_total_relation_size(quote_ident(schemaname) || '.' || quote_ident(tablename)), 0),
			'heap'
			FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema') ORDER BY 1;`
		rows, err := c.queryPostgresDB(ctx, dbName, q)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if len(r) < 4 {
				continue
			}
			rc, _ := strconv.ParseInt(r[1], 10, 64)
			sz, _ := strconv.ParseInt(r[2], 10, 64)
			out = append(out, TableInfo{Name: r[0], Rows: rc, Size: sz, Engine: r[3]})
		}
	case "mongodb":
		return c.mongoCollections(ctx, dbName)
	default:
		return nil, errors.New("该数据库类型不支持表结构浏览")
	}
	return out, nil
}

func (c Client) TableColumns(ctx context.Context, dbName, tableName string) ([]ColumnInfo, error) {
	if err := ValidName(dbName); err != nil {
		return nil, err
	}
	schema := "public"
	tbl := tableName
	if strings.Contains(tableName, ".") {
		s, t, _ := strings.Cut(tableName, ".")
		if err := ValidName(s); err != nil {
			return nil, err
		}
		if err := ValidName(t); err != nil {
			return nil, err
		}
		schema, tbl = s, t
	} else {
		if err := ValidName(tbl); err != nil {
			return nil, err
		}
	}
	out := []ColumnInfo{}
	switch c.Inst.Type {
	case "mysql":
		q := fmt.Sprintf(`SELECT column_name, column_type, is_nullable, COALESCE(column_key, ''), COALESCE(column_default, ''), COALESCE(extra, '')
			FROM information_schema.columns WHERE table_schema = '%s' AND table_name = '%s' ORDER BY ordinal_position;`, dbName, tbl)
		rows, err := c.Query(ctx, q)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if len(r) < 6 {
				continue
			}
			out = append(out, ColumnInfo{
				Name:     r[0],
				Type:     r[1],
				Nullable: strings.EqualFold(r[2], "YES"),
				Key:      r[3],
				Default:  r[4],
				Extra:    r[5],
			})
		}
	case "postgres":
		q := fmt.Sprintf(`SELECT column_name, data_type, is_nullable, '', COALESCE(column_default, ''), ''
			FROM information_schema.columns WHERE table_schema = '%s' AND table_name = '%s' ORDER BY ordinal_position;`, schema, tbl)
		rows, err := c.queryPostgresDB(ctx, dbName, q)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if len(r) < 6 {
				continue
			}
			out = append(out, ColumnInfo{
				Name:     r[0],
				Type:     r[1],
				Nullable: strings.EqualFold(r[2], "YES"),
				Key:      r[3],
				Default:  r[4],
				Extra:    r[5],
			})
		}
	default:
		return nil, errors.New("该数据库类型不支持列结构浏览")
	}
	return out, nil
}
