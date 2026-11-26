package db

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestRebindDialects(t *testing.T) {
	cases := []struct {
		name     string
		dialect  Dialect
		in       string
		expected string
	}{
		{
			name:     "sqlite unchanged",
			dialect:  DialectSQLite,
			in:       `SELECT * FROM users WHERE org_id = ? AND id = ?`,
			expected: `SELECT * FROM users WHERE org_id = ? AND id = ?`,
		},
		{
			name:     "postgres basic",
			dialect:  DialectPostgres,
			in:       `SELECT * FROM users WHERE org_id = ? AND id = ?`,
			expected: `SELECT * FROM users WHERE org_id = $1 AND id = $2`,
		},
		{
			name:     "postgres preserves quoted literals and comments",
			dialect:  DialectPostgres,
			in:       "SELECT 'what?' AS q, 'it''s ?' AS q2, \"col?\" FROM t -- comment ?\n/* block ? */ WHERE a = ? AND b = ?",
			expected: "SELECT 'what?' AS q, 'it''s ?' AS q2, \"col?\" FROM t -- comment ?\n/* block ? */ WHERE a = $1 AND b = $2",
		},
		{
			name:     "postgres no placeholders",
			dialect:  DialectPostgres,
			in:       `SELECT 1`,
			expected: `SELECT 1`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Rebind(tc.dialect, tc.in); got != tc.expected {
				t.Fatalf("Rebind(%s) = %q, want %q", tc.dialect, got, tc.expected)
			}
		})
	}
}

func TestUpsertSQLAndSQLiteExecution(t *testing.T) {
	pgSQL, err := UpsertSQL(
		DialectPostgres,
		"system_settings",
		[]string{"org_id", "key", "value", "revision"},
		[]string{"org_id", "key"},
		[]string{"value", "revision"},
	)
	if err != nil {
		t.Fatalf("UpsertSQL postgres: %v", err)
	}
	wantPG := "INSERT INTO system_settings (org_id, key, value, revision) VALUES ($1, $2, $3, $4) ON CONFLICT (org_id, key) DO UPDATE SET value = EXCLUDED.value, revision = EXCLUDED.revision"
	if pgSQL != wantPG {
		t.Fatalf("pgSQL=%q want %q", pgSQL, wantPG)
	}

	sqliteSQL, err := UpsertSQL(
		DialectSQLite,
		"system_settings",
		[]string{"org_id", "key", "value", "revision"},
		[]string{"org_id", "key"},
		[]string{"value", "revision"},
	)
	if err != nil {
		t.Fatalf("UpsertSQL sqlite: %v", err)
	}

	// Execute against real SQLite database via OpenSQLite wrapper.
	d, err := OpenSQLite(filepath.Join(t.TempDir(), "upsert.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer d.Close()

	ctx := context.Background()
	if _, err := d.ExecContext(ctx, `CREATE TABLE system_settings (org_id TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, revision INTEGER NOT NULL, PRIMARY KEY (org_id, key))`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	if _, err := d.ExecContext(ctx, sqliteSQL, "default", "panel.theme", "dark", 1); err != nil {
		t.Fatalf("insert upsert: %v", err)
	}
	if _, err := d.ExecContext(ctx, sqliteSQL, "default", "panel.theme", "light", 2); err != nil {
		t.Fatalf("update upsert: %v", err)
	}
	var val string
	var rev int
	if err := d.QueryRowContext(ctx, `SELECT value, revision FROM system_settings WHERE org_id = ? AND key = ?`, "default", "panel.theme").Scan(&val, &rev); err != nil {
		t.Fatalf("select after upsert: %v", err)
	}
	if val != "light" || rev != 2 {
		t.Fatalf("got (%q, %d), want (light, 2)", val, rev)
	}

	// Invalid identifier must be rejected.
	if _, err := UpsertSQL(DialectSQLite, "bad;table", []string{"a"}, []string{"a"}, nil); err == nil {
		t.Fatal("expected error for invalid table identifier")
	}
}

// SQLViolation represents a non-portable SQLite-only construct found by static lint.
type SQLViolation struct {
	File    string
	Line    int
	Rule    string
	Snippet string
}

type sqlLintRule struct {
	name    string
	pattern *regexp.Regexp
	sqlOnly bool
}

var portableSQLLintRules = []sqlLintRule{
	{
		name:    "INSERT OR REPLACE",
		pattern: regexp.MustCompile(`(?i)\bINSERT\s+OR\s+REPLACE\b`),
	},
	{
		name:    "INSERT OR IGNORE",
		pattern: regexp.MustCompile(`(?i)\bINSERT\s+OR\s+IGNORE\b`),
	},
	{
		name:    "SUM(bool)",
		pattern: regexp.MustCompile(`(?i)\bSUM\s*\(\s*(?:bool\b|(?:[^()]*?(?:=|!=|<>|>=|<=|<|>|\bIS\b)))`),
	},
	{
		name:    "typeof(",
		pattern: regexp.MustCompile(`(?i)\btypeof\s*\(`),
	},
	{
		name:    "GLOB",
		pattern: regexp.MustCompile(`(?i)\bGLOB\b`),
		sqlOnly: true,
	},
}

var (
	sqlKeywordRe  = regexp.MustCompile(`(?i)\b(SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|WHERE|FROM|JOIN|HAVING)\b`)
	sumCaseWhenRe = regexp.MustCompile(`(?i)\bSUM\s*\(\s*CASE\b`)
)

func checkStringLiteralPortableSQL(file string, line int, lit string) []SQLViolation {
	var out []SQLViolation
	for _, rule := range portableSQLLintRules {
		if !rule.pattern.MatchString(lit) {
			continue
		}
		if rule.name == "SUM(bool)" && sumCaseWhenRe.MatchString(lit) {
			continue
		}
		if rule.sqlOnly && !sqlKeywordRe.MatchString(lit) {
			continue
		}
		snippet := strings.TrimSpace(lit)
		if len(snippet) > 120 {
			snippet = snippet[:120] + "..."
		}
		out = append(out, SQLViolation{
			File:    file,
			Line:    line,
			Rule:    rule.name,
			Snippet: snippet,
		})
	}
	return out
}

// CheckPortableSQLSource parses Go source code and inspects all string literals
// for forbidden SQLite-only constructs.
func CheckPortableSQLSource(filename, src string) ([]SQLViolation, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, err
	}
	var violations []SQLViolation
	ast.Inspect(file, func(n ast.Node) bool {
		bl, ok := n.(*ast.BasicLit)
		if !ok || bl.Kind != token.STRING {
			return true
		}
		val, err := strconv.Unquote(bl.Value)
		if err != nil {
			return true
		}
		pos := fset.Position(bl.Pos())
		violations = append(violations, checkStringLiteralPortableSQL(filename, pos.Line, val)...)
		return true
	})
	return violations, nil
}

// CheckPortableSQLPackages walks the given repo-relative package directories
// and checks every non-test .go file for non-portable SQL constructs.
func CheckPortableSQLPackages(repoRoot string, relDirs []string) ([]SQLViolation, error) {
	var violations []SQLViolation
	for _, rel := range relDirs {
		dir := filepath.Join(repoRoot, rel)
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			relPath, _ := filepath.Rel(repoRoot, path)
			v, err := CheckPortableSQLSource(relPath, string(raw))
			if err != nil {
				return err
			}
			violations = append(violations, v...)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return violations, nil
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	dir := wd
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("go.mod not found above %s", wd)
		}
		dir = parent
	}
}

// DefaultPortableSQLPackages is the configurable list of packages enforced to
// use strictly SQLite+PostgreSQL portable SQL (Frozen Decision D4).
var DefaultPortableSQLPackages = []string{
	"internal/platform/db",
	"internal/modules",
	"internal/server/store",
}

func TestPortableSQLStaticLint(t *testing.T) {
	root := findRepoRoot(t)
	violations, err := CheckPortableSQLPackages(root, DefaultPortableSQLPackages)
	if err != nil {
		t.Fatalf("CheckPortableSQLPackages: %v", err)
	}
	for _, v := range violations {
		t.Errorf("non-portable SQL [%s] at %s:%d: %s", v.Rule, v.File, v.Line, v.Snippet)
	}
}

func TestPortableSQLStaticLintDetectsForbiddenConstructs(t *testing.T) {
	badSources := map[string]string{
		"INSERT OR REPLACE": `package p; const q = "INSERT OR REPLACE INTO t (a) VALUES (?)"`,
		"INSERT OR IGNORE":  `package p; const q = "INSERT OR IGNORE INTO t (a) VALUES (?)"`,
		"SUM(bool)":         `package p; const q = "SELECT SUM(status = 'active') FROM users"`,
		"SUM(bool) literal": `package p; const q = "SELECT SUM(bool) FROM users"`,
		"typeof(":           `package p; const q = "SELECT typeof(id) FROM users"`,
		"GLOB":              `package p; const q = "SELECT * FROM users WHERE username GLOB 'a*'"`,
	}
	for name, src := range badSources {
		t.Run(name, func(t *testing.T) {
			violations, err := CheckPortableSQLSource("synthetic.go", src)
			if err != nil {
				t.Fatalf("parse error: %v", err)
			}
			if len(violations) == 0 {
				t.Fatalf("expected violation for %s, got none", name)
			}
		})
	}

	goodSrc := `package p
const q1 = "INSERT INTO system_settings (org_id, key, value) VALUES (?, ?, ?) ON CONFLICT (org_id, key) DO UPDATE SET value = EXCLUDED.value"
const q2 = "SELECT SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) FROM users"
const msg = "glob pattern description without SQL"
`
	violations, err := CheckPortableSQLSource("good.go", goodSrc)
	if err != nil {
		t.Fatalf("parse good: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("unexpected violations on portable SQL: %+v", violations)
	}
}
