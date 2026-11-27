package web

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// ValidationError represents a structured 422 validation failure (such as
// unsafe Nginx Extra directives).
type ValidationError struct {
	Message string
	Details map[string]any
}

func (e *ValidationError) Error() string { return e.Message }

var (
	nginxExactBlockedDirectives = map[string]bool{
		"load_module":      true,
		"env":              true,
		"user":             true,
		"pid":              true,
		"worker_processes": true,
		"daemon":           true,
		"master_process":   true,
		"events":           true,
		"http":             true,
		"mail":             true,
		"stream":           true,
		"server":           true,
		"perl":             true,
	}
	nginxBlockedIncludeRoots = []string{
		"/etc", "/proc", "/sys", "/dev", "/root", "/boot",
		"/bin", "/sbin", "/lib", "/lib64", "/usr", "/var", "/home", "/tmp",
	}
	nginxBlockedRootTargets = []string{
		"/etc", "/proc", "/sys", "/dev", "/root", "/boot",
		"/bin", "/sbin", "/lib", "/lib64", "/usr",
	}
	nginxTestLineRe          = regexp.MustCompile(`in\s+\S+:(\d+)\b`)
	nginxFallbackLineRe      = regexp.MustCompile(`:(\d+)\s*$`)
	nginxTimestampLineRe     = regexp.MustCompile(`^\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\s+\[(emerg|alert|crit|error|warn|notice)\]`)
	nginxManagedWAFIncludeRe = regexp.MustCompile(`^(?:/etc/nginx/opshub-waf|/[A-Za-z0-9._@+-]+(?:/[A-Za-z0-9._@+-]+)*/nginx/opshub-waf)/site-[0-9]+\*?\.conf$`)
)

// ValidateExtraDirectives rejects dangerous or injection-prone Nginx directives
// inside a site's Extra config block (which is rendered inside server { ... }).
func ValidateExtraDirectives(extra string) error {
	return validateNginxBlock(extra, false)
}

// ValidateRawSiteConfig validates a full site Nginx config file (e.g. during
// revision rollback), allowing top-level server {} blocks while still rejecting
// dangerous directives (load_module, lua_*, perl_*, js_*, sensitive includes/roots).
func ValidateRawSiteConfig(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return &ValidationError{
			Message: "Nginx 配置内容不能为空",
			Details: map[string]any{"field": "config_text"},
		}
	}
	return validateNginxBlock(raw, true)
}

func validateNginxBlock(extra string, allowServerBlock bool) error {
	if strings.TrimSpace(extra) == "" {
		return nil
	}
	if strings.ContainsRune(extra, 0) {
		return &ValidationError{
			Message: "自定义 Nginx 配置包含非法的 NUL 字节",
			Details: map[string]any{"field": "config.extra", "reason": "nul_byte"},
		}
	}
	for i := 0; i < len(extra); i++ {
		b := extra[i]
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' {
			return &ValidationError{
				Message: "自定义 Nginx 配置包含非法控制字符",
				Details: map[string]any{"field": "config.extra", "reason": "control_char"},
			}
		}
	}

	type stmt struct {
		tokens []string
		line   int
	}
	var stmts []stmt
	var curTokens []string
	var curTok strings.Builder
	curStmtLine := 0
	inToken := false
	var quote byte
	escaped := false
	depth := 0
	line := 1

	flushToken := func() {
		if inToken {
			curTokens = append(curTokens, curTok.String())
			curTok.Reset()
			inToken = false
		}
	}
	flushStmt := func() {
		flushToken()
		if len(curTokens) > 0 {
			stmts = append(stmts, stmt{tokens: curTokens, line: curStmtLine})
			curTokens = nil
			curStmtLine = 0
		}
	}

	for i := 0; i < len(extra); i++ {
		ch := extra[i]
		if quote != 0 {
			if ch == '\n' {
				line++
			}
			if escaped {
				curTok.WriteByte(ch)
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == quote {
				quote = 0
				continue
			}
			curTok.WriteByte(ch)
			continue
		}

		if ch == '#' {
			flushToken()
			for i < len(extra) && extra[i] != '\n' {
				i++
			}
			if i < len(extra) && extra[i] == '\n' {
				line++
			}
			continue
		}

		switch ch {
		case '\n':
			flushToken()
			line++
		case ' ', '\t', '\r':
			flushToken()
		case '\'', '"':
			if !inToken {
				inToken = true
				if curStmtLine == 0 {
					curStmtLine = line
				}
			}
			quote = ch
		case ';':
			flushStmt()
		case '{':
			flushStmt()
			depth++
		case '}':
			flushStmt()
			depth--
			if depth < 0 {
				return &ValidationError{
					Message: fmt.Sprintf("自定义 Nginx 配置第 %d 行存在未匹配的花括号 '}'", line),
					Details: map[string]any{"field": "config.extra", "reason": "unbalanced_braces", "line": line},
				}
			}
		default:
			if !inToken {
				inToken = true
				if curStmtLine == 0 {
					curStmtLine = line
				}
			}
			curTok.WriteByte(ch)
		}
	}
	if quote != 0 {
		return &ValidationError{
			Message: "自定义 Nginx 配置存在未闭合的引号",
			Details: map[string]any{"field": "config.extra", "reason": "unclosed_quote"},
		}
	}
	flushStmt()
	if depth != 0 {
		return &ValidationError{
			Message: "自定义 Nginx 配置存在未闭合的花括号 '{'",
			Details: map[string]any{"field": "config.extra", "reason": "unbalanced_braces"},
		}
	}

	for _, st := range stmts {
		if len(st.tokens) == 0 {
			continue
		}
		dir := strings.ToLower(st.tokens[0])
		if !(allowServerBlock && dir == "server") && isBlockedNginxDirective(dir) {
			return &ValidationError{
				Message: fmt.Sprintf("自定义 Nginx 配置不允许使用高危指令 %q（第 %d 行）", st.tokens[0], st.line),
				Details: map[string]any{"field": "config.extra", "directive": st.tokens[0], "line": st.line},
			}
		}
		switch dir {
		case "include":
			if len(st.tokens) < 2 {
				return &ValidationError{
					Message: fmt.Sprintf("include 指令缺少目标路径（第 %d 行）", st.line),
					Details: map[string]any{"field": "config.extra", "directive": "include", "line": st.line},
				}
			}
			for _, arg := range st.tokens[1:] {
				if allowServerBlock && (arg == "fastcgi_params" || isManagedWAFIncludePath(arg)) {
					continue
				}
				if isDangerousIncludePath(arg) {
					return &ValidationError{
						Message: fmt.Sprintf("自定义 Nginx 配置禁止 include 敏感或越权路径 %q（第 %d 行）", arg, st.line),
						Details: map[string]any{"field": "config.extra", "directive": "include", "path": arg, "line": st.line},
					}
				}
			}
		case "root", "alias":
			if len(st.tokens) >= 2 && isDangerousRootPath(st.tokens[1]) {
				return &ValidationError{
					Message: fmt.Sprintf("自定义 Nginx 配置禁止将 %s 指向敏感系统路径 %q（第 %d 行）", dir, st.tokens[1], st.line),
					Details: map[string]any{"field": "config.extra", "directive": dir, "path": st.tokens[1], "line": st.line},
				}
			}
		}
	}
	return nil
}

func isBlockedNginxDirective(dir string) bool {
	if nginxExactBlockedDirectives[dir] {
		return true
	}
	if strings.HasPrefix(dir, "lua_") || strings.Contains(dir, "_by_lua") {
		return true
	}
	if strings.HasPrefix(dir, "perl_") || strings.HasPrefix(dir, "js_") {
		return true
	}
	return false
}

func hasPathTraversal(raw string) bool {
	norm := strings.ReplaceAll(raw, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func matchesAnyRoot(clean string, roots []string) bool {
	if clean == "/" {
		return true
	}
	for _, r := range roots {
		if clean == r || strings.HasPrefix(clean, r+"/") {
			return true
		}
	}
	return false
}

func isManagedWAFIncludePath(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed != raw || hasPathTraversal(trimmed) {
		return false
	}
	if path.Clean(trimmed) != trimmed {
		return false
	}
	return nginxManagedWAFIncludeRe.MatchString(trimmed)
}

func isDangerousIncludePath(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasPathTraversal(trimmed) {
		return true
	}
	clean := path.Clean(trimmed)
	if strings.HasPrefix(clean, "/") && matchesAnyRoot(clean, nginxBlockedIncludeRoots) {
		return true
	}
	return false
}

func isDangerousRootPath(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasPathTraversal(trimmed) {
		return true
	}
	clean := path.Clean(trimmed)
	return matchesAnyRoot(clean, nginxBlockedRootTargets)
}

// ParseNginxTestError extracts the offending line number (0 if none found) and
// filters stderr output to standard Nginx diagnostic lines so arbitrary
// unrelated process output is never leaked.
func ParseNginxTestError(raw string) (int, string) {
	if strings.TrimSpace(raw) == "" {
		return 0, ""
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var kept []string
	offendingLine := 0
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if trimmed == "" {
			continue
		}
		isNginxDiag := strings.HasPrefix(trimmed, "nginx:") || nginxTimestampLineRe.MatchString(trimmed)
		if !isNginxDiag {
			continue
		}
		kept = append(kept, trimmed)
		if offendingLine == 0 {
			if m := nginxTestLineRe.FindStringSubmatch(trimmed); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
					offendingLine = n
				}
			} else if m := nginxFallbackLineRe.FindStringSubmatch(trimmed); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
					offendingLine = n
				}
			}
		}
	}
	return offendingLine, strings.Join(kept, "\n")
}
