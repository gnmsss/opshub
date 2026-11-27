package domain

import (
	"path"
	"regexp"
	"strings"
)

var nginxPathRE = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]+$`)

func NativeNginxBinaries() []string {
	return []string{"/usr/sbin/nginx", "/usr/local/sbin/nginx", "/usr/bin/nginx", "/usr/local/nginx/sbin/nginx", "/usr/local/openresty/nginx/sbin/nginx", "/www/server/nginx/sbin/nginx", "/opt/nginx/sbin/nginx"}
}

// ValidNginxPath permits only absolute, canonical paths; arguments are always
// passed separately (never interpolated into a shell).
func ValidNginxPath(p string) bool {
	return len(p) <= 4096 && p != "/" && nginxPathRE.MatchString(p) && !strings.Contains(p, "..") && path.Clean(p) == p
}

var nginxBuildArgRE = regexp.MustCompile(`(?:^|\s)--(prefix|conf-path)=(?:'([^']*)'|"([^"]*)"|([^\s]+))`)

func NginxBuildPaths(output string) (prefix, conf string) {
	for _, m := range nginxBuildArgRE.FindAllStringSubmatch(output, -1) {
		v := m[2] + m[3] + m[4]
		if m[1] == "prefix" {
			prefix = v
		} else {
			conf = v
		}
	}
	if !ValidNginxPath(strings.TrimRight(prefix, "/")) {
		prefix = ""
	} else {
		prefix = strings.TrimRight(prefix, "/")
	}
	if conf != "" && !path.IsAbs(conf) && prefix != "" && !strings.Contains(conf, "..") {
		conf = path.Join(prefix, conf)
	}
	if conf != "" && !ValidNginxPath(conf) {
		conf = ""
	}
	if conf == "" && prefix != "" {
		conf = path.Join(prefix, "conf/nginx.conf")
	}
	return
}

// NginxIncludeDirs resolves site includes against the main configuration
// directory. Module includes outside http and includes inside server/location
// blocks cannot accept a generated server block. A root-only include fragment
// remains supported for older Agents and existing configuration snippets.
func NginxIncludeDirs(config []byte, mainConfig string) []string {
	type include struct {
		value      string
		http, root bool
	}
	var found []include
	var stack, words []string
	var token strings.Builder
	var quote rune
	comment, escape, hasHTTP := false, false, false
	flush := func() {
		if token.Len() > 0 {
			words = append(words, token.String())
			token.Reset()
		}
	}
	for _, ch := range string(config) {
		if comment {
			if ch == '\n' {
				comment = false
			}
			continue
		}
		if escape {
			token.WriteRune(ch)
			escape = false
			continue
		}
		if ch == '\\' {
			escape = true
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				token.WriteRune(ch)
			}
			continue
		}
		switch ch {
		case '#':
			flush()
			comment = true
		case '\'', '"':
			quote = ch
		case ' ', '\t', '\r', '\n':
			flush()
		case '{':
			flush()
			block := ""
			if len(words) > 0 {
				block = words[0]
			}
			if block == "http" && len(stack) == 0 {
				hasHTTP = true
			}
			stack = append(stack, block)
			words = nil
		case '}':
			flush()
			words = nil
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case ';':
			flush()
			if len(words) == 2 && words[0] == "include" {
				found = append(found, include{words[1], len(stack) == 1 && stack[0] == "http", len(stack) == 0})
			}
			words = nil
		default:
			token.WriteRune(ch)
		}
	}
	var dirs []string
	seen := map[string]bool{}
	for _, inc := range found {
		if !inc.http && (hasHTTP || !inc.root) {
			continue
		}
		p := inc.value
		if strings.Contains(p, "..") {
			continue
		}
		base := path.Base(p)
		if base != "*.conf" && base != "*" {
			continue
		}
		if !path.IsAbs(p) {
			p = path.Join(path.Dir(mainConfig), p)
		}
		dir := path.Dir(p)
		// Modules-only include fragments must never become a site directory either.
		if inc.root && (path.Base(dir) == "modules-enabled" || path.Base(dir) == "modules.d" || path.Base(dir) == "modules") {
			continue
		}
		if ValidNginxPath(dir) && !seen[dir] {
			seen[dir] = true
			dirs = append(dirs, dir)
		}
	}
	return dirs
}
