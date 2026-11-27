// Package web manages websites: nginx config generation, the per-server web
// environment, and certificates.
package web

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"text/template"

	sitedomain "opshub/internal/modules/site/domain"
	"opshub/internal/modules/site/domain/nginxparser"
	"opshub/internal/server/store"
)

// Env is the resolved, path-level view of a server's web environment.
type Env struct {
	*store.WebEnv
	ConfDir  string // nginx includes *.conf from here
	WAFDir   string // per-site EE WAF snippets (site-<id>.conf)
	CertRoot string // contains immutable-by-convention generation pairs and legacy files
	WebRoot  string // default roots for static sites
	LogDir   string
	AcmeRoot string // HTTP-01 challenge files live under <AcmeRoot>/.well-known/acme-challenge
}

const ContainerName = "opshub-nginx"

func ValidNativePaths(mode, bin, confDir string) bool {
	if mode != "native" {
		return bin == "" && confDir == ""
	}
	return (bin == "" || sitedomain.ValidNginxPath(bin)) && (confDir == "" || sitedomain.ValidNginxPath(confDir))
}

func ResolveEnv(e *store.WebEnv) *Env {
	if e.Mode == "native" {
		confDir := e.NginxConfDir
		if confDir == "" {
			confDir = "/etc/nginx/conf.d"
		}
		return &Env{WebEnv: e, ConfDir: confDir, WAFDir: "/etc/nginx/opshub-waf", CertRoot: "/etc/nginx/opshub-certs",
			WebRoot: "/var/www", LogDir: "/var/log/nginx", AcmeRoot: "/var/lib/opshub/acme"}
	}
	b := e.BaseDir
	return &Env{WebEnv: e, ConfDir: b + "/nginx/conf.d", WAFDir: b + "/nginx/opshub-waf", CertRoot: b + "/nginx/certs",
		WebRoot: b + "/www", LogDir: b + "/nginx/logs", AcmeRoot: b + "/acme"}
}

// Dirs lists directories that must exist on the server.
func (e *Env) Dirs() []string {
	dirs := []string{e.ConfDir, e.CertRoot, e.WebRoot, e.LogDir, e.AcmeRoot + "/.well-known/acme-challenge"}
	if e.WAFDir != "" {
		dirs = append(dirs, e.WAFDir)
	}
	return dirs
}

// NginxCmd uses the binary's compiled default main configuration. Native
// instances started with a different `-c` configuration are not managed here;
// preflight never substitutes a different installation's main config.
func (e *Env) NginxCmd(args ...string) []string {
	if e.Mode == "native" {
		bin := e.NginxBin
		if bin == "" {
			bin = "nginx"
		}
		return append([]string{bin}, args...)
	}
	return append([]string{"docker", "exec", ContainerName, "nginx"}, args...)
}

func (e *Env) ConfPath(name string) string { return path.Join(e.ConfDir, "opshub-"+name+".conf") }
func (e *Env) CertDir(name string) string  { return path.Join(e.CertRoot, name) }

// ComposeFile is the docker-compose.yml for the managed nginx container.
// Host networking lets nginx bind 80/443 directly and proxy to services on
// the host's localhost. Paths are mounted at identical locations so the
// generated configs work unchanged inside the container.
func (e *Env) ComposeFile() string {
	return fmt.Sprintf(`# Managed by OpsHub. Websites are configured in the OpsHub web UI.
services:
  nginx:
    image: nginx:stable-alpine
    container_name: %[1]s
    restart: unless-stopped
    network_mode: host
    volumes:
      - %[2]s:/etc/nginx/conf.d
      - %[2]s:%[2]s
      - %[7]s:%[7]s:ro
      - %[3]s:%[3]s:ro
      - %[4]s:%[4]s:ro
      - %[5]s:%[5]s
      - %[6]s:%[6]s:ro
`, ContainerName, e.ConfDir, e.CertRoot, e.WebRoot, e.LogDir, e.AcmeRoot, e.WAFDir)
}

// CommonConf is shared http-level config, written once per server.
const CommonConf = nginxparser.ManagedCommonHeader + `
map $http_upgrade $opshub_connection_upgrade {
    default upgrade;
    ''      close;
}
`

// ---- validation ----

var (
	domainRe   = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	safePathRe = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]*$`)
	docTokenRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	extTokenRe = regexp.MustCompile(`^[A-Za-z0-9]{1,16}$`)
	safeZoneRe = regexp.MustCompile(`[^a-zA-Z0-9_]`)
	// Characters that would let a URL break out of an nginx directive.
	unsafeURL = regexp.MustCompile(`[\s;{}'"\\#` + "`" + `\r\n\x00]`)
	BaseDirRe = safePathRe
)

// ValidDomain reports whether d is acceptable as a server_name entry
// (hostname, multi-label wildcard hostname like *.example.com, or IPv4/IPv6 literal).
func ValidDomain(d string) bool {
	if net.ParseIP(d) != nil {
		return true
	}
	if len(d) > 253 || !domainRe.MatchString(d) {
		return false
	}
	if strings.HasPrefix(d, "*.") {
		base := strings.TrimPrefix(d, "*.")
		// Reject single-label wildcard domains such as "*.com" or "*.cn".
		if !strings.Contains(base, ".") {
			return false
		}
	}
	return true
}

// SiteName derives the file-safe site identifier from the primary domain.
func SiteName(primary string) string {
	n := strings.ReplaceAll(primary, "*", "_wildcard")
	n = strings.ReplaceAll(n, ":", "_") // IPv6
	return n
}

func checkURL(raw, what string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || unsafeURL.MatchString(raw) || u.User != nil {
		return "", fmt.Errorf("%s 无效：需要 http:// 或 https:// 开头的地址，不能包含空格、引号、分号或花括号", what)
	}
	return u.String(), nil
}

func checkFastCGIUpstream(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "fastcgi://") || unsafeURL.MatchString(trimmed) {
		return "", fmt.Errorf("FastCGI 上游地址无效：需要 fastcgi://127.0.0.1:9000 或 fastcgi://unix:/path/to.sock")
	}
	target := strings.TrimPrefix(trimmed, "fastcgi://")
	if strings.HasPrefix(target, "unix:") {
		sockPath := strings.TrimPrefix(target, "unix:")
		if !safePathRe.MatchString(sockPath) || strings.Contains(sockPath, "..") || sockPath == "/" {
			return "", fmt.Errorf("FastCGI Unix Socket 路径无效")
		}
		return "fastcgi://unix:" + path.Clean(sockPath), nil
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return "", fmt.Errorf("FastCGI 地址必须包含 host:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("FastCGI 端口必须在 1-65535 之间")
	}
	return fmt.Sprintf("fastcgi://%s:%d", host, port), nil
}

func normalizeDefaultDocs(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, "\r\n\x00;{}'\"\\") {
		return "", &ValidationError{
			Message: "默认文档配置包含非法字符",
			Details: map[string]any{"field": "default_docs"},
		}
	}
	fields := strings.Fields(trimmed)
	if len(fields) > 20 {
		return "", &ValidationError{
			Message: "默认文档数量过多（最多 20 个）",
			Details: map[string]any{"field": "default_docs"},
		}
	}
	for _, f := range fields {
		if !docTokenRe.MatchString(f) || strings.Contains(f, "..") {
			return "", &ValidationError{
				Message: fmt.Sprintf("默认文档名称 %q 格式不正确", f),
				Details: map[string]any{"field": "default_docs", "token": f},
			}
		}
	}
	return strings.Join(fields, " "), nil
}

func normalizeRateLimit(rl *store.RateLimitConfig) error {
	if rl == nil || !rl.Enabled {
		return nil
	}
	if rl.RequestsPerSecond < 1 || rl.RequestsPerSecond > 100000 {
		return &ValidationError{
			Message: "限流速率 requests_per_second 必须在 1-100000 之间",
			Details: map[string]any{"field": "rate_limit.requests_per_second"},
		}
	}
	if rl.Burst < 0 || rl.Burst > 100000 {
		return &ValidationError{
			Message: "限流突发 burst 必须在 0-100000 之间",
			Details: map[string]any{"field": "rate_limit.burst"},
		}
	}
	return nil
}

func normalizeHotlink(hl *store.HotlinkConfig) error {
	if hl == nil || !hl.Enabled {
		return nil
	}
	if len(hl.Extensions) == 0 {
		hl.Extensions = []string{"gif", "jpg", "jpeg", "png", "bmp", "swf", "webp", "svg"}
	}
	cleanExts := make([]string, 0, len(hl.Extensions))
	for _, ext := range hl.Extensions {
		ext = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ext), "."))
		if !extTokenRe.MatchString(ext) {
			return &ValidationError{
				Message: fmt.Sprintf("防盗链扩展名 %q 格式不正确", ext),
				Details: map[string]any{"field": "hotlink_protection.extensions", "extension": ext},
			}
		}
		cleanExts = append(cleanExts, ext)
	}
	hl.Extensions = cleanExts

	cleanRefs := make([]string, 0, len(hl.AllowedReferers))
	for _, ref := range hl.AllowedReferers {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		if unsafeURL.MatchString(ref) || len(ref) > 253 {
			return &ValidationError{
				Message: fmt.Sprintf("防盗链允许来源 %q 包含非法字符", ref),
				Details: map[string]any{"field": "hotlink_protection.allowed_referers"},
			}
		}
		cleanRefs = append(cleanRefs, ref)
	}
	hl.AllowedReferers = cleanRefs
	return nil
}

// Normalize validates a site in place: lowercases and dedups domains,
// derives Name, applies defaults, and checks every value that ends up in
// the nginx config.
func Normalize(s *store.Site, env *Env) error {
	seen := map[string]bool{}
	var domains []string
	for _, d := range s.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || seen[d] {
			continue
		}
		if !ValidDomain(d) {
			return &ValidationError{
				Message: fmt.Sprintf("域名 %q 格式不正确", d),
				Details: map[string]any{"field": "domains", "domain": d},
			}
		}
		seen[d] = true
		domains = append(domains, d)
	}
	if len(domains) == 0 {
		return fmt.Errorf("至少需要一个域名")
	}
	if len(domains) > 50 {
		return fmt.Errorf("域名过多（最多 50 个）")
	}
	s.Domains = domains
	s.Name = SiteName(domains[0])

	c := &s.Config
	// Sync top-level Wave 2A fields with SiteConfig.
	if s.AppInstanceID != "" && c.AppInstanceID == "" {
		c.AppInstanceID = s.AppInstanceID
	} else if c.AppInstanceID != "" && s.AppInstanceID == "" {
		s.AppInstanceID = c.AppInstanceID
	}
	if s.RewritePreset != "" && c.RewritePreset == "" {
		c.RewritePreset = s.RewritePreset
	} else if c.RewritePreset != "" && s.RewritePreset == "" {
		s.RewritePreset = c.RewritePreset
	}
	if s.DefaultDocs != "" && c.DefaultDocs == "" {
		c.DefaultDocs = s.DefaultDocs
	} else if c.DefaultDocs != "" && s.DefaultDocs == "" {
		s.DefaultDocs = c.DefaultDocs
	}
	if s.RateLimit != nil && c.RateLimit == nil {
		c.RateLimit = s.RateLimit
	} else if c.RateLimit != nil && s.RateLimit == nil {
		s.RateLimit = c.RateLimit
	}
	if s.HotlinkProtection != nil && c.HotlinkProtection == nil {
		c.HotlinkProtection = s.HotlinkProtection
	} else if c.HotlinkProtection != nil && s.HotlinkProtection == nil {
		s.HotlinkProtection = c.HotlinkProtection
	}

	if c.MaxBodyMB == 0 {
		c.MaxBodyMB = 50
	}
	if c.MaxBodyMB < 1 || c.MaxBodyMB > 10240 {
		return fmt.Errorf("上传大小限制需在 1-10240 MB 之间")
	}
	if len(c.Extra) > 10000 {
		return fmt.Errorf("自定义配置过长")
	}
	if err := ValidateExtraDirectives(c.Extra); err != nil {
		return err
	}
	if preset, ok := sitedomain.LookupRewritePreset(c.RewritePreset); !ok {
		return &ValidationError{
			Message: fmt.Sprintf("不支持的伪静态模板 %q", c.RewritePreset),
			Details: map[string]any{"field": "rewrite_preset"},
		}
	} else if c.RewritePreset != "" {
		c.RewritePreset = preset.ID
		s.RewritePreset = preset.ID
	}
	docs, err := normalizeDefaultDocs(c.DefaultDocs)
	if err != nil {
		return err
	}
	c.DefaultDocs = docs
	s.DefaultDocs = docs
	if err := normalizeRateLimit(c.RateLimit); err != nil {
		return err
	}
	if err := normalizeHotlink(c.HotlinkProtection); err != nil {
		return err
	}

	switch s.Type {
	case "static":
		if c.Root == "" {
			c.Root = path.Join(env.WebRoot, s.Name)
		}
		c.Root = path.Clean(c.Root)
		if !safePathRe.MatchString(c.Root) || strings.Contains(c.Root, "..") {
			return fmt.Errorf("网站目录必须是绝对路径，只能包含字母、数字和 . _ - / @ +")
		}
		if c.Root == "/" {
			return fmt.Errorf("网站目录不能是 /")
		}
		c.Upstream, c.RedirectURL = "", ""
	case "proxy":
		u, err := checkURL(c.Upstream, "代理目标")
		if err != nil {
			return err
		}
		c.Upstream = u
		c.Root, c.RedirectURL = "", ""
	case "redirect":
		u, err := checkURL(c.RedirectURL, "跳转地址")
		if err != nil {
			return err
		}
		c.RedirectURL = u
		if c.RedirectCode != 302 {
			c.RedirectCode = 301
		}
		c.Root, c.Upstream = "", ""
	case "php":
		fcgi, err := checkFastCGIUpstream(c.Upstream)
		if err != nil {
			return err
		}
		c.Upstream = fcgi
		if c.Root == "" {
			c.Root = path.Join(env.WebRoot, s.Name)
		}
		c.Root = path.Clean(c.Root)
		if !safePathRe.MatchString(c.Root) || strings.Contains(c.Root, "..") {
			return fmt.Errorf("网站目录必须是绝对路径，只能包含字母、数字和 . _ - / @ +")
		}
		if c.Root == "/" {
			return fmt.Errorf("网站目录不能是 /")
		}
		c.RedirectURL = ""
	case "app":
		if strings.HasPrefix(strings.TrimSpace(c.Upstream), "fastcgi://") {
			fcgi, err := checkFastCGIUpstream(c.Upstream)
			if err != nil {
				return err
			}
			c.Upstream = fcgi
			if c.Root == "" {
				c.Root = path.Join(env.WebRoot, s.Name)
			}
			c.Root = path.Clean(c.Root)
			if !safePathRe.MatchString(c.Root) || strings.Contains(c.Root, "..") || c.Root == "/" {
				return fmt.Errorf("网站目录必须是有效的绝对路径")
			}
		} else {
			u, err := checkURL(c.Upstream, "应用上游")
			if err != nil {
				return err
			}
			c.Upstream = u
			c.Root = ""
		}
		c.RedirectURL = ""
	default:
		return fmt.Errorf("未知的网站类型 %q", s.Type)
	}
	return nil
}

// ---- rendering ----

type renderData struct {
	*store.Site
	Env              *Env
	HTTPS            bool
	CertDir          string
	Listen           string // https listen suffix
	HTTP2On          bool   // use "http2 on;" (nginx >= 1.25.1) instead of "listen ... http2"
	PortSuffix       string // ":8443" when HTTPS isn't on 443
	IndexDocs        string
	RewriteSnippet   string
	FastCGIPass      string
	IsFastCGI        bool
	RateLimitZone    string
	RateLimitEnabled bool
	RateLimitRPS     int
	RateLimitBurst   int
	RateLimitNoDelay bool
	HotlinkEnabled   bool
	HotlinkExtRegex  string
	HotlinkReferers  string
}

var confTmpl = template.Must(template.New("site").Funcs(template.FuncMap{
	"join":   strings.Join,
	"indent": func(s string) string { return "    " + strings.ReplaceAll(strings.TrimSpace(s), "\n", "\n    ") },
	"indent8": func(s string) string {
		return "        " + strings.ReplaceAll(strings.TrimSpace(s), "\n", "\n        ")
	},
}).Parse(nginxparser.ManagedSiteHeader + `
# Site: {{.Name}} ({{.Type}})
{{- if .RateLimitEnabled}}
limit_req_zone $binary_remote_addr zone={{.RateLimitZone}}:10m rate={{.RateLimitRPS}}r/s;
{{- end}}
server {
    listen {{.Env.HTTPPort}};
    listen [::]:{{.Env.HTTPPort}};
    server_name {{join .Domains " "}};

    location ^~ /.well-known/acme-challenge/ {
        root {{.Env.AcmeRoot}};
        default_type text/plain;
    }
{{- if and .HTTPS .Config.ForceHTTPS}}

    location / {
        return 301 https://$host{{.PortSuffix}}$request_uri;
    }
}
{{- else}}
{{template "body" .}}
}
{{- end}}
{{- if .HTTPS}}

server {
    listen {{.Env.HTTPSPort}} ssl{{.Listen}};
    listen [::]:{{.Env.HTTPSPort}} ssl{{.Listen}};
{{- if .HTTP2On}}
    http2 on;
{{- end}}
    server_name {{join .Domains " "}};

    ssl_certificate {{.CertDir}}/fullchain.pem;
    ssl_certificate_key {{.CertDir}}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:OPSHUB_SSL:10m;
    ssl_session_timeout 1d;
{{- if .Config.HSTS}}
    add_header Strict-Transport-Security "max-age=31536000" always;
{{- end}}

    location ^~ /.well-known/acme-challenge/ {
        root {{.Env.AcmeRoot}};
        default_type text/plain;
    }
{{template "body" .}}
}
{{- end}}
{{define "body"}}
    access_log {{.Env.LogDir}}/{{.Name}}.access.log;
    error_log {{.Env.LogDir}}/{{.Name}}.error.log;
    client_max_body_size {{.Config.MaxBodyMB}}m;
{{- if and (gt .ID 0) .Env.WAFDir}}
    include {{.Env.WAFDir}}/site-{{.ID}}*.conf;
{{- end}}
{{- if .Config.Gzip}}
    gzip on;
    gzip_comp_level 5;
    gzip_min_length 1k;
    gzip_types text/plain text/css text/xml application/json application/javascript application/xml application/rss+xml image/svg+xml;
{{- end}}
{{- if .HotlinkEnabled}}

    location ~* \.({{.HotlinkExtRegex}})$ {
        valid_referers {{.HotlinkReferers}};
        if ($invalid_referer) {
            return 403;
        }
    }
{{- end}}
{{- if eq .Type "static"}}

    root {{.Config.Root}};
    index {{.IndexDocs}};
    location / {
{{- if .RateLimitEnabled}}
        limit_req zone={{.RateLimitZone}}{{if gt .RateLimitBurst 0}} burst={{.RateLimitBurst}}{{end}}{{if .RateLimitNoDelay}} nodelay{{end}};
{{- end}}
{{- if .RewriteSnippet}}
{{indent8 .RewriteSnippet}}
{{- else}}
        try_files $uri $uri/ {{if .Config.SPA}}/index.html{{else}}=404{{end}};
{{- end}}
    }
{{- else if .IsFastCGI}}

    root {{.Config.Root}};
    index {{.IndexDocs}};
    location / {
{{- if .RateLimitEnabled}}
        limit_req zone={{.RateLimitZone}}{{if gt .RateLimitBurst 0}} burst={{.RateLimitBurst}}{{end}}{{if .RateLimitNoDelay}} nodelay{{end}};
{{- end}}
{{- if .RewriteSnippet}}
{{indent8 .RewriteSnippet}}
{{- else}}
        try_files $uri $uri/ /index.php?$query_string;
{{- end}}
    }

    location ~ \.php$ {
        try_files $uri =404;
        fastcgi_pass {{.FastCGIPass}};
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    }
{{- else if or (eq .Type "proxy") (eq .Type "app")}}

    location / {
{{- if .RateLimitEnabled}}
        limit_req zone={{.RateLimitZone}}{{if gt .RateLimitBurst 0}} burst={{.RateLimitBurst}}{{end}}{{if .RateLimitNoDelay}} nodelay{{end}};
{{- end}}
        proxy_pass {{.Config.Upstream}};
        proxy_http_version 1.1;
{{- if or .Config.PreserveHost (eq .Type "app")}}
        proxy_set_header Host $host;
{{- end}}
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $opshub_connection_upgrade;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
{{- else if eq .Type "redirect"}}

    location / {
{{- if .RateLimitEnabled}}
        limit_req zone={{.RateLimitZone}}{{if gt .RateLimitBurst 0}} burst={{.RateLimitBurst}}{{end}}{{if .RateLimitNoDelay}} nodelay{{end}};
{{- end}}
        return {{.Config.RedirectCode}} {{.Config.RedirectURL}}{{if .Config.KeepPath}}$request_uri{{end}};
    }
{{- end}}
{{- if .Config.Extra}}

    # Custom directives
{{indent .Config.Extra}}
{{- end}}
{{- end}}
`))

// nginxAtLeast reports whether version "1.27.3" >= major.minor.patch.
func nginxAtLeast(version string, want [3]int) bool {
	parts := strings.Split(version, ".")
	for i := 0; i < 3; i++ {
		v := 0
		if i < len(parts) {
			part := parts[i]
			n := 0
			for n < len(part) && part[n] >= '0' && part[n] <= '9' {
				n++
			}
			if n == 0 {
				return false
			}
			var err error
			v, err = strconv.Atoi(part[:n])
			if err != nil {
				return false
			}
		}
		if v != want[i] {
			return v > want[i]
		}
	}
	return true
}

// Render produces the nginx config for a (normalized) site.
func Render(s *store.Site, env *Env) string {
	if !s.HTTPS() {
		return renderWithCertDir(s, env, "")
	}
	return "# Preview only: the deployed TLS pair has its own generation path.\n" +
		renderWithCertDir(s, env, path.Join(env.CertRoot, ".opshub-tls-preview"))
}

func renderWithCertDir(s *store.Site, env *Env, certDir string) string {
	d := renderData{Site: s, Env: env, HTTPS: s.HTTPS(), CertDir: certDir}
	if env.NginxVersion == "" || nginxAtLeast(env.NginxVersion, [3]int{1, 25, 1}) {
		d.HTTP2On = true
	} else {
		d.Listen = " http2"
	}
	if env.HTTPSPort != 443 {
		d.PortSuffix = ":" + strconv.Itoa(env.HTTPSPort)
	}
	if strings.HasPrefix(s.Config.Upstream, "fastcgi://") {
		d.IsFastCGI = true
		d.FastCGIPass = strings.TrimPrefix(s.Config.Upstream, "fastcgi://")
	}
	if s.Config.DefaultDocs != "" {
		d.IndexDocs = s.Config.DefaultDocs
	} else if d.IsFastCGI || s.Type == "php" {
		d.IndexDocs = "index.php index.html index.htm"
	} else {
		d.IndexDocs = "index.html index.htm"
	}
	if preset, ok := sitedomain.LookupRewritePreset(s.Config.RewritePreset); ok && preset.Snippet != "" {
		d.RewriteSnippet = preset.Snippet
	}
	if rl := s.Config.RateLimit; rl != nil && rl.Enabled {
		d.RateLimitEnabled = true
		d.RateLimitZone = "opshub_rl_" + safeZoneRe.ReplaceAllString(s.Name, "_")
		d.RateLimitRPS = rl.RequestsPerSecond
		d.RateLimitBurst = rl.Burst
		d.RateLimitNoDelay = rl.NoDelay
	}
	if hl := s.Config.HotlinkProtection; hl != nil && hl.Enabled {
		d.HotlinkEnabled = true
		exts := hl.Extensions
		if len(exts) == 0 {
			exts = []string{"gif", "jpg", "jpeg", "png", "bmp", "swf", "webp", "svg"}
		}
		d.HotlinkExtRegex = strings.Join(exts, "|")
		var refs []string
		seen := make(map[string]bool, len(hl.AllowedReferers)+len(s.Domains)+4)
		addRef := func(r string) {
			r = strings.TrimSpace(r)
			if r == "" {
				return
			}
			low := strings.ToLower(r)
			if seen[low] {
				return
			}
			seen[low] = true
			refs = append(refs, r)
		}
		if hl.AllowEmptyReferer {
			addRef("none")
		}
		addRef("blocked")
		addRef("server_names")
		// Mark all site server_name domains as already covered by `server_names` so
		// Nginx does not fail with `conflicting parameter "<domain>"`.
		for _, dom := range s.Domains {
			if low := strings.ToLower(strings.TrimSpace(dom)); low != "" {
				seen[low] = true
			}
		}
		for _, r := range hl.AllowedReferers {
			addRef(r)
		}
		d.HotlinkReferers = strings.Join(refs, " ")
	}
	var b strings.Builder
	if err := confTmpl.Execute(&b, d); err != nil {
		panic(err) // template bug
	}
	return b.String()
}
