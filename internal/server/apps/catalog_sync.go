package apps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var (
	ErrSSRFBlocked    = errors.New("SSRF 防护拦截了非法的模板源地址")
	ErrInvalidCatalog = errors.New("应用模板源格式或内容校验失败")
	paramKeyRe        = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

var (
	ssrfPermanentlyBlocked = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),     // AWS/GCP/Azure IMDS & IPv4 link-local
		netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
		netip.MustParsePrefix("224.0.0.0/4"),        // Multicast
		netip.MustParsePrefix("240.0.0.0/4"),        // Reserved
		netip.MustParsePrefix("::/128"),             // Unspecified IPv6
		netip.MustParsePrefix("::1/128"),            // Loopback IPv6
		netip.MustParsePrefix("fe80::/10"),          // Link-local IPv6
		netip.MustParsePrefix("ff00::/8"),           // Multicast IPv6
	}
	ssrfPrivateRanges = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
		netip.MustParsePrefix("fc00::/7"),      // IPv6 ULA
	}
)

// IsBlockedIP reports whether ip is blocked by CE SSRF policy.
func IsBlockedIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	for _, p := range ssrfPermanentlyBlocked {
		if p.Contains(addr) {
			return true
		}
	}
	for _, p := range ssrfPrivateRanges {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ValidateCatalogURL enforces HTTPS and rejects IMDS/loopback/private targets.
func ValidateCatalogURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%w: URL 无效", ErrInvalidCatalog)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("%w: 模板源仅允许 HTTPS 协议", ErrSSRFBlocked)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: URL 不允许携带内嵌凭据", ErrSSRFBlocked)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "metadata.google.internal" || strings.HasSuffix(host, ".internal") {
		return nil, fmt.Errorf("%w: 禁止访问内网或元数据域名 %q", ErrSSRFBlocked, host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if IsBlockedIP(ip) {
			return nil, fmt.Errorf("%w: 禁止访问受限 IP %s", ErrSSRFBlocked, ip.String())
		}
	}
	return u, nil
}

// SafeDialer validates every resolved IP against the SSRF blocklist before dialing.
type SafeDialer struct {
	Timeout         time.Duration
	LookupIPAddr    func(ctx context.Context, host string) ([]net.IPAddr, error)
	BaseDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d *SafeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	lower := strings.ToLower(strings.TrimSpace(host))
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || lower == "metadata.google.internal" {
		return nil, fmt.Errorf("%w: 禁止访问 %q", ErrSSRFBlocked, host)
	}
	lookup := d.LookupIPAddr
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	baseDial := d.BaseDialContext
	if baseDial == nil {
		timeout := d.Timeout
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		nd := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		baseDial = nd.DialContext
	}
	ips, err := lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: 域名未解析到有效 IP", ErrSSRFBlocked)
	}
	for _, ipAddr := range ips {
		if IsBlockedIP(ipAddr.IP) {
			return nil, fmt.Errorf("%w: 目标 IP %s 被拦截", ErrSSRFBlocked, ipAddr.IP.String())
		}
	}
	var lastErr error
	for _, ipAddr := range ips {
		conn, err := baseDial(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("dial failed")
	}
	return nil, lastErr
}

// NewSafeHTTPClient builds an HTTP client hardened against SSRF and proxy hijacking.
func NewSafeHTTPClient(sd *SafeDialer) *http.Client {
	if sd == nil {
		sd = &SafeDialer{Timeout: 10 * time.Second}
	}
	return &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           sd.DialContext,
			MaxIdleConns:          8,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("%w: 重定向次数过多", ErrSSRFBlocked)
			}
			_, err := ValidateCatalogURL(req.URL.String())
			return err
		},
	}
}

// ValidateTemplate checks schema safety of a single catalog template.
func ValidateTemplate(t *Template) error {
	if t == nil {
		return fmt.Errorf("%w: 空模板", ErrInvalidCatalog)
	}
	t.ID = strings.TrimSpace(t.ID)
	t.Name = strings.TrimSpace(t.Name)
	if !ValidName(t.ID) {
		return fmt.Errorf("%w: 模板 ID %q 无效", ErrInvalidCatalog, t.ID)
	}
	if t.Name == "" || len(t.Name) > 80 {
		return fmt.Errorf("%w: 模板名称无效", ErrInvalidCatalog)
	}
	var compose struct {
		Services map[string]struct {
			Image      string   `yaml:"image"`
			Volumes    []string `yaml:"volumes"`
			Privileged bool     `yaml:"privileged"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(t.Compose), &compose); err != nil {
		return fmt.Errorf("%w: %s 的 compose YAML 无效: %v", ErrInvalidCatalog, t.ID, err)
	}
	if len(compose.Services) == 0 {
		return fmt.Errorf("%w: %s 未定义任何服务", ErrInvalidCatalog, t.ID)
	}
	for svcName, svc := range compose.Services {
		if strings.TrimSpace(svc.Image) == "" {
			return fmt.Errorf("%w: %s/%s 缺少 image", ErrInvalidCatalog, t.ID, svcName)
		}
		if svc.Privileged {
			return fmt.Errorf("%w: %s/%s 不允许 privileged 容器", ErrInvalidCatalog, t.ID, svcName)
		}
		for _, v := range svc.Volumes {
			src, _, _ := strings.Cut(strings.TrimSpace(v), ":")
			if strings.Contains(src, "..") || src == "/" || strings.HasPrefix(src, "/etc") || strings.HasPrefix(src, "/root") || strings.HasPrefix(src, "/proc") || strings.HasPrefix(src, "/sys") {
				return fmt.Errorf("%w: %s/%s 包含非法卷挂载 %q", ErrInvalidCatalog, t.ID, svcName, v)
			}
		}
	}
	keys := map[string]bool{}
	for _, p := range t.Params {
		if !paramKeyRe.MatchString(p.Key) {
			return fmt.Errorf("%w: %s 的参数名 %q 非法", ErrInvalidCatalog, t.ID, p.Key)
		}
		keys[p.Key] = true
		if !strings.Contains(t.Compose, "${"+p.Key+"}") {
			return fmt.Errorf("%w: %s 的参数 %s 未在 compose 中引用", ErrInvalidCatalog, t.ID, p.Key)
		}
	}
	if t.WebPort != "" && !keys[t.WebPort] {
		return fmt.Errorf("%w: %s 的 web_port %q 未在 params 中声明", ErrInvalidCatalog, t.ID, t.WebPort)
	}
	if _, _, err := t.Env(nil); err != nil {
		return fmt.Errorf("%w: %s 默认参数无效: %v", ErrInvalidCatalog, t.ID, err)
	}
	return nil
}

// SyncCatalogResult summarizes a catalog sync run.
type SyncCatalogResult struct {
	URL           string `json:"url"`
	SyncedCount   int    `json:"synced_count"`
	TotalCatalog  int    `json:"total_catalog"`
	SyncedAt      int64  `json:"synced_at"`
}

// SyncCatalog fetches a remote HTTPS catalog (JSON or YAML array / {"apps":[...]})
// through an SSRF-protected client, validates every template, and registers them
// alongside built-in templates.
func SyncCatalog(ctx context.Context, rawURL string, client *http.Client) (*SyncCatalogResult, error) {
	u, err := ValidateCatalogURL(rawURL)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = NewSafeHTTPClient(nil)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, application/yaml, text/yaml")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: 远端返回状态码 %d", ErrInvalidCatalog, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	parsed, err := parseCatalogPayload(body)
	if err != nil {
		return nil, err
	}
	validated := make(map[string]*Template, len(parsed))
	for _, tpl := range parsed {
		if err := ValidateTemplate(tpl); err != nil {
			return nil, err
		}
		if tpl.Version == "" {
			tpl.Version = InferVersion(tpl.Compose)
		}
		tpl.Source = "synced"
		validated[tpl.ID] = tpl
	}
	catalogMu.Lock()
	for id, tpl := range validated {
		syncedMap[id] = tpl
	}
	catalogMu.Unlock()
	return &SyncCatalogResult{
		URL:          u.String(),
		SyncedCount:  len(validated),
		TotalCatalog: len(List()),
		SyncedAt:     time.Now().Unix(),
	}, nil
}

func parseCatalogPayload(raw []byte) ([]*Template, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, fmt.Errorf("%w: 模板源内容为空", ErrInvalidCatalog)
	}
	var wrapper struct {
		Apps []*Template `yaml:"apps" json:"apps"`
	}
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(raw, &wrapper); err == nil && len(wrapper.Apps) > 0 {
			return wrapper.Apps, nil
		}
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []*Template
		if err := json.Unmarshal(raw, &list); err == nil && len(list) > 0 {
			return list, nil
		}
	}
	if err := yaml.Unmarshal(raw, &wrapper); err == nil && len(wrapper.Apps) > 0 {
		return wrapper.Apps, nil
	}
	var list []*Template
	if err := yaml.Unmarshal(raw, &list); err == nil && len(list) > 0 {
		return list, nil
	}
	return nil, fmt.Errorf("%w: 无法解析模板列表（需为 YAML/JSON 数组或包含 apps 字段的对象）", ErrInvalidCatalog)
}

// ResetSyncedCatalog clears dynamically synced templates (used in tests).
func ResetSyncedCatalog() {
	catalogMu.Lock()
	syncedMap = map[string]*Template{}
	catalogMu.Unlock()
}
