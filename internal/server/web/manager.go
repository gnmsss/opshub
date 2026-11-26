package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	sitedomain "opshub/internal/modules/site/domain"
	"opshub/internal/platform/extension"
	"opshub/internal/server/docker"
	"opshub/internal/server/hub"
	"opshub/internal/server/remote"
	"opshub/internal/server/store"
)

// ErrNoEnv means the server's web environment hasn't been set up.
var ErrNoEnv = errors.New("该服务器尚未配置网站环境")

// NginxError describes a confirmed config rejection. A disk readback
// is not evidence about the active processes or a served TLS certificate.
type NginxError struct {
	Output       string
	Line         int
	DiskRestored bool
}

func (e *NginxError) Error() string {
	message := "Nginx 配置检查命令返回非零，磁盘状态需要核对，未提交重载"
	if e.DiskRestored {
		message = "Nginx 配置检查命令返回非零，已核对磁盘原配置，未提交重载"
	}
	if e.Output != "" {
		message += "：\n" + e.Output
	}
	return message
}

type Manager struct {
	store *store.Store
	hub   *hub.Hub
	log   *slog.Logger
	ACME  *ACME

	mu                  sync.Mutex
	locks               map[string]*sync.Mutex
	tlsObservation      tlsObservationTarget
	dnsProviderResolver func(ctx context.Context, credID string) (sitedomain.DNSProvider, error)
	dialer              extension.AgentControlDialer
	renewDrainer        extension.LoopDrainer
}

// SetAgentDialer routes all agent control dials through AgentRouter (enabling
// transparent HA peer forwarding when decorated by EE HA extensions).
func (m *Manager) SetAgentDialer(d extension.AgentControlDialer) {
	m.mu.Lock()
	m.dialer = d
	m.mu.Unlock()
}

func (m *Manager) dialControl(ctx context.Context, serverID string) (agentv1.AgentControlServiceClient, error) {
	m.mu.Lock()
	d := m.dialer
	m.mu.Unlock()
	if d != nil {
		return d.DialControl(ctx, serverID)
	}
	if m.hub == nil {
		return nil, errors.New("agent hub unavailable")
	}
	return m.hub.Control(serverID)
}

func (m *Manager) dialVerifiedControl(ctx context.Context, serverID string) (agentv1.AgentControlServiceClient, context.Context, error) {
	m.mu.Lock()
	d := m.dialer
	m.mu.Unlock()
	if d != nil {
		return d.DialVerifiedControl(ctx, serverID)
	}
	if m.hub == nil {
		return nil, nil, errors.New("agent hub unavailable")
	}
	return m.hub.VerifiedDirectControl(ctx, serverID)
}

// SetDNSProviderResolver configures a lookup callback so background certificate
// renewals can resolve encrypted DNS-01 provider credentials.
func (m *Manager) SetDNSProviderResolver(fn func(ctx context.Context, credID string) (sitedomain.DNSProvider, error)) {
	m.mu.Lock()
	m.dnsProviderResolver = fn
	m.mu.Unlock()
}

func (m *Manager) resolveDNSProvider(ctx context.Context, credID string) (sitedomain.DNSProvider, error) {
	m.mu.Lock()
	fn := m.dnsProviderResolver
	m.mu.Unlock()
	if fn == nil {
		return nil, errors.New("DNS-01 provider resolver is not configured")
	}
	return fn(ctx, credID)
}

func NewManager(st *store.Store, h *hub.Hub, acme *ACME, log *slog.Logger) *Manager {
	raw := os.Getenv("OPSHUB_MANAGED_TLS_OBSERVE")
	target := parseTLSObservationTarget(raw)
	if raw != "" && target.server == "" && log != nil {
		log.Warn("managed TLS observation disabled: invalid operator selector")
	}
	return &Manager{store: st, hub: h, ACME: acme, log: log, locks: map[string]*sync.Mutex{}, tlsObservation: target}
}

// lock serializes nginx changes per server: concurrent edits would test and
// reload each other's half-written configs.
func (m *Manager) lock(serverID string) func() {
	m.mu.Lock()
	l, ok := m.locks[serverID]
	if !ok {
		l = &sync.Mutex{}
		m.locks[serverID] = l
	}
	m.mu.Unlock()
	l.Lock()
	return l.Unlock
}

func (m *Manager) env(ctx context.Context, serverID string) (*Env, agentv1.AgentControlServiceClient, error) {
	e, err := m.store.GetWebEnv(ctx, serverID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, ErrNoEnv
	}
	if err != nil {
		return nil, nil, err
	}
	c, err := m.dialControl(ctx, serverID)
	if err != nil {
		return nil, nil, err
	}
	return ResolveEnv(e), c, nil
}

// ---- environment ----

// Detection describes what a server already has.
type Detection struct {
	DockerStatus string `json:"docker_status"` // verified | unknown | not_checked
	NativeStatus string `json:"native_status"` // verified | path_missing | unknown | not_checked
	ConfigStatus string `json:"config_status"` // include_verified | include_missing | file_missing | unknown | not_checked

	Docker        bool   `json:"docker"`
	NativeNginx   bool   `json:"native_nginx"`
	NativeVersion string `json:"native_version,omitempty"`
	ConfDIncluded bool   `json:"conf_d_included"` // /etc/nginx/nginx.conf includes conf.d/*.conf
}

var versionRe = regexp.MustCompile(`nginx/(\d+\.\d+\.\d+)`)

func nginxVersion(out string) string {
	if m := versionRe.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// UncheckedDetection does not infer absence from an unavailable control channel.
func UncheckedDetection() *Detection {
	return &Detection{DockerStatus: "not_checked", NativeStatus: "not_checked", ConfigStatus: "not_checked"}
}

func (m *Manager) Detect(ctx context.Context, c agentv1.AgentControlServiceClient) *Detection {
	d := UncheckedDetection()
	if ctx.Err() != nil {
		return d
	}
	dockerCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	_, err := docker.New(c).Info(dockerCtx)
	d.DockerStatus = "unknown"
	if err == nil && dockerCtx.Err() == nil {
		d.Docker = true
		d.DockerStatus = "verified"
	}
	cancel()
	if ctx.Err() != nil {
		return d
	}
	commandCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	var output strings.Builder
	seenOutput := false
	err = docker.Run(commandCtx, c, "/", []string{"nginx", "-v"}, 10*time.Second, func(chunk []byte) {
		if len(chunk) > 0 {
			seenOutput = true
		}
		output.Write(chunk)
	})
	d.NativeStatus = "unknown"
	if commandCtx.Err() == nil {
		if err == nil {
			d.NativeNginx = true
			d.NativeStatus = "verified"
			d.NativeVersion = nginxVersion(output.String())
		} else if !seenOutput && status.Code(err) == codes.NotFound {
			// Current Agent maps only exec.ErrNotFound to this status. This proves
			// PATH lookup failure in that execution environment, not host-wide absence.
			d.NativeStatus = "path_missing"
		}
	}
	cancel()
	if ctx.Err() != nil {
		return d
	}
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	d.ConfigStatus = detectNativeConfig(readCtx, c)
	d.ConfDIncluded = d.ConfigStatus == "include_verified"
	return d
}

func detectNativeConfig(ctx context.Context, c agentv1.AgentControlServiceClient) string {
	stream, err := c.ReadFile(ctx, &agentv1.ReadFileRequest{Path: "/etc/nginx/nginx.conf", MaxSize: 16 << 20})
	if err != nil {
		if ctx.Err() == nil && status.Code(err) == codes.NotFound {
			return "file_missing"
		}
		return "unknown"
	}
	var buf bytes.Buffer
	seen := false
	for {
		msg, err := stream.Recv()
		if ctx.Err() != nil {
			return "unknown"
		}
		if err == io.EOF {
			if regexp.MustCompile(`(?m)^\s*include\s+/etc/nginx/conf\.d/\*\.conf\s*;`).Match(buf.Bytes()) {
				return "include_verified"
			}
			return "include_missing"
		}
		if err != nil {
			if !seen && status.Code(err) == codes.NotFound {
				return "file_missing"
			}
			return "unknown"
		}
		if msg == nil {
			return "unknown"
		}
		seen = true
		if buf.Len()+len(msg.GetData()) > 16<<20 {
			return "unknown"
		}
		buf.Write(msg.GetData())
	}
}

// nativePreflight is read-only and intentionally does not call Detect: Detect
// probes Docker and returns display states rather than a setup admission error.
// This preserves the existing include-pattern requirement, not a full Nginx
// parser or protection against changes after the check.
func nativePreflight(ctx context.Context, c agentv1.AgentControlServiceClient) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := remote.Output(ctx, c, []string{"nginx", "-v"}, 10*time.Second); err != nil {
		return fmt.Errorf("无法确认本机 Nginx 命令可用（命令或通信失败）：%w", err)
	}
	conf, ok, err := remote.ReadFile(ctx, c, "/etc/nginx/nginx.conf")
	if err != nil {
		return fmt.Errorf("无法读取 /etc/nginx/nginx.conf，未执行环境写入：%w", err)
	}
	if !ok {
		return errors.New("无法确认 /etc/nginx/nginx.conf 存在，未执行环境写入")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !regexp.MustCompile(`(?m)^\s*include\s+/etc/nginx/conf\.d/\*\.conf\s*;`).Match(conf) {
		return errors.New("/etc/nginx/nginx.conf 中没有 include /etc/nginx/conf.d/*.conf;，请先添加后再试")
	}
	return nil
}

// SetupEnv prepares a server for hosting websites and records the
// environment. Existing sites are re-applied (e.g. after changing ports).
func (m *Manager) SetupEnv(ctx context.Context, e *store.WebEnv, logf func(string)) error {
	defer m.lock(e.ServerID)()
	c, err := m.dialControl(ctx, e.ServerID)
	if err != nil {
		if e.Mode == "native" {
			return newNativeSetupDiagnostic("control")
		}
		return err
	}
	if e.Mode == "native" {
		return newNativeSetupDiagnostic("control")
	}
	return m.setupEnvWithControl(ctx, e, c, logf)
}

// setupEnvWithControl is shared by SetupEnv and isolated protocol tests. The
// caller holds the server lock; production obtains c through Hub.Control.
func (m *Manager) setupEnvWithControl(ctx context.Context, e *store.WebEnv, c agentv1.AgentControlServiceClient, logf func(string)) error {
	return m.setupEnvWithAdmission(ctx, e, c, logf, nil)
}
func (m *Manager) setupEnvWithAdmission(ctx context.Context, e *store.WebEnv, c agentv1.AgentControlServiceClient, logf func(string), admit func() error) (resultErr error) {
	env := ResolveEnv(e)
	var diagnostic *NativeSetupDiagnostic
	if e.Mode == "native" {
		diagnostic = newNativeSetupDiagnostic("preflight")
	}
	defer func() {
		if resultErr != nil && diagnostic != nil {
			resultErr = diagnostic
		}
	}()
	if e.Mode != "docker" {
		if err := nativePreflight(ctx, c); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	if admit != nil {
		if err := admit(); err != nil {
			return err
		}
	}
	logf("创建目录：" + strings.Join(env.Dirs(), " "))
	if diagnostic != nil {
		diagnostic.Stage = "mkdir"
		diagnostic.Outcome = "needs_review"
		diagnostic.Directories = "unknown"
	}
	if err := remote.MkdirAll(ctx, c, env.Dirs()...); err != nil {
		return err
	}
	if diagnostic != nil {
		diagnostic.Directories = "acknowledged"
		diagnostic.Stage = "common_config"
		diagnostic.CommonConfig = "unknown"
	}
	common := path.Join(env.ConfDir, "opshub-00-common.conf")
	if err := remote.WriteFile(ctx, c, common, []byte(CommonConf), 0o644); err != nil {
		return err
	}

	if diagnostic != nil {
		diagnostic.CommonConfig = "acknowledged"
		diagnostic.Stage = "version"
	}
	if e.Mode == "docker" {
		composePath := path.Join(e.BaseDir, "nginx", "docker-compose.yml")
		if err := remote.WriteFile(ctx, c, composePath, []byte(env.ComposeFile()), 0o644); err != nil {
			return err
		}
		logf("启动 Nginx 容器（首次需要下载 nginx:stable-alpine 镜像）…")
		p := &docker.Project{Name: ContainerName, WorkingDir: path.Dir(composePath), ConfigFiles: []string{composePath}}
		if err := docker.Compose(ctx, c, p, []string{"up", "-d"}, func(b []byte) { logf(strings.TrimRight(string(b), "\n")) }); err != nil {
			return err
		}
		// Give nginx a moment to start before exec'ing into it.
		time.Sleep(2 * time.Second)
	}

	out, err := remote.Output(ctx, c, env.NginxCmd("-v"), 30*time.Second)
	if err != nil {
		return fmt.Errorf("无法运行 nginx：%s", out)
	}
	e.NginxVersion = nginxVersion(out)
	logf("Nginx 版本：" + e.NginxVersion)

	if diagnostic != nil {
		diagnostic.Stage = "validation"
		diagnostic.Validation = "unknown"
	}
	if out, err := remote.Output(ctx, c, env.NginxCmd("-t"), 30*time.Second); err != nil {
		line, sanitized := ParseNginxTestError(out)
		if sanitized == "" {
			sanitized = out
		}
		return &NginxError{Output: sanitized, Line: line}
	}
	if diagnostic != nil {
		diagnostic.Validation = "passed"
		diagnostic.Stage = "save_environment"
		diagnostic.EnvironmentSave = "unknown"
	}
	if err := m.store.SaveWebEnv(ctx, e); err != nil {
		return err
	}

	// Native setup stops on the first reapplication failure. applyLocked retains
	// its own reload/restore behavior; no rollback success is inferred here.
	if diagnostic != nil {
		diagnostic.EnvironmentSave = "acknowledged"
		diagnostic.Stage = "list_sites"
		diagnostic.Reapplication = &NativeSetupReapplication{FinalReload: "not_attempted"}
	}
	return m.reapplySetupSites(ctx, e.ServerID, env, c, diagnostic, logf)
}

func (m *Manager) reapplySetupSites(ctx context.Context, serverID string, env *Env, c agentv1.AgentControlServiceClient, diagnostic *NativeSetupDiagnostic, logf func(string)) error {
	sites, err := m.store.ListSites(ctx, serverID)
	if err != nil {
		return err
	}
	if diagnostic != nil {
		n := len(sites)
		diagnostic.Reapplication.Total = &n
	}
	for _, s := range sites {
		if diagnostic != nil {
			if err := ctx.Err(); err != nil {
				diagnostic.Stage = "reapply_interrupted"
				diagnostic.Reapplication.FailedSiteID = ""
				return err
			}
			diagnostic.Stage = "reapply_site"
			diagnostic.Reapplication.Attempted++
			diagnostic.Reapplication.FailedSiteID = fmt.Sprint(s.ID)
		}
		logf("重新应用网站配置：" + s.Name)
		if err := m.applyLocked(ctx, env, c, s, ""); err != nil {
			if diagnostic != nil {
				return err
			}
			logf("  失败：" + err.Error())
		} else if diagnostic != nil {
			diagnostic.Reapplication.Acknowledged++
		}
	}
	if diagnostic != nil {
		diagnostic.Stage = "final_reload"
		diagnostic.Reapplication.FailedSiteID = ""
		if err := ctx.Err(); err != nil {
			return err
		}
		diagnostic.Reapplication.FinalReload = "unknown"
	}
	if out, err := remote.Output(ctx, c, env.NginxCmd("-s", "reload"), 30*time.Second); err != nil {
		return fmt.Errorf("重新加载 Nginx 失败：%s", out)
	}
	logf("完成")
	return nil
}

// ---- sites ----

// Apply writes a candidate config and submits a reload only after a
// confirmed config check. oldName is the previous primary domain.
func (m *Manager) Apply(ctx context.Context, s *store.Site, oldName string) error {
	defer m.lock(s.ServerID)()
	env, c, err := m.env(ctx, s.ServerID)
	if err != nil {
		return err
	}
	return m.applyLocked(ctx, env, c, s, oldName)
}

func (m *Manager) applyCertificate(ctx context.Context, s *store.Site) (TLSObservation, bool, error) {
	defer m.lock(s.ServerID)()
	env, c, err := m.env(ctx, s.ServerID)
	if err != nil {
		return TLSNotObserved, false, err
	}
	observe := m.managedTLSObserver(env, c, s)
	result, finished, err := completeCertificateApply(ctx,
		func() error { return m.applyLocked(ctx, env, c, s, "") },
		func() error { return m.store.SaveSite(ctx, s) }, observe)
	if result != TLSNotObserved {
		m.log.Info("managed local TLS observation", "server", s.ServerID, "site", s.Name, "status", result)
	}
	return result, finished, err
}

// Observation must not delay or affect the inventory save, even if the
// caller cancels or the Agent drops while observing.
func completeCertificateApply(ctx context.Context, apply, persist func() error, observe func(context.Context) TLSObservation) (TLSObservation, bool, error) {
	if err := apply(); err != nil {
		return TLSNotObserved, false, err
	}
	if err := persist(); err != nil {
		return TLSNotObserved, true, err
	}
	if observe == nil {
		return TLSNotObserved, true, nil
	}
	if ctx.Err() != nil {
		return TLSObservationUnknown, true, nil
	}
	return observe(ctx), true, nil
}

func (m *Manager) applyLocked(ctx context.Context, env *Env, c agentv1.AgentControlServiceClient, s *store.Site, oldName string) error {
	if err := Normalize(s, env); err != nil {
		return err
	}
	if err := validateSiteCertPair(s); err != nil {
		return err
	}
	prior, err := readDiskSiteConfig(ctx, c, env.ConfPath(s.Name))
	if err != nil {
		return err
	}
	var old diskSiteConfig
	if oldName != "" && oldName != s.Name {
		if path.Base(oldName) != oldName || oldName == "." || oldName == ".." {
			return errSiteConfigRead
		}
		old, err = readDiskSiteConfig(ctx, c, env.ConfPath(oldName))
		if err != nil {
			return err
		}
	}
	certDir := ""
	if s.HTTPS() {
		certDir, err = stageSiteCertPair(ctx, c, env, s)
		if err != nil {
			return err
		}
	}
	if s.Type == "static" || s.Type == "php" || (s.Type == "app" && strings.HasPrefix(s.Config.Upstream, "fastcgi://")) {
		if _, err = m.ensureRoot(ctx, c, s); err != nil {
			return err
		}
	}
	now, err := readDiskSiteConfig(ctx, c, prior.path)
	if err != nil || !equalDiskSiteConfig(now, prior) {
		return errSiteConfigRead
	}
	candidate := diskSiteConfig{path: prior.path, bytes: []byte(renderWithCertDir(s, env, certDir)), exists: true}
	if err := remote.WriteFile(ctx, c, candidate.path, candidate.bytes, 0o644); err != nil {
		// A lost write reply may follow an atomic rename. Restore only a
		// positively observed candidate; still report the lost receipt.
		restoreSiteConfigs(ctx, c, prior, candidate, diskSiteConfig{}, diskSiteConfig{})
		return errSiteConfigWrite
	}
	now, err = readDiskSiteConfig(ctx, c, candidate.path)
	if err != nil || !sameSiteConfigBytes(now, candidate) ||
		(prior.exists && (now.mode != prior.mode || now.owner != prior.owner || now.group != prior.group)) {
		return errSiteConfigWrite
	}
	var parked diskSiteConfig
	if old.exists {
		parked, err = parkedSiteConfig(old)
		if err != nil || !moveSiteConfig(ctx, c, old, parked) {
			// A lost move receipt may mean the prior file is at the parked
			// name. Do not guess or recreate that file.
			restoreSiteConfigs(ctx, c, prior, candidate, diskSiteConfig{}, diskSiteConfig{})
			return errSiteConfigWrite
		}
	}
	if exit, stderr, ok := siteExitWithStderr(ctx, c, env.NginxCmd("-t")); !ok || exit < 0 {
		return errSiteConfigTest
	} else if exit != 0 {
		line, out := ParseNginxTestError(stderr)
		return &NginxError{Output: out, Line: line, DiskRestored: restoreSiteConfigs(ctx, c, prior, candidate, old, parked)}
	}
	if exit, ok := siteExit(ctx, c, env.NginxCmd("-s", "reload")); !ok || exit != 0 {
		return errSiteReloadUncertain
	}
	m.log.Info("site reload acknowledged", "server", s.ServerID, "site", s.Name)
	return nil
}

// ApplyRawConfig writes a previously validated raw site Nginx config (such as a
// historical revision rollback), runs nginx -t with automatic disk rollback on
// failure, and reloads Nginx only after a passing test.
func (m *Manager) ApplyRawConfig(ctx context.Context, s *store.Site, rawConfig string) error {
	if err := ValidateRawSiteConfig(rawConfig); err != nil {
		return err
	}
	defer m.lock(s.ServerID)()
	env, c, err := m.env(ctx, s.ServerID)
	if err != nil {
		return err
	}
	return m.applyRawConfigLocked(ctx, env, c, s, rawConfig)
}

func (m *Manager) applyRawConfigLocked(ctx context.Context, env *Env, c agentv1.AgentControlServiceClient, s *store.Site, rawConfig string) error {
	if err := ValidateRawSiteConfig(rawConfig); err != nil {
		return err
	}
	confPath := env.ConfPath(s.Name)
	prior, err := readDiskSiteConfig(ctx, c, confPath)
	if err != nil {
		return err
	}
	candidate := diskSiteConfig{path: confPath, bytes: []byte(rawConfig), exists: true}
	if err := remote.WriteFile(ctx, c, candidate.path, candidate.bytes, 0o644); err != nil {
		restoreSiteConfigs(ctx, c, prior, candidate, diskSiteConfig{}, diskSiteConfig{})
		return errSiteConfigWrite
	}
	now, err := readDiskSiteConfig(ctx, c, candidate.path)
	if err != nil || !sameSiteConfigBytes(now, candidate) ||
		(prior.exists && (now.mode != prior.mode || now.owner != prior.owner || now.group != prior.group)) {
		return errSiteConfigWrite
	}
	if exit, stderr, ok := siteExitWithStderr(ctx, c, env.NginxCmd("-t")); !ok || exit < 0 {
		return errSiteConfigTest
	} else if exit != 0 {
		line, out := ParseNginxTestError(stderr)
		return &NginxError{Output: out, Line: line, DiskRestored: restoreSiteConfigs(ctx, c, prior, candidate, diskSiteConfig{}, diskSiteConfig{})}
	}
	if exit, ok := siteExit(ctx, c, env.NginxCmd("-s", "reload")); !ok || exit != 0 {
		return errSiteReloadUncertain
	}
	m.log.Info("site raw config rollback acknowledged", "server", s.ServerID, "site", s.Name)
	return nil
}

// ensureRoot creates a static site's root with a placeholder page if it
// doesn't exist yet. Reports whether it created the directory.
func (m *Manager) ensureRoot(ctx context.Context, c agentv1.AgentControlServiceClient, s *store.Site) (bool, error) {
	exists, err := remote.Exists(ctx, c, s.Config.Root)
	if err != nil || exists {
		return false, err
	}
	if err := remote.MkdirAll(ctx, c, s.Config.Root); err != nil {
		return false, err
	}
	page := fmt.Sprintf(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>%[1]s</title></head>
<body style="font-family:sans-serif;text-align:center;padding-top:15vh;color:#333">
<h1>%[1]s</h1><p>网站已创建成功。请将网站文件上传到 <code>%[2]s</code>。</p>
<p style="color:#999">Powered by OpsHub</p></body></html>
`, s.Domains[0], s.Config.Root)
	return true, remote.WriteFile(ctx, c, path.Join(s.Config.Root, "index.html"), []byte(page), 0o644)
}

// Remove deletes a site's nginx config, leaving certificate files intact.
// The static root is only removed when removeRoot is set.
func (m *Manager) Remove(ctx context.Context, s *store.Site, removeRoot bool) error {
	defer m.lock(s.ServerID)()
	env, c, err := m.env(ctx, s.ServerID)
	if err != nil {
		return err
	}
	if removeRoot && s.Type == "static" && s.Config.Root != "" && !allowSiteRootRemoval(ctx, c, s.Config.Root, env.CertRoot) {
		return errors.New("网站目录与托管证书目录重叠，未提交删除")
	}
	if err := remote.Remove(ctx, c, env.ConfPath(s.Name)); err != nil {
		return err
	}
	if out, err := remote.Output(ctx, c, env.NginxCmd("-t"), 30*time.Second); err == nil {
		_, _ = remote.Output(ctx, c, env.NginxCmd("-s", "reload"), 30*time.Second)
	} else {
		m.log.Warn("nginx -t failed after removing site", "site", s.Name, "out", out)
	}
	if removeRoot && s.Type == "static" && s.Config.Root != "" {
		if err := remote.Remove(ctx, c, s.Config.Root); err != nil {
			return fmt.Errorf("删除网站目录失败：%w", err)
		}
	}
	return nil
}

// Config returns the generated nginx config of a site (for preview).
func (m *Manager) Config(ctx context.Context, s *store.Site) (string, error) {
	e, err := m.store.GetWebEnv(ctx, s.ServerID)
	if err != nil {
		return "", ErrNoEnv
	}
	env := ResolveEnv(e)
	cp := *s
	if err := Normalize(&cp, env); err != nil {
		return "", err
	}
	return Render(&cp, env), nil
}

// LiveConfig reads the actual active Nginx site config file from the target
// host via the Agent so operators can diff live vs draft config.
func (m *Manager) LiveConfig(ctx context.Context, s *store.Site) (content, confPath string, exists bool, err error) {
	env, c, err := m.env(ctx, s.ServerID)
	if err != nil {
		return "", "", false, err
	}
	confPath = env.ConfPath(s.Name)
	data, ok, err := remote.ReadFile(ctx, c, confPath)
	if err != nil {
		return "", confPath, false, err
	}
	return string(data), confPath, ok, nil
}

// Logs returns the last n lines of a site's access or error log.
func (m *Manager) Logs(ctx context.Context, s *store.Site, kind string, n int) (string, error) {
	env, c, err := m.env(ctx, s.ServerID)
	if err != nil {
		return "", err
	}
	if kind != "error" {
		kind = "access"
	}
	p := path.Join(env.LogDir, s.Name+"."+kind+".log")
	out, err := remote.Output(ctx, c, []string{"tail", "-n", fmt.Sprint(n), p}, 30*time.Second)
	if err != nil && strings.Contains(out, "No such file") {
		return "", nil
	}
	return out, err
}
