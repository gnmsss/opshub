package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	sitedomain "opshub/internal/modules/site/domain"
	"opshub/internal/server/remote"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

// SiteBackupManifest is embedded inside every full-site .tar.gz archive as manifest.json.
type SiteBackupManifest struct {
	Version   int             `json:"version"`
	SiteID    int64           `json:"site_id"`
	ServerID  string          `json:"server_id"`
	SiteName  string          `json:"site_name"`
	Domains   []string        `json:"domains"`
	Type      string          `json:"type"`
	WebRoot   string          `json:"web_root,omitempty"`
	ConfPath  string          `json:"conf_path"`
	SSL       SiteSSLManifest `json:"ssl"`
	CreatedAt int64           `json:"created_at"`
}

type SiteSSLManifest struct {
	Enabled   bool     `json:"enabled"`
	Issuer    string   `json:"issuer,omitempty"`
	Domains   []string `json:"domains,omitempty"`
	NotAfter  int64    `json:"not_after,omitempty"`
	AutoRenew bool     `json:"auto_renew"`
}

// BackupSite creates a full-site .tar.gz archive containing the site's web root,
// active Nginx config, and SSL metadata manifest, publishes it to the requested
// storage (or default local storage if storageID == 0), computes its SHA-256,
// and saves a completed BackupRecord.
func (m *Manager) BackupSite(ctx context.Context, site *store.Site, storageID int64) (*store.BackupRecord, *SiteBackupManifest, error) {
	if site == nil {
		return nil, nil, errors.New("网站不存在")
	}
	webEnv, err := m.store.GetWebEnv(ctx, site.ServerID)
	if err != nil {
		return nil, nil, web.ErrNoEnv
	}
	resolvedEnv := web.ResolveEnv(webEnv)

	var st *store.Storage
	if storageID > 0 {
		st, err = m.store.GetStorage(ctx, storageID)
		if err != nil {
			return nil, nil, errors.New("备份存储不存在")
		}
	} else {
		list, err := m.store.ListStorages(ctx)
		if err != nil || len(list) == 0 {
			return nil, nil, errors.New("未找到可用的备份存储")
		}
		st = list[0]
	}

	ctrl, err := m.dialControl(ctx, site.ServerID)
	if err != nil {
		return nil, nil, err
	}
	target, err := m.Target(st)
	if err != nil {
		return nil, nil, err
	}

	primaryDomain := site.Name
	if len(site.Domains) > 0 && strings.TrimSpace(site.Domains[0]) != "" {
		primaryDomain = site.Domains[0]
	}

	rec := &store.BackupRecord{
		ServerID: site.ServerID,
		Kind:     "site",
		Source: store.BackupSource{
			SiteID: site.ID,
			Domain: primaryDomain,
			Path:   site.Config.Root,
		},
		Label:     primaryDomain,
		StorageID: st.ID,
		Status:    "running",
		StartedAt: time.Now().Unix(),
	}
	if err := m.store.SaveRecord(ctx, rec); err != nil {
		return nil, nil, err
	}

	finishErr := func(cause error) (*store.BackupRecord, *SiteBackupManifest, error) {
		rec.FinishedAt = time.Now().Unix()
		rec.Status = "failed"
		rec.Error = cause.Error()
		rec.SHA256 = ""
		rec.VerifyOutcome = ""
		_ = m.store.SaveRecord(context.Background(), rec)
		return rec, nil, cause
	}

	identity, err := backupArtifactIdentity(rec.ID)
	if err != nil {
		return finishErr(err)
	}
	confPath := resolvedEnv.ConfPath(site.Name)
	manifest := &SiteBackupManifest{
		Version:   1,
		SiteID:    site.ID,
		ServerID:  site.ServerID,
		SiteName:  site.Name,
		Domains:   site.Domains,
		Type:      site.Type,
		WebRoot:   site.Config.Root,
		ConfPath:  confPath,
		CreatedAt: time.Now().Unix(),
		SSL: SiteSSLManifest{
			Enabled:   site.HTTPS(),
			Issuer:    site.CertIssuer,
			Domains:   site.CertDomains,
			NotAfter:  site.CertNotAfter,
			AutoRenew: site.CertAutoRenew,
		},
	}
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return finishErr(err)
	}

	stageDir := "/tmp/opshub-site-stage-" + identity
	archiveTmp := "/tmp/opshub-site-backup-" + identity + ".tar.gz"
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = remote.Remove(cleanupCtx, ctrl, stageDir, archiveTmp)
	}()

	if err := remote.MkdirAll(ctx, ctrl, stageDir); err != nil {
		return finishErr(fmt.Errorf("创建临时打包目录失败：%w", err))
	}
	if err := remote.WriteFile(ctx, ctrl, path.Join(stageDir, "manifest.json"), manifestJSON, 0o600); err != nil {
		return finishErr(fmt.Errorf("写入站点备份清单失败：%w", err))
	}

	// Copy active Nginx config + site web root + SSL metadata into staging directory, then tar.gz.
	packScript := `set -e
umask 077
if [ -f "$OPSHUB_CONF_PATH" ]; then
  cp -p "$OPSHUB_CONF_PATH" "$OPSHUB_STAGE/nginx.conf"
fi
if [ -n "$OPSHUB_WEB_ROOT" ] && [ -d "$OPSHUB_WEB_ROOT" ]; then
  mkdir -p "$OPSHUB_STAGE/webroot"
  cp -a "$OPSHUB_WEB_ROOT/." "$OPSHUB_STAGE/webroot/" 2>/dev/null || cp -r "$OPSHUB_WEB_ROOT/." "$OPSHUB_STAGE/webroot/"
fi
tar -czf "$OPSHUB_ARCHIVE" -C "$OPSHUB_STAGE" .
wc -c < "$OPSHUB_ARCHIVE"
`
	env := []string{
		"OPSHUB_STAGE=" + stageDir,
		"OPSHUB_ARCHIVE=" + archiveTmp,
		"OPSHUB_CONF_PATH=" + confPath,
		"OPSHUB_WEB_ROOT=" + site.Config.Root,
	}
	res, err := remote.Exec(ctx, ctrl, []string{"sh", "-c", packScript}, env, nil, 30*time.Minute)
	if err != nil {
		return finishErr(err)
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if msg == "" {
			msg = fmt.Sprintf("整站打包失败（退出码 %d）", res.ExitCode)
		}
		return finishErr(errors.New(msg))
	}
	size, err := backupDumpSize(res.Stdout)
	if err != nil {
		return finishErr(err)
	}

	serverSeg := site.ServerID
	if srv, err := m.store.GetServer(ctx, site.ServerID); err == nil {
		serverSeg = safeLabel.ReplaceAllString(srv.Name, "_") + "-" + srv.ID[:min(6, len(srv.ID))]
	}
	fileName := backupArtifactFilename(primaryDomain, "site", "tar.gz", identity, time.Now())
	key := path.Join(serverSeg, "site", fileName)

	var loc, digest string
	if s3t, ok := target.(*s3Target); ok {
		loc, digest, err = s3t.storeWithSHA256(ctx, ctrl, archiveTmp, key, size)
	} else {
		loc, err = target.Store(ctx, ctrl, archiveTmp, key, size)
		if err == nil {
			digest, err = computeRemoteFileSHA256(ctx, ctrl, loc)
		}
	}
	if err != nil {
		return finishErr(fmt.Errorf("存储整站备份或计算 SHA-256 失败：%w", err))
	}
	if !IsValidSHA256(digest) {
		return finishErr(errors.New("未能确认整站备份 SHA-256 校验和"))
	}

	rec.Location = loc
	rec.Size = size
	rec.SHA256 = digest
	rec.VerifyOutcome = "verified"
	rec.Status = "success"
	rec.FinishedAt = time.Now().Unix()
	if err := m.store.SaveRecord(ctx, rec); err != nil {
		return rec, manifest, err
	}
	return rec, manifest, nil
}

// RestoreSite verifies the backup archive's SHA-256 fail-closed (aborting immediately
// on any 1-byte tamper or missing checksum), extracts the archive, restores the site
// web root and Nginx config, runs `nginx -t` pre-check (rolling back the Nginx config
// on test failure), and reloads Nginx.
func (m *Manager) RestoreSite(ctx context.Context, site *store.Site, rec *store.BackupRecord) error {
	if site == nil || rec == nil {
		return errors.New("网站或备份记录不存在")
	}
	if rec.Kind != "site" {
		return errors.New("该备份记录不是整站备份")
	}
	if rec.Status != "success" {
		return errors.New("只能恢复成功的备份")
	}
	if rec.ServerID != site.ServerID {
		return errors.New("备份记录与目标网站服务器不匹配")
	}
	if rec.Source.SiteID > 0 && rec.Source.SiteID != site.ID {
		return errors.New("备份记录与目标网站不匹配")
	}
	// Fail closed: full-site restore ALWAYS requires a valid recorded SHA-256!
	expectedSHA := strings.TrimSpace(rec.EffectiveSHA256())
	if !IsValidSHA256(expectedSHA) {
		return fmt.Errorf("%w: 整站备份记录缺少有效的 SHA-256 校验和", ErrBackupDigestMismatch)
	}

	webEnv, err := m.store.GetWebEnv(ctx, site.ServerID)
	if err != nil {
		return web.ErrNoEnv
	}
	if err := validateRestoreWebEnv(webEnv); err != nil {
		return err
	}
	resolvedEnv := web.ResolveEnv(webEnv)

	ctrl, err := m.dialControl(ctx, site.ServerID)
	if err != nil {
		return err
	}
	st, err := m.store.GetStorage(ctx, rec.StorageID)
	if err != nil {
		return errors.New("备份存储不存在")
	}
	target, err := m.Target(st)
	if err != nil {
		return err
	}

	file, cleanup, err := target.Fetch(ctx, ctrl, rec.Location)
	if err != nil {
		return err
	}
	defer cleanup()

	// Hard QA red line: verify SHA-256 BEFORE unpacking or modifying anything on disk!
	if err := verifyRemoteFileSHA256(ctx, ctrl, file, expectedSHA); err != nil {
		return err
	}

	stageDir := "/tmp/opshub-site-restore-" + randSuffix()
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = remote.Remove(cleanupCtx, ctrl, stageDir)
	}()

	return restoreSiteFilesAndReload(ctx, ctrl, resolvedEnv, site, file, stageDir)
}

func validateRestoreWebEnv(e *store.WebEnv) error {
	if e == nil || (e.Mode != "native" && e.Mode != "docker") || !web.ValidNativePaths(e.Mode, e.NginxBin, e.NginxConfDir) || e.Mode == "docker" && !sitedomain.ValidNginxPath(e.BaseDir) {
		return errors.New("保存的 Nginx 环境路径无效，未开始恢复")
	}
	return nil
}

// The shell handles file copies only; the Nginx argv never enters shell text.
func restoreSiteFilesAndReload(ctx context.Context, ctrl agentv1.AgentControlServiceClient, resolvedEnv *web.Env, site *store.Site, file, stageDir string) error {
	if err := validateRestoreWebEnv(resolvedEnv.WebEnv); err != nil {
		return err
	}
	const restoreScript = `set -e
umask 077
gzip -t "$OPSHUB_FILE"
mkdir -p "$OPSHUB_STAGE"
tar -xzf "$OPSHUB_FILE" -C "$OPSHUB_STAGE"
# These receipts are owned by this restore, never trusted from archive contents.
rm -f "$OPSHUB_STAGE/.nginx-applied" "$OPSHUB_STAGE/prev.nginx.conf"
if [ -n "$OPSHUB_WEB_ROOT" ] && [ -d "$OPSHUB_STAGE/webroot" ]; then
  mkdir -p "$OPSHUB_WEB_ROOT"
  cp -a "$OPSHUB_STAGE/webroot/." "$OPSHUB_WEB_ROOT/" 2>/dev/null || cp -r "$OPSHUB_STAGE/webroot/." "$OPSHUB_WEB_ROOT/"
fi
if [ -f "$OPSHUB_STAGE/nginx.conf" ]; then
  if [ -f "$OPSHUB_CONF_PATH" ]; then
    cp -p "$OPSHUB_CONF_PATH" "$OPSHUB_STAGE/prev.nginx.conf"
  fi
  mkdir -p "$(dirname "$OPSHUB_CONF_PATH")"
  cp "$OPSHUB_STAGE/nginx.conf" "$OPSHUB_CONF_PATH"
  touch "$OPSHUB_STAGE/.nginx-applied"
fi
`
	env := []string{"OPSHUB_STAGE=" + stageDir, "OPSHUB_FILE=" + file, "OPSHUB_CONF_PATH=" + resolvedEnv.ConfPath(site.Name), "OPSHUB_WEB_ROOT=" + site.Config.Root}
	if err := runScript(ctx, ctrl, restoreScript, env); err != nil {
		return err
	}
	applied, err := remote.Exec(ctx, ctrl, []string{"test", "-f", path.Join(stageDir, ".nginx-applied")}, nil, nil, 15*time.Second)
	if err != nil {
		return fmt.Errorf("无法确认配置写入回执，未重载: %w", err)
	}
	if applied.ExitCode == 1 {
		return nil
	}
	if applied.ExitCode != 0 {
		return errors.New("配置写入回执检查失败，未重载")
	}
	checked, err := remote.Exec(ctx, ctrl, resolvedEnv.NginxCmd("-t"), nil, nil, 30*time.Second)
	if err != nil {
		return fmt.Errorf("Nginx 校验结果未知，未重载: %w", err)
	}
	if checked.ExitCode != 0 {
		const rollbackScript = `set -e
if [ -f "$OPSHUB_STAGE/prev.nginx.conf" ]; then
  cp -p "$OPSHUB_STAGE/prev.nginx.conf" "$OPSHUB_CONF_PATH"
else
  rm -f "$OPSHUB_CONF_PATH"
fi
`
		if err := runScript(ctx, ctrl, rollbackScript, env); err != nil {
			return fmt.Errorf("Nginx 校验失败，配置恢复未确认: %w", err)
		}
		return errors.New("nginx -t pre-check failed; rolled back config")
	}
	reloaded, err := remote.Exec(ctx, ctrl, resolvedEnv.NginxCmd("-s", "reload"), nil, nil, 30*time.Second)
	if err != nil {
		return fmt.Errorf("Nginx 重载结果未知: %w", err)
	}
	if reloaded.ExitCode != 0 {
		return fmt.Errorf("Nginx reload exited %d", reloaded.ExitCode)
	}
	return nil
}
