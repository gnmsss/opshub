package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	platformdb "opshub/internal/platform/db"
)

// ErrSiteDomainConflict indicates a domain is already bound to another site on the same server.
var ErrSiteDomainConflict = errors.New("site domain already in use on this server")

const siteKeyEncPrefix = "enc:v1:"

const siteDomainsMigration = `CREATE TABLE site_domains (
	org_id     TEXT NOT NULL DEFAULT 'default',
	server_id  TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
	site_id    INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
	domain     TEXT NOT NULL,
	is_primary INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0, 1)),
	created_at BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (site_id, domain),
	UNIQUE (server_id, domain)
);
CREATE INDEX idx_site_domains_org_domain ON site_domains (org_id, domain);`

// SiteDomain is a normalized domain ownership row in site_domains.
type SiteDomain struct {
	OrgID     string `json:"org_id"`
	ServerID  string `json:"server_id"`
	SiteID    int64  `json:"site_id"`
	Domain    string `json:"domain"`
	IsPrimary bool   `json:"is_primary"`
	CreatedAt int64  `json:"created_at"`
}

// ---- settings ----

func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	return err
}

// ---- web environments ----

// WebEnv describes how websites are served on a server.
type WebEnv struct {
	NginxBin     string `json:"nginx_bin,omitempty"`
	NginxConfDir string `json:"nginx_conf_dir,omitempty"`
	ServerID     string `json:"server_id"`
	Mode         string `json:"mode"`     // "docker" (OpsHub-managed nginx container) | "native"
	BaseDir      string `json:"base_dir"` // docker mode: root of configs, certs, sites
	HTTPPort     int    `json:"http_port"`
	HTTPSPort    int    `json:"https_port"`
	NginxVersion string `json:"nginx_version"`
	CreatedAt    int64  `json:"created_at"`
}

func (s *Store) GetWebEnv(ctx context.Context, serverID string) (*WebEnv, error) {
	e := &WebEnv{}
	err := s.db.QueryRowContext(ctx, `SELECT server_id, mode, base_dir, http_port, https_port, nginx_version, created_at, nginx_bin, nginx_conf_dir
		FROM web_envs WHERE server_id = ?`, serverID).
		Scan(&e.ServerID, &e.Mode, &e.BaseDir, &e.HTTPPort, &e.HTTPSPort, &e.NginxVersion, &e.CreatedAt, &e.NginxBin, &e.NginxConfDir)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return e, err
}

func (s *Store) SaveWebEnv(ctx context.Context, e *WebEnv) error {
	if e.CreatedAt == 0 {
		e.CreatedAt = time.Now().Unix()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO web_envs (server_id, mode, base_dir, http_port, https_port, nginx_version, created_at, nginx_bin, nginx_conf_dir)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(server_id) DO UPDATE SET mode = excluded.mode, base_dir = excluded.base_dir,
			http_port = excluded.http_port, https_port = excluded.https_port, nginx_version = excluded.nginx_version,
			nginx_bin = excluded.nginx_bin, nginx_conf_dir = excluded.nginx_conf_dir`,
		e.ServerID, e.Mode, e.BaseDir, e.HTTPPort, e.HTTPSPort, e.NginxVersion, e.CreatedAt, e.NginxBin, e.NginxConfDir)
	return err
}

// ---- sites ----

// RateLimitConfig configures Nginx limit_req rate limiting for a site.
type RateLimitConfig struct {
	Enabled           bool `json:"enabled"`
	RequestsPerSecond int  `json:"requests_per_second"`
	Burst             int  `json:"burst"`
	NoDelay           bool `json:"nodelay,omitempty"`
}

// HotlinkConfig configures Nginx referer-based hotlink protection for a site.
type HotlinkConfig struct {
	Enabled           bool     `json:"enabled"`
	Extensions        []string `json:"extensions,omitempty"`
	AllowedReferers   []string `json:"allowed_referers,omitempty"`
	AllowEmptyReferer bool     `json:"allow_empty_referer"`
}

// SiteConfig holds type-specific settings; stored as JSON.
type SiteConfig struct {
	Root              string           `json:"root,omitempty"`     // static / php
	SPA               bool             `json:"spa,omitempty"`      // static: fall back to /index.html
	Upstream          string           `json:"upstream,omitempty"` // proxy / php / app
	PreserveHost      bool             `json:"preserve_host"`      // proxy: pass the client Host header
	RedirectURL       string           `json:"redirect_url,omitempty"`
	RedirectCode      int              `json:"redirect_code,omitempty"` // 301 | 302
	KeepPath          bool             `json:"keep_path,omitempty"`
	MaxBodyMB         int              `json:"max_body_mb"`
	Gzip              bool             `json:"gzip"`
	ForceHTTPS        bool             `json:"force_https"`
	HSTS              bool             `json:"hsts"`
	Extra             string           `json:"extra,omitempty"` // raw nginx directives inside server {}
	AppInstanceID     string           `json:"app_instance_id,omitempty"`
	RewritePreset     string           `json:"rewrite_preset,omitempty"`
	DefaultDocs       string           `json:"default_docs,omitempty"`
	RateLimit         *RateLimitConfig `json:"rate_limit,omitempty"`
	HotlinkProtection *HotlinkConfig   `json:"hotlink_protection,omitempty"`
}

type Site struct {
	ID       int64      `json:"id"`
	OrgID    string     `json:"org_id,omitempty"`
	ServerID string     `json:"server_id"`
	Name     string     `json:"name"` // file-safe identifier derived from the primary domain
	Domains  []string   `json:"domains"`
	Type     string     `json:"type"` // static | proxy | redirect | php | app
	Config   SiteConfig `json:"config"`

	AppInstanceID     string           `json:"app_instance_id,omitempty"`
	RewritePreset     string           `json:"rewrite_preset,omitempty"`
	RateLimit         *RateLimitConfig `json:"rate_limit,omitempty"`
	HotlinkProtection *HotlinkConfig   `json:"hotlink_protection,omitempty"`
	DefaultDocs       string           `json:"default_docs,omitempty"`

	CertIssuer          string   `json:"cert_issuer"` // "" (none) | letsencrypt | letsencrypt_dns01 | custom
	CertChallengeType   string   `json:"cert_challenge_type,omitempty"`
	CertDNSCredentialID string   `json:"cert_dns_credential_id,omitempty"`
	CertPEM             string   `json:"-"`
	KeyPEM              string   `json:"-"`
	CertDomains         []string `json:"cert_domains"`
	CertNotAfter        int64    `json:"cert_not_after"`
	CertAutoRenew       bool     `json:"cert_auto_renew"`
	CertError           string   `json:"cert_error"`

	CreatedAt int64 `json:"created_at"`
	UpdatedAt int64 `json:"updated_at"`
}

// HTTPS reports whether the site has a certificate installed.
func (s *Site) HTTPS() bool { return s.CertPEM != "" && s.KeyPEM != "" }

const siteCols = `id, org_id, server_id, name, domains, type, config, cert_issuer, cert_pem, key_pem, cert_domains,
	cert_not_after, cert_auto_renew, cert_error, created_at, updated_at,
	app_instance_id, rewrite_preset, rate_limit_json, hotlink_json, default_docs,
	cert_challenge_type, cert_dns_credential_id`

func (s *Store) encryptSiteKey(plain string) string {
	if plain == "" {
		return ""
	}
	box := s.SecretBox()
	if box == nil || strings.HasPrefix(plain, siteKeyEncPrefix) {
		return plain
	}
	return box.Encrypt(plain)
}

func (s *Store) decryptSiteKey(stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !strings.HasPrefix(stored, siteKeyEncPrefix) {
		// Backward-compatible read of legacy plaintext PEM rows.
		return stored, nil
	}
	box := s.SecretBox()
	if box == nil {
		return "", errors.New("site private key is encrypted but secret box is not configured")
	}
	return box.Decrypt(stored)
}

// MigratePlaintextSiteKeys transparently encrypts any legacy plaintext
// sites.key_pem rows in place when a secret.Box is configured.
func (s *Store) MigratePlaintextSiteKeys(ctx context.Context) (int, error) {
	box := s.SecretBox()
	if box == nil {
		return 0, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, key_pem FROM sites WHERE key_pem <> ''`)
	if err != nil {
		return 0, err
	}
	type pending struct {
		id  int64
		raw string
	}
	var toEncrypt []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.raw); err != nil {
			rows.Close()
			return 0, err
		}
		if !strings.HasPrefix(p.raw, siteKeyEncPrefix) {
			toEncrypt = append(toEncrypt, p)
		}
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(toEncrypt) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	migrated := 0
	for _, p := range toEncrypt {
		enc := box.Encrypt(p.raw)
		res, err := tx.ExecContext(ctx, `UPDATE sites SET key_pem = ? WHERE id = ? AND key_pem = ?`, enc, p.id, p.raw)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			migrated++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return migrated, nil
}

func normalizeSiteDomainList(domains []string) []string {
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

func (s *Store) backfillSiteDomains(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id, server_id, domains, created_at FROM sites`)
	if err != nil {
		return err
	}
	type item struct {
		id        int64
		serverID  string
		domains   []string
		createdAt int64
	}
	var items []item
	for rows.Next() {
		var it item
		var raw string
		if err := rows.Scan(&it.id, &it.serverID, &raw, &it.createdAt); err != nil {
			rows.Close()
			return err
		}
		_ = json.Unmarshal([]byte(raw), &it.domains)
		items = append(items, it)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil || len(items) == 0 {
		return rows.Err()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, it := range items {
		for idx, d := range normalizeSiteDomainList(it.domains) {
			primary := 0
			if idx == 0 {
				primary = 1
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO site_domains (org_id, server_id, site_id, domain, is_primary, created_at)
				VALUES ('default', ?, ?, ?, ?, ?)
				ON CONFLICT DO NOTHING`, it.serverID, it.id, d, primary, it.createdAt)
			if err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func syncSiteAdvancedFields(st *Site) {
	if st == nil {
		return
	}
	if st.AppInstanceID != "" && st.Config.AppInstanceID == "" {
		st.Config.AppInstanceID = st.AppInstanceID
	} else if st.Config.AppInstanceID != "" && st.AppInstanceID == "" {
		st.AppInstanceID = st.Config.AppInstanceID
	}
	if st.RewritePreset != "" && st.Config.RewritePreset == "" {
		st.Config.RewritePreset = st.RewritePreset
	} else if st.Config.RewritePreset != "" && st.RewritePreset == "" {
		st.RewritePreset = st.Config.RewritePreset
	}
	if st.DefaultDocs != "" && st.Config.DefaultDocs == "" {
		st.Config.DefaultDocs = st.DefaultDocs
	} else if st.Config.DefaultDocs != "" && st.DefaultDocs == "" {
		st.DefaultDocs = st.Config.DefaultDocs
	}
	if st.RateLimit != nil && st.Config.RateLimit == nil {
		st.Config.RateLimit = st.RateLimit
	} else if st.Config.RateLimit != nil && st.RateLimit == nil {
		st.RateLimit = st.Config.RateLimit
	}
	if st.HotlinkProtection != nil && st.Config.HotlinkProtection == nil {
		st.Config.HotlinkProtection = st.HotlinkProtection
	} else if st.Config.HotlinkProtection != nil && st.HotlinkProtection == nil {
		st.HotlinkProtection = st.Config.HotlinkProtection
	}
}

func (s *Store) scanSite(row interface{ Scan(...any) error }) (*Site, error) {
	st := &Site{}
	var domains, cfg, certDomains, rawKey string
	var rateLimitJSON, hotlinkJSON string
	var certAutoRenew int
	if err := row.Scan(&st.ID, &st.OrgID, &st.ServerID, &st.Name, &domains, &st.Type, &cfg, &st.CertIssuer, &st.CertPEM, &rawKey,
		&certDomains, &st.CertNotAfter, &certAutoRenew, &st.CertError, &st.CreatedAt, &st.UpdatedAt,
		&st.AppInstanceID, &st.RewritePreset, &rateLimitJSON, &hotlinkJSON, &st.DefaultDocs,
		&st.CertChallengeType, &st.CertDNSCredentialID); err != nil {
		return nil, err
	}
	if st.OrgID == "" {
		st.OrgID = "default"
	}
	st.CertAutoRenew = certAutoRenew != 0
	keyPEM, err := s.decryptSiteKey(rawKey)
	if err != nil {
		return nil, err
	}
	st.KeyPEM = keyPEM
	_ = json.Unmarshal([]byte(domains), &st.Domains)
	_ = json.Unmarshal([]byte(cfg), &st.Config)
	_ = json.Unmarshal([]byte(certDomains), &st.CertDomains)
	if strings.TrimSpace(rateLimitJSON) != "" {
		var rl RateLimitConfig
		if err := json.Unmarshal([]byte(rateLimitJSON), &rl); err == nil {
			st.RateLimit = &rl
		}
	}
	if strings.TrimSpace(hotlinkJSON) != "" {
		var hl HotlinkConfig
		if err := json.Unmarshal([]byte(hotlinkJSON), &hl); err == nil {
			st.HotlinkProtection = &hl
		}
	}
	syncSiteAdvancedFields(st)
	if st.CertDomains == nil {
		st.CertDomains = []string{}
	}
	return st, nil
}

func (s *Store) GetSite(ctx context.Context, id int64) (*Site, error) {
	st, err := s.scanSite(s.db.QueryRowContext(ctx, `SELECT `+siteCols+` FROM sites WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return st, err
}

// MatchesSiteConfigRevision verifies the exact bytes of a registered site's
// historical configuration, including the server, organization and disk name.
func (s *Store) MatchesSiteConfigRevision(ctx context.Context, site *Site, name, config string) (bool, error) {
	orgID := site.OrgID
	if orgID == "" {
		orgID = "default"
	}
	var found int
	err := s.db.QueryRowContext(ctx, `
		SELECT 1 FROM sites s JOIN site_config_revisions r ON r.site_id = s.id AND r.org_id = s.org_id
		WHERE s.id = ? AND s.org_id = ? AND s.server_id = ? AND s.name = ? AND r.config_text = ?
		LIMIT 1`, site.ID, orgID, site.ServerID, name, config).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// ListSites returns all sites, or only those of serverID if non-empty.
func (s *Store) ListSites(ctx context.Context, serverID string) ([]*Site, error) {
	q, args := `SELECT `+siteCols+` FROM sites ORDER BY server_id, name`, []any{}
	if serverID != "" {
		q, args = `SELECT `+siteCols+` FROM sites WHERE server_id = ? ORDER BY name`, []any{serverID}
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Site{}
	for rows.Next() {
		st, err := s.scanSite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// ListSiteDomains returns normalized site_domains rows for serverID (or all servers if empty).
func (s *Store) ListSiteDomains(ctx context.Context, serverID string) ([]SiteDomain, error) {
	q, args := `SELECT org_id, server_id, site_id, domain, is_primary, created_at FROM site_domains ORDER BY server_id, domain`, []any{}
	if serverID != "" {
		q, args = `SELECT org_id, server_id, site_id, domain, is_primary, created_at FROM site_domains WHERE server_id = ? ORDER BY domain`, []any{serverID}
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SiteDomain{}
	for rows.Next() {
		var d SiteDomain
		var primary int
		if err := rows.Scan(&d.OrgID, &d.ServerID, &d.SiteID, &d.Domain, &primary, &d.CreatedAt); err != nil {
			return nil, err
		}
		d.IsPrimary = primary != 0
		out = append(out, d)
	}
	return out, rows.Err()
}

func isUniqueConstraintError(err error) bool {
	return platformdb.IsUniqueViolation(err)
}

func (s *Store) SaveSite(ctx context.Context, st *Site) error {
	now := time.Now().Unix()
	syncSiteAdvancedFields(st)
	domains, _ := json.Marshal(st.Domains)
	cfg, _ := json.Marshal(st.Config)
	if st.CertDomains == nil {
		st.CertDomains = []string{}
	}
	certDomains, _ := json.Marshal(st.CertDomains)
	rateLimitJSON := ""
	if st.RateLimit != nil {
		if b, err := json.Marshal(st.RateLimit); err == nil {
			rateLimitJSON = string(b)
		}
	}
	hotlinkJSON := ""
	if st.HotlinkProtection != nil {
		if b, err := json.Marshal(st.HotlinkProtection); err == nil {
			hotlinkJSON = string(b)
		}
	}
	keyToStore := s.encryptSiteKey(st.KeyPEM)
	normDomains := normalizeSiteDomainList(st.Domains)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, d := range normDomains {
		var conflictSiteID int64
		err := tx.QueryRowContext(ctx,
			`SELECT site_id FROM site_domains WHERE server_id = ? AND domain = ? AND site_id <> ?`,
			st.ServerID, d, st.ID,
		).Scan(&conflictSiteID)
		if err == nil {
			return fmt.Errorf("%w: %s", ErrSiteDomainConflict, d)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}

	orgID := strings.TrimSpace(st.OrgID)
	if orgID == "" {
		var srvOrg string
		if qerr := tx.QueryRowContext(ctx, `SELECT org_id FROM servers WHERE id = ?`, st.ServerID).Scan(&srvOrg); qerr == nil && srvOrg != "" {
			orgID = srvOrg
		} else {
			orgID = "default"
		}
	}
	st.OrgID = orgID

	siteID := st.ID
	createdAt := st.CreatedAt
	if siteID == 0 {
		createdAt = now
		id, err := tx.InsertReturningID(ctx, `INSERT INTO sites (org_id, server_id, name, domains, type, config, cert_issuer, cert_pem, key_pem,
			cert_domains, cert_not_after, cert_auto_renew, cert_error, created_at, updated_at,
			app_instance_id, rewrite_preset, rate_limit_json, hotlink_json, default_docs,
			cert_challenge_type, cert_dns_credential_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, "id",
			orgID, st.ServerID, st.Name, string(domains), st.Type, string(cfg), st.CertIssuer, st.CertPEM, keyToStore,
			string(certDomains), st.CertNotAfter, boolToInt(st.CertAutoRenew), st.CertError, createdAt, now,
			st.AppInstanceID, st.RewritePreset, rateLimitJSON, hotlinkJSON, st.DefaultDocs,
			st.CertChallengeType, st.CertDNSCredentialID)
		if err != nil {
			if isUniqueConstraintError(err) {
				return fmt.Errorf("%w: %s", ErrSiteDomainConflict, st.Name)
			}
			return err
		}
		siteID = id
	} else {
		// Existing sites own their renewal preference separately. Applying a
		// site/certificate snapshot must not replay an older preference.
		_, err := tx.ExecContext(ctx, `UPDATE sites SET name = ?, domains = ?, type = ?, config = ?, cert_issuer = ?, cert_pem = ?,
			key_pem = ?, cert_domains = ?, cert_not_after = ?, cert_error = ?, updated_at = ?,
			app_instance_id = ?, rewrite_preset = ?, rate_limit_json = ?, hotlink_json = ?, default_docs = ?,
			cert_challenge_type = ?, cert_dns_credential_id = ? WHERE id = ?`,
			st.Name, string(domains), st.Type, string(cfg), st.CertIssuer, st.CertPEM, keyToStore, string(certDomains),
			st.CertNotAfter, st.CertError, now,
			st.AppInstanceID, st.RewritePreset, rateLimitJSON, hotlinkJSON, st.DefaultDocs,
			st.CertChallengeType, st.CertDNSCredentialID, siteID)
		if err != nil {
			if isUniqueConstraintError(err) {
				return fmt.Errorf("%w: %s", ErrSiteDomainConflict, st.Name)
			}
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM site_domains WHERE site_id = ?`, siteID); err != nil {
		return err
	}
	for idx, d := range normDomains {
		primary := 0
		if idx == 0 {
			primary = 1
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO site_domains (org_id, server_id, site_id, domain, is_primary, created_at)
			VALUES (?, ?, ?, ?, ?, ?)`, orgID, st.ServerID, siteID, d, primary, now); err != nil {
			if isUniqueConstraintError(err) {
				return fmt.Errorf("%w: %s", ErrSiteDomainConflict, d)
			}
			return err
		}
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	if st.ID == 0 {
		st.ID = siteID
		st.CreatedAt = createdAt
	}
	st.UpdatedAt = now
	return nil
}

// SetSiteCertAutoRenew changes only the existing site's renewal preference.
// Sending the same preference is successful without changing its timestamp.
func (s *Store) SetSiteCertAutoRenew(ctx context.Context, id int64, enabled bool) error {
	en := boolToInt(enabled)
	result, err := s.db.ExecContext(ctx, `UPDATE sites
		SET cert_auto_renew = ?, updated_at = CASE WHEN cert_auto_renew <> ? THEN ? ELSE updated_at END
		WHERE id = ?`, en, en, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if n != 1 {
		return errors.New("unexpected number of site renewal settings updated")
	}
	return nil
}

func (s *Store) DeleteSite(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM site_domains WHERE site_id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sites WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}
