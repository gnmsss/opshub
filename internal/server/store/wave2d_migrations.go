package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// wave2dAlertingMigration adds portable Wave 2D alerting tables, built-in
// recommended alert rules (idempotent), and per-channel UI test delivery status.
const wave2dAlertingMigration = `
CREATE TABLE IF NOT EXISTS alert_rules (
	id                 TEXT PRIMARY KEY,
	org_id             TEXT NOT NULL DEFAULT 'default',
	name               TEXT NOT NULL,
	metric_type        TEXT NOT NULL CHECK (metric_type IN (
		'cpu', 'memory', 'disk', 'load',
		'host_offline', 'container_exit', 'backup_failed', 'ssl_expiring'
	)),
	operator           TEXT NOT NULL DEFAULT 'gte' CHECK (operator IN ('gt', 'gte', 'lt', 'lte', 'eq')),
	threshold          DOUBLE PRECISION NOT NULL DEFAULT 0,
	duration_seconds   INTEGER NOT NULL DEFAULT 0,
	silence_seconds    INTEGER NOT NULL DEFAULT 900,
	severity           TEXT NOT NULL DEFAULT 'warning' CHECK (severity IN ('critical', 'warning', 'info')),
	notify_on_recovery INTEGER NOT NULL DEFAULT 1 CHECK (notify_on_recovery IN (0, 1)),
	channel_ids_json   TEXT NOT NULL DEFAULT '[]',
	scope_json         TEXT NOT NULL DEFAULT '{}',
	enabled            INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
	builtin            INTEGER NOT NULL DEFAULT 0 CHECK (builtin IN (0, 1)),
	created_at         BIGINT NOT NULL DEFAULT 0,
	updated_at         BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alert_rules_org_enabled ON alert_rules (org_id, enabled);

CREATE TABLE IF NOT EXISTS alert_events (
	id               TEXT PRIMARY KEY,
	org_id           TEXT NOT NULL DEFAULT 'default',
	rule_id          TEXT NOT NULL DEFAULT '',
	rule_name        TEXT NOT NULL DEFAULT '',
	server_id        TEXT NOT NULL DEFAULT '',
	server_name      TEXT NOT NULL DEFAULT '',
	target_ref       TEXT NOT NULL DEFAULT '',
	severity         TEXT NOT NULL DEFAULT 'warning' CHECK (severity IN ('critical', 'warning', 'info')),
	state            TEXT NOT NULL DEFAULT 'firing' CHECK (state IN ('firing', 'resolved')),
	current_value    DOUBLE PRECISION NOT NULL DEFAULT 0,
	threshold_value  DOUBLE PRECISION NOT NULL DEFAULT 0,
	message          TEXT NOT NULL DEFAULT '',
	fired_at         BIGINT NOT NULL DEFAULT 0,
	resolved_at      BIGINT NOT NULL DEFAULT 0,
	last_notified_at BIGINT NOT NULL DEFAULT 0,
	delivery_status  TEXT NOT NULL DEFAULT 'no_channel' CHECK (delivery_status IN ('sent', 'failed', 'no_channel')),
	delivery_error   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_alert_events_server_state ON alert_events (server_id, state, fired_at);
CREATE INDEX IF NOT EXISTS idx_alert_events_org_state ON alert_events (org_id, state, fired_at);
CREATE INDEX IF NOT EXISTS idx_alert_events_rule_target ON alert_events (rule_id, server_id, target_ref, state);

CREATE TABLE IF NOT EXISTS notification_channel_test_status (
	channel_id       TEXT PRIMARY KEY REFERENCES notification_channels(id) ON DELETE CASCADE,
	last_test_at     BIGINT NOT NULL DEFAULT 0,
	last_test_status TEXT NOT NULL DEFAULT '' CHECK (last_test_status IN ('', 'ok', 'failed')),
	last_test_error  TEXT NOT NULL DEFAULT ''
);

INSERT INTO alert_rules (
	id, org_id, name, metric_type, operator, threshold,
	duration_seconds, silence_seconds, severity, notify_on_recovery,
	channel_ids_json, scope_json, enabled, builtin, created_at, updated_at
) VALUES
	('builtin_cpu_high', 'default', 'CPU 持续高负载', 'cpu', 'gte', 85, 180, 900, 'warning', 1, '[]', '{}', 1, 1, 0, 0),
	('builtin_memory_high', 'default', '内存使用率告警', 'memory', 'gte', 85, 180, 900, 'warning', 1, '[]', '{}', 1, 1, 0, 0),
	('builtin_disk_high', 'default', '根磁盘空间不足', 'disk', 'gte', 85, 60, 900, 'critical', 1, '[]', '{}', 1, 1, 0, 0),
	('builtin_host_offline', 'default', '主机离线告警', 'host_offline', 'gte', 1, 60, 900, 'critical', 1, '[]', '{}', 1, 1, 0, 0),
	('builtin_ssl_expiring_14d', 'default', 'SSL 证书 14 天临期', 'ssl_expiring', 'lte', 14, 0, 86400, 'warning', 1, '[]', '{}', 1, 1, 0, 0),
	('builtin_ssl_expiring_7d', 'default', 'SSL 证书 7 天临期', 'ssl_expiring', 'lte', 7, 0, 43200, 'critical', 1, '[]', '{}', 1, 1, 0, 0),
	('builtin_backup_failed', 'default', '备份任务失败', 'backup_failed', 'gte', 1, 0, 900, 'critical', 0, '[]', '{}', 1, 1, 0, 0),
	('builtin_container_exit', 'default', '容器异常退出', 'container_exit', 'gte', 1, 0, 900, 'warning', 0, '[]', '{}', 1, 1, 0, 0)
ON CONFLICT (id) DO NOTHING;
`

const generalSettingsKey = "system.general"

// GeneralSettings represents unified panel general settings stored in system_settings.
type GeneralSettings struct {
	PanelName            string `json:"panel_name"`
	Timezone             string `json:"timezone"`
	Language             string `json:"language"`
	DefaultTheme         string `json:"default_theme"`
	MetricsRetentionDays int    `json:"metrics_retention_days"`
	AuditRetentionDays   int    `json:"audit_retention_days"`
	CheckUpdatesEnabled  bool   `json:"check_updates_enabled"`
	Revision             int64  `json:"revision"`
	UpdatedAt            int64  `json:"updated_at"`
}

// DefaultGeneralSettings returns the out-of-the-box system settings defaults.
func DefaultGeneralSettings() GeneralSettings {
	return GeneralSettings{
		PanelName:            "OpsHub",
		Timezone:             "UTC",
		Language:             "zh-CN",
		DefaultTheme:         "dark",
		MetricsRetentionDays: 30,
		AuditRetentionDays:   90,
		CheckUpdatesEnabled:  true,
	}
}

type persistedGeneralSettings struct {
	PanelName            string `json:"panel_name"`
	Timezone             string `json:"timezone"`
	Language             string `json:"language"`
	DefaultTheme         string `json:"default_theme"`
	MetricsRetentionDays int    `json:"metrics_retention_days"`
	AuditRetentionDays   int    `json:"audit_retention_days"`
	CheckUpdatesEnabled  bool   `json:"check_updates_enabled"`
}

// GetGeneralSettings loads unified general settings for orgID from system_settings,
// falling back to DefaultGeneralSettings when not yet persisted.
func (s *Store) GetGeneralSettings(ctx context.Context, orgID string) (*GeneralSettings, error) {
	if orgID == "" {
		orgID = "default"
	}
	def := DefaultGeneralSettings()
	var raw string
	var rev int64
	var updatedAt int64
	err := s.db.QueryRowContext(ctx,
		`SELECT value, revision, updated_at FROM system_settings WHERE org_id = ? AND key = ?`,
		orgID, generalSettingsKey,
	).Scan(&raw, &rev, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return &def, nil
	}
	if err != nil {
		return nil, err
	}
	var p persistedGeneralSettings
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return nil, fmt.Errorf("decode general settings: %w", err)
	}
	out := GeneralSettings{
		PanelName:            p.PanelName,
		Timezone:             p.Timezone,
		Language:             p.Language,
		DefaultTheme:         p.DefaultTheme,
		MetricsRetentionDays: p.MetricsRetentionDays,
		AuditRetentionDays:   p.AuditRetentionDays,
		CheckUpdatesEnabled:  p.CheckUpdatesEnabled,
		Revision:             rev,
		UpdatedAt:            updatedAt,
	}
	if out.PanelName == "" {
		out.PanelName = def.PanelName
	}
	if out.Timezone == "" {
		out.Timezone = def.Timezone
	}
	if out.Language == "" {
		out.Language = def.Language
	}
	if out.DefaultTheme == "" {
		out.DefaultTheme = def.DefaultTheme
	}
	if out.MetricsRetentionDays <= 0 {
		out.MetricsRetentionDays = def.MetricsRetentionDays
	}
	if out.AuditRetentionDays <= 0 {
		out.AuditRetentionDays = def.AuditRetentionDays
	}
	return &out, nil
}

// SaveGeneralSettings atomically persists general settings into system_settings.
func (s *Store) SaveGeneralSettings(ctx context.Context, orgID string, settings GeneralSettings) (*GeneralSettings, error) {
	if orgID == "" {
		orgID = "default"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var prevRev int64
	err = tx.QueryRowContext(ctx,
		`SELECT revision FROM system_settings WHERE org_id = ? AND key = ?`,
		orgID, generalSettingsKey,
	).Scan(&prevRev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	nextRev := prevRev + 1
	if nextRev < 1 {
		nextRev = 1
	}

	payload, err := json.Marshal(persistedGeneralSettings{
		PanelName:            settings.PanelName,
		Timezone:             settings.Timezone,
		Language:             settings.Language,
		DefaultTheme:         settings.DefaultTheme,
		MetricsRetentionDays: settings.MetricsRetentionDays,
		AuditRetentionDays:   settings.AuditRetentionDays,
		CheckUpdatesEnabled:  settings.CheckUpdatesEnabled,
	})
	if err != nil {
		return nil, err
	}

	now := time.Now().Unix()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO system_settings (org_id, key, value, is_secret, revision, key_version, updated_at)
		VALUES (?, ?, ?, 0, ?, 1, ?)
		ON CONFLICT (org_id, key) DO UPDATE SET
			value = EXCLUDED.value,
			is_secret = EXCLUDED.is_secret,
			revision = EXCLUDED.revision,
			key_version = EXCLUDED.key_version,
			updated_at = EXCLUDED.updated_at`,
		orgID, generalSettingsKey, string(payload), nextRev, now,
	); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	saved := settings
	saved.Revision = nextRev
	saved.UpdatedAt = now
	return &saved, nil
}

// RecordNotificationChannelTestStatus persists the latest UI 1-click test result
// for a saved notification channel without altering the channel's optimistic revision.
func (s *Store) RecordNotificationChannelTestStatus(ctx context.Context, channelID string, at int64, status, errMsg string) error {
	if status != "ok" && status != "failed" {
		return fmt.Errorf("invalid channel test status %q", status)
	}
	if len(errMsg) > 512 {
		errMsg = errMsg[:512]
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO notification_channel_test_status (channel_id, last_test_at, last_test_status, last_test_error)
		VALUES (?, ?, ?, ?)
		ON CONFLICT (channel_id) DO UPDATE SET
			last_test_at = EXCLUDED.last_test_at,
			last_test_status = EXCLUDED.last_test_status,
			last_test_error = EXCLUDED.last_test_error`,
		channelID, at, status, errMsg,
	)
	return err
}
