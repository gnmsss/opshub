package store

import "opshub/internal/platform/ha"

// wave4aHATablesMigration adds portable HA distributed leader leases, replica
// heartbeats, agent routing ownership (reused from ha.SchemaDDL as single source
// of truth), shared lockout JTI replay protection, multi-mountpoint disk metrics,
// and multi-org org_id columns + indexes on legacy tables.
var wave4aHATablesMigration = ha.SchemaDDL + `
CREATE TABLE IF NOT EXISTS lockout_token_jtis (
	jti        TEXT PRIMARY KEY,
	expires_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_lockout_token_jtis_exp ON lockout_token_jtis (expires_at);

CREATE TABLE IF NOT EXISTS disk_metrics_1m (
	org_id           TEXT NOT NULL DEFAULT 'default',
	server_id        TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
	ts               BIGINT NOT NULL,
	mount_point      TEXT NOT NULL,
	device           TEXT NOT NULL DEFAULT '',
	fs_type          TEXT NOT NULL DEFAULT '',
	used_bytes       BIGINT NOT NULL DEFAULT 0,
	total_bytes      BIGINT NOT NULL DEFAULT 0,
	inodes_used      BIGINT NOT NULL DEFAULT 0,
	inodes_total     BIGINT NOT NULL DEFAULT 0,
	read_bytes_rate  DOUBLE PRECISION NOT NULL DEFAULT 0,
	write_bytes_rate DOUBLE PRECISION NOT NULL DEFAULT 0,
	PRIMARY KEY (server_id, mount_point, ts)
);
CREATE INDEX IF NOT EXISTS idx_disk_metrics_1m_org_ts ON disk_metrics_1m (org_id, server_id, ts);
CREATE INDEX IF NOT EXISTS idx_disk_metrics_1m_ts ON disk_metrics_1m (ts);

ALTER TABLE servers ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_servers_org ON servers (org_id, created_at);

ALTER TABLE sites ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_sites_org ON sites (org_id, server_id);

ALTER TABLE web_envs ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_web_envs_org ON web_envs (org_id);

ALTER TABLE db_instances ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_db_instances_org ON db_instances (org_id, server_id);

ALTER TABLE backup_storages ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_backup_storages_org ON backup_storages (org_id);

ALTER TABLE backup_jobs ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_backup_jobs_org ON backup_jobs (org_id, server_id);

ALTER TABLE backup_records ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_backup_records_org ON backup_records (org_id, started_at);

ALTER TABLE notification_channels ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_notification_channels_org ON notification_channels (org_id);

ALTER TABLE ssh_connections ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_ssh_connections_org ON ssh_connections (org_id);

ALTER TABLE metrics ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_metrics_org_ts ON metrics (org_id, ts);
`
