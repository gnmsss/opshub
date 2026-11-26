package store

// wave2cAutomationAndContainerMigration adds portable Wave 2C schema tables
// and columns aligned with docs/v1-proto-schema-rfc.md for Host Cron,
// Backup SHA-256/custom-cron extensions, and Docker Compose online editing.
const wave2cAutomationAndContainerMigration = `
CREATE TABLE IF NOT EXISTS cron_jobs (
	id              TEXT PRIMARY KEY,
	org_id          TEXT NOT NULL DEFAULT 'default',
	server_id       TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
	name            TEXT NOT NULL,
	task_type       TEXT NOT NULL CHECK (task_type IN ('shell', 'url', 'log_rotate', 'backup_trigger')),
	cron_expr       TEXT NOT NULL,
	timezone        TEXT NOT NULL DEFAULT 'UTC',
	payload_json    TEXT NOT NULL DEFAULT '{}',
	enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
	timeout_seconds INTEGER NOT NULL DEFAULT 300,
	last_run_at     BIGINT NOT NULL DEFAULT 0,
	last_status     TEXT NOT NULL DEFAULT '',
	next_run_at     BIGINT NOT NULL DEFAULT 0,
	created_at      BIGINT NOT NULL,
	updated_at      BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cron_jobs_due ON cron_jobs (enabled, next_run_at);
CREATE INDEX IF NOT EXISTS idx_cron_jobs_org_server ON cron_jobs (org_id, server_id);

CREATE TABLE IF NOT EXISTS cron_executions (
	id          TEXT PRIMARY KEY,
	org_id      TEXT NOT NULL DEFAULT 'default',
	job_id      TEXT NOT NULL REFERENCES cron_jobs(id) ON DELETE CASCADE,
	server_id   TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
	"trigger"   TEXT NOT NULL CHECK ("trigger" IN ('schedule', 'manual')),
	started_at  BIGINT NOT NULL,
	finished_at BIGINT NOT NULL DEFAULT 0,
	duration_ms BIGINT NOT NULL DEFAULT 0,
	exit_code   INTEGER NOT NULL DEFAULT 0,
	status      TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed')),
	output_text TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_cron_exec_job ON cron_executions (job_id, started_at);
CREATE INDEX IF NOT EXISTS idx_cron_exec_org_server ON cron_executions (org_id, server_id, started_at);

CREATE TABLE IF NOT EXISTS compose_projects (
	id           TEXT PRIMARY KEY,
	org_id       TEXT NOT NULL DEFAULT 'default',
	server_id    TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
	name         TEXT NOT NULL,
	work_dir     TEXT NOT NULL,
	compose_file TEXT NOT NULL DEFAULT 'docker-compose.yml',
	env_enc      TEXT NOT NULL DEFAULT '',
	revision     INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
	key_version  INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
	created_at   BIGINT NOT NULL,
	updated_at   BIGINT NOT NULL,
	UNIQUE (server_id, name)
);
CREATE INDEX IF NOT EXISTS idx_compose_projects_org_server ON compose_projects (org_id, server_id);

ALTER TABLE backup_jobs ADD COLUMN cron_expr TEXT NOT NULL DEFAULT '';
ALTER TABLE backup_records ADD COLUMN sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE backup_records ADD COLUMN verify_outcome TEXT NOT NULL DEFAULT '';
`
