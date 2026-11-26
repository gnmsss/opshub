package store

// wave2aRuntimeSiteMigration creates portable tables and columns for Wave 2A:
// multi-language runtime hosting (runtime_installations, app_instances),
// DNS-01 provider credentials (dns_credentials), site Nginx config revisions
// (site_config_revisions), and extended sites columns.
const wave2aRuntimeSiteMigration = `
CREATE TABLE IF NOT EXISTS runtime_installations (
	id           TEXT PRIMARY KEY,
	org_id       TEXT NOT NULL DEFAULT 'default',
	server_id    TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
	language     TEXT NOT NULL CHECK (language IN ('php', 'node', 'python', 'java')),
	version      TEXT NOT NULL,
	mode         TEXT NOT NULL CHECK (mode IN ('docker', 'native')),
	install_path TEXT NOT NULL DEFAULT '',
	status       TEXT NOT NULL DEFAULT 'installed' CHECK (status IN ('installing', 'installed', 'failed', 'removing')),
	meta_json    TEXT NOT NULL DEFAULT '{}',
	created_at   BIGINT NOT NULL,
	updated_at   BIGINT NOT NULL,
	UNIQUE (server_id, language, version, mode)
);
CREATE INDEX IF NOT EXISTS idx_runtime_installs_org_server ON runtime_installations (org_id, server_id);

CREATE TABLE IF NOT EXISTS app_instances (
	id                  TEXT PRIMARY KEY,
	org_id              TEXT NOT NULL DEFAULT 'default',
	server_id           TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
	name                TEXT NOT NULL,
	language            TEXT NOT NULL CHECK (language IN ('php', 'node', 'python', 'java')),
	runtime_version     TEXT NOT NULL,
	mode                TEXT NOT NULL CHECK (mode IN ('docker', 'native')),
	root_dir            TEXT NOT NULL,
	start_argv_json     TEXT NOT NULL DEFAULT '[]',
	port                INTEGER NOT NULL DEFAULT 0,
	env_enc             TEXT NOT NULL DEFAULT '',
	run_as_user         TEXT NOT NULL DEFAULT '',
	auto_restart        INTEGER NOT NULL DEFAULT 1 CHECK (auto_restart IN (0, 1)),
	status              TEXT NOT NULL DEFAULT 'stopped' CHECK (status IN ('running', 'stopped', 'starting', 'error')),
	pid_or_container_id TEXT NOT NULL DEFAULT '',
	revision            INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
	key_version         INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
	created_at          BIGINT NOT NULL,
	updated_at          BIGINT NOT NULL,
	UNIQUE (server_id, name)
);
CREATE INDEX IF NOT EXISTS idx_app_instances_org_server ON app_instances (org_id, server_id);

CREATE TABLE IF NOT EXISTS dns_credentials (
	id              TEXT PRIMARY KEY,
	org_id          TEXT NOT NULL DEFAULT 'default',
	name            TEXT NOT NULL,
	provider        TEXT NOT NULL CHECK (provider IN ('aliyun', 'dnspod', 'cloudflare')),
	credentials_enc TEXT NOT NULL,
	revision        INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
	key_version     INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
	created_at      BIGINT NOT NULL,
	updated_at      BIGINT NOT NULL,
	UNIQUE (org_id, name)
);
CREATE INDEX IF NOT EXISTS idx_dns_credentials_org ON dns_credentials (org_id, provider);

CREATE TABLE IF NOT EXISTS site_config_revisions (
	id          TEXT PRIMARY KEY,
	org_id      TEXT NOT NULL DEFAULT 'default',
	site_id     INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
	config_text TEXT NOT NULL,
	comment     TEXT NOT NULL DEFAULT '',
	actor       TEXT NOT NULL DEFAULT '',
	created_at  BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_site_config_revisions_site ON site_config_revisions (org_id, site_id, created_at);

ALTER TABLE sites ADD COLUMN app_instance_id TEXT NOT NULL DEFAULT '';
ALTER TABLE sites ADD COLUMN rewrite_preset TEXT NOT NULL DEFAULT '';
ALTER TABLE sites ADD COLUMN rate_limit_json TEXT NOT NULL DEFAULT '';
ALTER TABLE sites ADD COLUMN hotlink_json TEXT NOT NULL DEFAULT '';
ALTER TABLE sites ADD COLUMN default_docs TEXT NOT NULL DEFAULT '';
ALTER TABLE sites ADD COLUMN cert_challenge_type TEXT NOT NULL DEFAULT '';
ALTER TABLE sites ADD COLUMN cert_dns_credential_id TEXT NOT NULL DEFAULT '';
`
