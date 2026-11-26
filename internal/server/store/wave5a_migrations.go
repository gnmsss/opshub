package store

// wave5aCEWorkloadsMigration adds portable CE 1.1 workload tables for private
// Docker registries, the installed app store ledger, and MongoDB auth_source
// support on db_instances.
const wave5aCEWorkloadsMigration = `
CREATE TABLE IF NOT EXISTS docker_registries (
	id           TEXT PRIMARY KEY,
	org_id       TEXT NOT NULL DEFAULT 'default',
	name         TEXT NOT NULL,
	server_url   TEXT NOT NULL,
	username     TEXT NOT NULL DEFAULT '',
	password_enc TEXT NOT NULL DEFAULT '',
	email        TEXT NOT NULL DEFAULT '',
	is_default   INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
	revision     INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
	key_version  INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
	created_at   BIGINT NOT NULL,
	updated_at   BIGINT NOT NULL,
	UNIQUE (org_id, server_url)
);
CREATE INDEX IF NOT EXISTS idx_docker_registries_org ON docker_registries (org_id, name);

CREATE TABLE IF NOT EXISTS installed_apps (
	id              TEXT PRIMARY KEY,
	org_id          TEXT NOT NULL DEFAULT 'default',
	server_id       TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
	app_key         TEXT NOT NULL,
	name            TEXT NOT NULL,
	version         TEXT NOT NULL DEFAULT 'latest',
	compose_project TEXT NOT NULL,
	work_dir        TEXT NOT NULL,
	params_enc      TEXT NOT NULL DEFAULT '',
	status          TEXT NOT NULL DEFAULT 'running',
	revision        INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
	key_version     INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
	created_at      BIGINT NOT NULL,
	updated_at      BIGINT NOT NULL,
	UNIQUE (server_id, compose_project)
);
CREATE INDEX IF NOT EXISTS idx_installed_apps_org_server ON installed_apps (org_id, server_id);
CREATE INDEX IF NOT EXISTS idx_installed_apps_org_key ON installed_apps (org_id, app_key);

ALTER TABLE db_instances ADD COLUMN auth_source TEXT NOT NULL DEFAULT '';
`
