package store

// wave2bHostOpsMigration adds portable HostOps persistence tables aligned with
// docs/v1-proto-schema-rfc.md (firewall_rule_notes and file_trash_records).
const wave2bHostOpsMigration = `
CREATE TABLE IF NOT EXISTS firewall_rule_notes (
	id          TEXT PRIMARY KEY,
	org_id      TEXT NOT NULL DEFAULT 'default',
	server_id   TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
	backend     TEXT NOT NULL CHECK (backend IN ('ufw', 'firewalld', 'iptables')),
	rule_key    TEXT NOT NULL,
	comment     TEXT NOT NULL DEFAULT '',
	updated_at  BIGINT NOT NULL,
	UNIQUE (server_id, backend, rule_key)
);

CREATE TABLE IF NOT EXISTS file_trash_records (
	id              TEXT PRIMARY KEY,
	org_id          TEXT NOT NULL DEFAULT 'default',
	server_id       TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
	original_path   TEXT NOT NULL,
	trash_path      TEXT NOT NULL,
	is_dir          INTEGER NOT NULL DEFAULT 0 CHECK (is_dir IN (0, 1)),
	size_bytes      BIGINT NOT NULL DEFAULT 0,
	deleted_by      TEXT NOT NULL DEFAULT '',
	deleted_at      BIGINT NOT NULL,
	expires_at      BIGINT NOT NULL,
	restored_at     BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_file_trash_server ON file_trash_records (server_id, deleted_at);
CREATE INDEX IF NOT EXISTS idx_file_trash_expires ON file_trash_records (expires_at);
`
