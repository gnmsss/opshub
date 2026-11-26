package store

import (
	"context"
	"database/sql"
	"strings"
)

// wave1aIdentityAndAuditMigration adds portable Wave 1A schema tables and
// columns aligned with docs/v1-proto-schema-rfc.md without breaking existing
// users, sessions, settings, or audit_entries queries.
const wave1aIdentityAndAuditMigration = `
CREATE TABLE IF NOT EXISTS organizations (
	id          TEXT PRIMARY KEY,
	slug        TEXT NOT NULL UNIQUE,
	name        TEXT NOT NULL,
	created_at  BIGINT NOT NULL,
	updated_at  BIGINT NOT NULL
);
INSERT INTO organizations (id, slug, name, created_at, updated_at)
	VALUES ('default', 'default', 'Default Organization', 0, 0)
	ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS server_groups (
	id          TEXT PRIMARY KEY,
	org_id      TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
	name        TEXT NOT NULL,
	color       TEXT NOT NULL DEFAULT '#6366f1',
	description TEXT NOT NULL DEFAULT '',
	sort_order  INTEGER NOT NULL DEFAULT 0,
	created_at  BIGINT NOT NULL,
	updated_at  BIGINT NOT NULL,
	UNIQUE (org_id, name)
);

ALTER TABLE users ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'owner' CHECK (role IN ('owner', 'admin', 'operator', 'viewer'));
ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'locked'));
ALTER TABLE users ADD COLUMN is_admin_seat INTEGER NOT NULL DEFAULT 1 CHECK (is_admin_seat IN (0, 1));
ALTER TABLE users ADD COLUMN mfa_enabled INTEGER NOT NULL DEFAULT 0 CHECK (mfa_enabled IN (0, 1));
ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN last_login_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN last_login_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN updated_at BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_users_org_seat ON users (org_id, status, is_admin_seat);

ALTER TABLE sessions ADD COLUMN id TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE sessions ADD COLUMN client_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN user_agent TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN mfa_verified INTEGER NOT NULL DEFAULT 0 CHECK (mfa_verified IN (0, 1));
ALTER TABLE sessions ADD COLUMN last_active_at BIGINT NOT NULL DEFAULT 0;
UPDATE sessions SET id = substr(token_hash, 1, 24), last_active_at = created_at WHERE id = '';
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id, expires_at);

CREATE TABLE IF NOT EXISTS user_mfa_secrets (
	user_id        INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
	org_id         TEXT NOT NULL DEFAULT 'default',
	method         TEXT NOT NULL DEFAULT 'totp' CHECK (method IN ('totp')),
	secret_enc     TEXT NOT NULL,
	revision       INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
	key_version    INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
	last_used_step BIGINT NOT NULL DEFAULT -1,
	verified_at    BIGINT NOT NULL DEFAULT 0,
	created_at     BIGINT NOT NULL,
	updated_at     BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_mfa_recovery_codes (
	id          TEXT PRIMARY KEY,
	org_id      TEXT NOT NULL DEFAULT 'default',
	user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	code_hash   TEXT NOT NULL,
	used_at     BIGINT NOT NULL DEFAULT 0,
	created_at  BIGINT NOT NULL,
	UNIQUE (user_id, code_hash)
);
CREATE INDEX IF NOT EXISTS idx_mfa_recovery_org_user ON user_mfa_recovery_codes (org_id, user_id);

CREATE TABLE IF NOT EXISTS roles (
	id               TEXT PRIMARY KEY,
	org_id           TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
	name             TEXT NOT NULL,
	description      TEXT NOT NULL DEFAULT '',
	permissions_json TEXT NOT NULL DEFAULT '[]',
	is_system        INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1)),
	created_at       BIGINT NOT NULL,
	updated_at       BIGINT NOT NULL,
	UNIQUE (org_id, name)
);
INSERT INTO roles (id, org_id, name, description, permissions_json, is_system, created_at, updated_at) VALUES
	('role_owner', 'default', 'owner', 'Organization owner with full permissions', '["*"]', 1, 0, 0),
	('role_admin', 'default', 'admin', 'Administrator managing users, security, and infrastructure', '["users:*","security:*","audit:read","audit:export","hosts:*","sites:*","docker:*","databases:*","backups:*","cron:*","alerts:*","settings:read","settings:write","auth:self"]', 1, 0, 0),
	('role_operator', 'default', 'operator', 'Operator managing hosts and workloads', '["hosts:*","sites:*","docker:*","databases:*","backups:*","cron:*","alerts:*","audit:read","auth:self"]', 1, 0, 0),
	('role_viewer', 'default', 'viewer', 'Read-only observer', '["hosts:read","sites:read","docker:read","databases:read","backups:read","cron:read","alerts:read","audit:read","auth:self"]', 1, 0, 0)
	ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS user_role_bindings (
	id          TEXT PRIMARY KEY,
	org_id      TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
	user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	role_id     TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
	group_id    TEXT REFERENCES server_groups(id) ON DELETE CASCADE,
	created_at  BIGINT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_user_role_bindings_org
	ON user_role_bindings (org_id, user_id, role_id)
	WHERE group_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_user_role_bindings_group
	ON user_role_bindings (org_id, user_id, role_id, group_id)
	WHERE group_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS system_settings (
	org_id      TEXT NOT NULL DEFAULT 'default',
	key         TEXT NOT NULL,
	value       TEXT NOT NULL,
	is_secret   INTEGER NOT NULL DEFAULT 0 CHECK (is_secret IN (0, 1)),
	revision    INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
	key_version INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
	updated_at  BIGINT NOT NULL,
	PRIMARY KEY (org_id, key)
);

ALTER TABLE audit_entries ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE audit_entries ADD COLUMN module TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN client_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN request_id TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}';
CREATE INDEX IF NOT EXISTS idx_audit_org_created ON audit_entries (org_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_org_module_id ON audit_entries (org_id, module, id);
CREATE INDEX IF NOT EXISTS idx_audit_org_actor_action ON audit_entries (org_id, actor_id, action, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_org_outcome ON audit_entries (org_id, outcome, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_request_id ON audit_entries (request_id);
`

// DB exposes the underlying *sql.DB for DDD module infra repositories wrapped
// via internal/platform/db.
func (s *Store) DB() *sql.DB {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.SQL()
}

// CountActiveAdminSeats returns the number of active users consuming an admin seat.
func (s *Store) CountActiveAdminSeats(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE status = 'active' AND is_admin_seat = 1`).Scan(&n)
	return n, err
}

// AuditMeta carries optional structured audit context into StartAuditEntry
// without altering the legacy auditSink method signature.
type AuditMeta struct {
	OrgID        string
	Module       string
	ClientIP     string
	RequestID    string
	MetadataJSON string
}

type auditMetaCtxKey struct{}

// WithAuditMeta attaches AuditMeta to ctx.
func WithAuditMeta(ctx context.Context, meta AuditMeta) context.Context {
	return context.WithValue(ctx, auditMetaCtxKey{}, meta)
}

// AuditMetaFromContext extracts AuditMeta from ctx if present.
func AuditMetaFromContext(ctx context.Context) AuditMeta {
	if ctx == nil {
		return AuditMeta{}
	}
	meta, _ := ctx.Value(auditMetaCtxKey{}).(AuditMeta)
	return meta
}

func deriveAuditModule(action string) string {
	switch {
	case strings.Contains(action, "/api/auth/"), strings.Contains(action, "/api/users"):
		return "identity"
	case strings.Contains(action, "/api/system/"):
		return "system"
	case strings.Contains(action, "/api/audit"):
		return "audit"
	case strings.Contains(action, "/api/servers"), strings.Contains(action, "/api/ssh-servers"), strings.Contains(action, "/api/enroll-tokens"):
		return "node"
	case strings.Contains(action, "/api/docker"), strings.Contains(action, "/api/apps"):
		return "container"
	case strings.Contains(action, "/api/sites"), strings.Contains(action, "/api/web"), strings.Contains(action, "/api/settings/acme"):
		return "site"
	case strings.Contains(action, "/api/db/"):
		return "database"
	case strings.Contains(action, "/api/backup/"):
		return "backup"
	case strings.Contains(action, "/api/notification"):
		return "alerting"
	default:
		return "general"
	}
}
