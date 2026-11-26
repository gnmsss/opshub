# OpsHub 1.0 RFC: Clean v1 Schema DDL & gRPC Proto Additions

> **Status**: **Finalized (CTO Review Rulings Incorporated — Wave 0 Gate Closed)**  
> **Baseline**: OpsHub 0.x legacy schema -> v1.0 schema  
> **Scope**: All 12 DDD bounded contexts (`identity`, `entitlement`, `node`, `telemetry`, `hostops`, `runtime`, `site`, `container`, `database`, `automation`, `alerting`, `audit`) + `proto/opshub/agent/v1/{agent,control}.proto`  
> **References**: OpsHub 1.0 Frozen PRD & Frozen Architecture Blueprint (2026-11-25)

---

## 1. Frozen Architecture Rulings (CTO Decisions)

All five Wave 0 architectural open questions are formally locked as binding decisions for Wave 1–3 implementation:

| # | Decision Area | Frozen CTO Ruling |
|---|---|---|
| **D1** | **Hybrid Server Primary Key Strategy** | Upgraded hosts retain their legacy 16-char hex `servers.id` so deployed agents reconnect without re-enrollment; all newly enrolled v1 servers receive 26-char ULIDs. All layers validate server IDs uniformly with `^[a-zA-Z0-9_-]{1,64}$`. |
| **D2** | **Agent mTLS Transition Strategy** | The single gRPC/HTTPS listener uses `tls.VerifyClientCertIfGiven`, and per-RPC gRPC interceptors enforce authentication (`Register` validates one-time enroll token before quota check; `Connect`/`Tunnel`/`RotateCertificate` enforce mTLS). Fresh v1 installs disable legacy static secret auth by default. Upgraded pre-v1 agents are permitted during transition until their first `RotateCertificate` succeeds, which atomically and irreversibly sets `mtls_enabled = 1` and clears `secret_hash = ''`. Retain CLI flag `--disable-legacy-agent-auth` for operators who want immediate cutover. |
| **D3** | **Agent Direct S3 Backup Transfer** | Implement dedicated `UploadBackupArtifact` and `DownloadBackupArtifact` RPCs in `control.proto` (explicitly forbidding `Exec + curl`). The agent uses an in-process Go HTTP client with streaming SHA-256 calculation/verification, `max_bytes`, `timeout_seconds`, optional custom `ca_cert_pem` (self-signed MinIO/S3), and presigned S3 multipart extensions for artifacts > 5 GiB. |
| **D4** | **PostgreSQL Phased Adoption** | Wave 1 introduces `internal/platform/db` with dialect placeholder `Rebind` (`?` -> `$1`), cleans up ~30 legacy SQLite-specific queries/pragmas, and enforces portable SQL via unit-test static assertions. Wave 3 / EE wires the `pgx/v5` PostgreSQL driver against this exact shared DDL. |
| **D5** | **Firewall Anti-Lockout L2 Confirmation** | The HTTP API **strictly forbids** passing `force_override_lockout_guard = true` in a single direct request. Overriding detected SSH or panel port protection requires a two-step L2 confirmation flow: Step 1 previews impact and mints a short-lived signed confirmation token bound to `(actor_id, server_id, expected_ruleset_hash, rule_digest)`; Step 2 verifies the token, writes a high-risk audit marker, and passes through `ChangeGate` before sending `force_override_lockout_guard = true` to the Agent. |

---

## 2. Clean v1 Schema DDL (Portable SQLite + PostgreSQL)

### 2.1 Portability & Cryptographic Hygiene Rules

| Rule | Standard in Shared DDL | Avoided Dialect Extensions |
|---|---|---|
| Primary Keys | `TEXT PRIMARY KEY` (26-char ULIDs for new records; legacy 16-hex `servers.id` preserved) | `AUTOINCREMENT`, `SERIAL`, `BIGSERIAL` |
| Timestamps | `BIGINT NOT NULL` (UTC Unix seconds; `_ms` suffix for milliseconds) | `TIMESTAMPTZ`, `DATETIME`, `strftime()` defaults |
| Booleans | `INTEGER NOT NULL DEFAULT 0 CHECK (col IN (0, 1))` | Dialect-specific boolean literals |
| Structured JSON | `TEXT NOT NULL DEFAULT '{}'` (or `'[]'`) | PG-only `JSONB`, SQLite `STRICT`/`WITHOUT ROWID` in shared DDL |
| Multi-Tenancy | Every domain & child table includes `org_id TEXT NOT NULL DEFAULT 'default'` | Single-tenant assumptions |
| Mandatory AEAD + AAD | **Every table with an encrypted column** carries BOTH `revision INTEGER NOT NULL DEFAULT 1` AND `key_version INTEGER NOT NULL DEFAULT 1`, binding ciphertext via `secret.Box` AAD `(purpose, org_id, entity_id, revision, key_version)`. Plaintext private keys (including ACME account keys and site TLS keys) are strictly prohibited on disk and in DB. | Plaintext `key_pem`, plaintext `account.key`, unbound ciphertext |

> **Dialect Optimization Hooks**: SQLite pragmas (`journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=5000`) and PostgreSQL-specific optimizations (native time partitioning, `GIN` indexes) live exclusively in `internal/platform/db/{sqlite,postgres}.go`.

---

### 2.2 Control-Plane Schema (`opshub.db` / PostgreSQL primary schema)

> **Table Ordering Note**: `server_groups` is created immediately after `organizations` so `user_role_bindings.group_id` holds a real foreign key (`REFERENCES server_groups(id) ON DELETE CASCADE`) in both SQLite and PostgreSQL.

```sql
-- ============================================================================
-- Schema Metadata
-- ============================================================================
CREATE TABLE schema_migrations (
    version     INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    applied_at  BIGINT NOT NULL
);

-- ============================================================================
-- 0. CORE TENANCY & ASSET GROUPING
-- ============================================================================
CREATE TABLE organizations (
    id          TEXT PRIMARY KEY,              -- 'default' for CE single-org
    slug        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    created_at  BIGINT NOT NULL,
    updated_at  BIGINT NOT NULL
);

CREATE TABLE server_groups (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    color       TEXT NOT NULL DEFAULT '#6366f1',
    description TEXT NOT NULL DEFAULT '',
    created_at  BIGINT NOT NULL,
    updated_at  BIGINT NOT NULL,
    UNIQUE (org_id, name)
);

-- ============================================================================
-- 1. IDENTITY (users, 2FA/TOTP, sessions, RBAC, panel security policies)
-- ============================================================================
CREATE TABLE users (
    id              TEXT PRIMARY KEY,          -- ULID
    org_id          TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    username        TEXT NOT NULL,
    display_name    TEXT NOT NULL DEFAULT '',
    email           TEXT NOT NULL DEFAULT '',
    password_hash   TEXT NOT NULL,             -- bcrypt/argon2id
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'locked')),
    is_admin_seat   INTEGER NOT NULL DEFAULT 1 CHECK (is_admin_seat IN (0, 1)),
    mfa_enabled     INTEGER NOT NULL DEFAULT 0 CHECK (mfa_enabled IN (0, 1)),
    last_login_at   BIGINT NOT NULL DEFAULT 0,
    last_login_ip   TEXT NOT NULL DEFAULT '',
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL,
    UNIQUE (org_id, username)
);
CREATE INDEX idx_users_org_seat ON users (org_id, status, is_admin_seat);

-- [Encrypted Table #1]
CREATE TABLE user_mfa_secrets (
    user_id         TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    org_id          TEXT NOT NULL DEFAULT 'default',
    method          TEXT NOT NULL DEFAULT 'totp' CHECK (method IN ('totp')),
    secret_enc      TEXT NOT NULL,             -- AEAD-encrypted base32 TOTP seed
    revision        INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    key_version     INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
    verified_at     BIGINT NOT NULL DEFAULT 0,
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL
);

CREATE TABLE user_mfa_recovery_codes (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default',
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash       TEXT NOT NULL,             -- SHA-256 of normalized one-time code
    used_at         BIGINT NOT NULL DEFAULT 0,
    created_at      BIGINT NOT NULL,
    UNIQUE (user_id, code_hash)
);
CREATE INDEX idx_mfa_recovery_org_user ON user_mfa_recovery_codes (org_id, user_id);

CREATE TABLE sessions (
    token_hash      TEXT PRIMARY KEY,          -- SHA-256 hex of session cookie token
    org_id          TEXT NOT NULL DEFAULT 'default',
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_ip       TEXT NOT NULL DEFAULT '',
    user_agent      TEXT NOT NULL DEFAULT '',
    mfa_verified    INTEGER NOT NULL DEFAULT 0 CHECK (mfa_verified IN (0, 1)),
    expires_at      BIGINT NOT NULL,
    last_active_at  BIGINT NOT NULL,
    created_at      BIGINT NOT NULL
);
CREATE INDEX idx_sessions_user ON sessions (user_id, expires_at);
CREATE INDEX idx_sessions_expires ON sessions (expires_at);

CREATE TABLE roles (
    id                  TEXT PRIMARY KEY,      -- e.g. 'role_owner', 'role_operator', 'role_viewer'
    org_id              TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    permissions_json    TEXT NOT NULL DEFAULT '[]',
    is_system           INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1)),
    created_at          BIGINT NOT NULL,
    updated_at          BIGINT NOT NULL,
    UNIQUE (org_id, name)
);

CREATE TABLE user_role_bindings (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id     TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    group_id    TEXT REFERENCES server_groups(id) ON DELETE CASCADE, -- NULL = org-wide
    created_at  BIGINT NOT NULL
);
-- SQLite & PostgreSQL portable partial unique indexes preventing duplicate NULL group_id rows:
CREATE UNIQUE INDEX uq_user_role_bindings_org
    ON user_role_bindings (org_id, user_id, role_id)
    WHERE group_id IS NULL;
CREATE UNIQUE INDEX uq_user_role_bindings_group
    ON user_role_bindings (org_id, user_id, role_id, group_id)
    WHERE group_id IS NOT NULL;

CREATE TABLE security_policies (
    org_id              TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    entry_path          TEXT NOT NULL DEFAULT '',      -- e.g. '/ops-8f3k' (empty = root '/')
    ip_allowlist_json   TEXT NOT NULL DEFAULT '[]',    -- JSON array of CIDRs
    require_mfa         INTEGER NOT NULL DEFAULT 0 CHECK (require_mfa IN (0, 1)),
    session_ttl_seconds INTEGER NOT NULL DEFAULT 604800,
    updated_at          BIGINT NOT NULL
);

-- ============================================================================
-- 2. ENTITLEMENT & SYSTEM SETTINGS
-- ============================================================================
-- [Encrypted Table #2] (value is AEAD-encrypted whenever is_secret = 1)
CREATE TABLE system_settings (
    org_id      TEXT NOT NULL DEFAULT 'default',
    key         TEXT NOT NULL,
    value       TEXT NOT NULL,
    is_secret   INTEGER NOT NULL DEFAULT 0 CHECK (is_secret IN (0, 1)),
    revision    INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    key_version INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
    updated_at  BIGINT NOT NULL,
    PRIMARY KEY (org_id, key)
);

-- Status (active/grace/expired/revoked) is computed dynamically from
-- (expires_at, grace_until, revoked_at, now) rather than stored in a drifting column.
CREATE TABLE licenses (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    token           TEXT NOT NULL,             -- Signed Ed25519 envelope
    key_id          TEXT NOT NULL DEFAULT '',  -- License payload `kid`
    edition         TEXT NOT NULL CHECK (edition IN ('ee')),
    licensed_to     TEXT NOT NULL,
    max_hosts       INTEGER NOT NULL,          -- -1 = unlimited
    max_seats       INTEGER NOT NULL,          -- -1 = unlimited
    features_json   TEXT NOT NULL DEFAULT '[]',
    issued_at       BIGINT NOT NULL,
    expires_at      BIGINT NOT NULL,
    grace_until     BIGINT NOT NULL,
    revoked_at      BIGINT NOT NULL DEFAULT 0, -- 0 = not revoked
    installed_by    TEXT NOT NULL DEFAULT '',
    installed_at    BIGINT NOT NULL
);
CREATE INDEX idx_licenses_org_installed ON licenses (org_id, installed_at);

-- ============================================================================
-- 3. NODE (managed hosts, tags, mTLS CA/certs, enroll tokens, SSH)
-- ============================================================================
CREATE TABLE servers (
    id                  TEXT PRIMARY KEY,      -- 26-char ULID (or legacy 16-hex); ^[a-zA-Z0-9_-]{1,64}$
    org_id              TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    group_id            TEXT REFERENCES server_groups(id) ON DELETE SET NULL,
    mode                TEXT NOT NULL DEFAULT 'agent' CHECK (mode IN ('agent', 'ssh')),
    name                TEXT NOT NULL,
    note                TEXT NOT NULL DEFAULT '',
    secret_hash         TEXT NOT NULL DEFAULT '', -- Cleared to '' irreversibly once mtls_enabled = 1
    mtls_enabled        INTEGER NOT NULL DEFAULT 0 CHECK (mtls_enabled IN (0, 1)),
    active_cert_sha256  TEXT NOT NULL DEFAULT '',
    host_json           TEXT NOT NULL DEFAULT '{}',
    agent_version       TEXT NOT NULL DEFAULT '',
    created_at          BIGINT NOT NULL,
    updated_at          BIGINT NOT NULL,
    last_seen_at        BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX idx_servers_org_group ON servers (org_id, group_id, created_at);

CREATE TABLE server_tags (
    server_id   TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    org_id      TEXT NOT NULL DEFAULT 'default',
    tag         TEXT NOT NULL,
    PRIMARY KEY (server_id, tag)
);
CREATE INDEX idx_server_tags_org_tag ON server_tags (org_id, tag);

CREATE TABLE enroll_tokens (
    token_hash  TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    group_id    TEXT REFERENCES server_groups(id) ON DELETE SET NULL,
    created_by  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at  BIGINT NOT NULL,
    used_at     BIGINT NOT NULL DEFAULT 0,
    used_by_id  TEXT NOT NULL DEFAULT '',
    created_at  BIGINT NOT NULL
);
CREATE INDEX idx_enroll_tokens_expires ON enroll_tokens (expires_at);

-- [Encrypted Table #3]
CREATE TABLE pki_authorities (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    common_name     TEXT NOT NULL,
    cert_pem        TEXT NOT NULL,
    key_pem_enc     TEXT NOT NULL,             -- AEAD-encrypted PKCS#8 Ed25519 private key
    revision        INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    key_version     INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
    fingerprint     TEXT NOT NULL UNIQUE,      -- SHA-256 hex of CA DER
    is_active       INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    not_before      BIGINT NOT NULL,
    not_after       BIGINT NOT NULL,
    created_at      BIGINT NOT NULL
);

CREATE TABLE agent_certificates (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default',
    server_id       TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    authority_id    TEXT NOT NULL REFERENCES pki_authorities(id),
    serial_hex      TEXT NOT NULL UNIQUE,
    leaf_sha256     TEXT NOT NULL UNIQUE,
    cert_pem        TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN ('active', 'rotating', 'revoked', 'expired')),
    revoke_reason   TEXT NOT NULL DEFAULT '',
    not_before      BIGINT NOT NULL,
    not_after       BIGINT NOT NULL,
    revoked_at      BIGINT NOT NULL DEFAULT 0,
    created_at      BIGINT NOT NULL
);
CREATE INDEX idx_agent_certs_server_state ON agent_certificates (server_id, state);
CREATE INDEX idx_agent_certs_state_expiry ON agent_certificates (state, not_after);

-- [Encrypted Table #4]
CREATE TABLE ssh_connections (
    server_id       TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    org_id          TEXT NOT NULL DEFAULT 'default',
    revision        INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    key_version     INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
    host            TEXT NOT NULL,
    port            INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    username        TEXT NOT NULL,
    auth_type       TEXT NOT NULL CHECK (auth_type IN ('password', 'private_key')),
    host_public_key TEXT NOT NULL,
    credential_enc  TEXT NOT NULL,             -- AEAD-encrypted (renamed from encrypted_credential)
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL
);

-- ============================================================================
-- 4. TELEMETRY (dedicated metrics store — see Section 2.3)
-- ============================================================================

-- ============================================================================
-- 5. HOSTOPS (firewall rule comments, recycle-bin metadata)
-- ============================================================================
CREATE TABLE firewall_rule_notes (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL DEFAULT 'default',
    server_id   TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    backend     TEXT NOT NULL CHECK (backend IN ('ufw', 'firewalld', 'iptables')),
    rule_key    TEXT NOT NULL,                 -- Canonical tuple hash (dir/action/proto/port/src/zone)
    comment     TEXT NOT NULL DEFAULT '',
    updated_at  BIGINT NOT NULL,
    UNIQUE (server_id, backend, rule_key)
);

CREATE TABLE file_trash_records (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default',
    server_id       TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    original_path   TEXT NOT NULL,
    trash_path      TEXT NOT NULL,
    size_bytes      BIGINT NOT NULL DEFAULT 0,
    is_dir          INTEGER NOT NULL DEFAULT 0 CHECK (is_dir IN (0, 1)),
    deleted_by      TEXT NOT NULL DEFAULT '',
    deleted_at      BIGINT NOT NULL,
    expires_at      BIGINT NOT NULL
);
CREATE INDEX idx_file_trash_server ON file_trash_records (server_id, deleted_at);
CREATE INDEX idx_file_trash_expires ON file_trash_records (expires_at);

-- ============================================================================
-- 6. RUNTIME (PHP / Node.js / Python uv / Java — hybrid Docker + native systemd)
-- ============================================================================
CREATE TABLE runtime_installations (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default',
    server_id       TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    language        TEXT NOT NULL CHECK (language IN ('php', 'node', 'python', 'java')),
    version         TEXT NOT NULL,             -- e.g. '8.3', '22.11.0', '3.12', '21'
    mode            TEXT NOT NULL CHECK (mode IN ('docker', 'native')),
    install_path    TEXT NOT NULL DEFAULT '',  -- e.g. '/opt/opshub/runtimes/node/22.11.0' or image ref
    extensions_json TEXT NOT NULL DEFAULT '[]',-- PHP extensions / global tools
    config_json     TEXT NOT NULL DEFAULT '{}',-- php.ini overrides, fpm socket/port, etc.
    status          TEXT NOT NULL DEFAULT 'installed' CHECK (status IN ('installing', 'installed', 'failed', 'removing')),
    error_message   TEXT NOT NULL DEFAULT '',
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL,
    UNIQUE (server_id, language, version, mode)
);

-- [Encrypted Table #5] (Single-direction ownership: sites.app_instance_id references app_instances.id)
CREATE TABLE app_instances (
    id                  TEXT PRIMARY KEY,
    org_id              TEXT NOT NULL DEFAULT 'default',
    group_id            TEXT REFERENCES server_groups(id) ON DELETE SET NULL,
    server_id           TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    runtime_id          TEXT REFERENCES runtime_installations(id) ON DELETE SET NULL,
    name                TEXT NOT NULL,
    language            TEXT NOT NULL CHECK (language IN ('php', 'node', 'python', 'java')),
    runtime_version     TEXT NOT NULL,
    mode                TEXT NOT NULL CHECK (mode IN ('docker', 'native')),
    root_dir            TEXT NOT NULL,         -- Always host path e.g. /www/wwwroot/<app>
    start_argv_json     TEXT NOT NULL DEFAULT '[]', -- JSON string array; never shell-interpolated
    listen_port         INTEGER NOT NULL DEFAULT 0,
    env_enc             TEXT NOT NULL DEFAULT '',   -- AEAD-encrypted JSON KV map
    revision            INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    key_version         INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
    systemd_unit        TEXT NOT NULL DEFAULT '',   -- native mode unit name
    container_name      TEXT NOT NULL DEFAULT '',   -- docker mode container name
    status              TEXT NOT NULL DEFAULT 'stopped' CHECK (status IN ('running', 'stopped', 'starting', 'error')),
    created_at          BIGINT NOT NULL,
    updated_at          BIGINT NOT NULL,
    UNIQUE (server_id, name)
);
CREATE INDEX idx_app_instances_org_server ON app_instances (org_id, server_id);

-- ============================================================================
-- 7. SITE (Nginx environments, sites, normalized domains, SSL, ACME, DNS API)
-- ============================================================================
CREATE TABLE web_envs (
    server_id       TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    org_id          TEXT NOT NULL DEFAULT 'default',
    mode            TEXT NOT NULL CHECK (mode IN ('docker', 'native')),
    base_dir        TEXT NOT NULL,
    http_port       INTEGER NOT NULL DEFAULT 80,
    https_port      INTEGER NOT NULL DEFAULT 443,
    nginx_version   TEXT NOT NULL DEFAULT '',
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL
);

-- [Encrypted Table #6] (Eliminates plaintext on-disk ACME account.key)
CREATE TABLE acme_accounts (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    directory_url   TEXT NOT NULL,
    email           TEXT NOT NULL DEFAULT '',
    account_uri     TEXT NOT NULL DEFAULT '',
    account_key_enc TEXT NOT NULL,             -- AEAD-encrypted PKCS#8 ACME private key
    revision        INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    key_version     INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL,
    UNIQUE (org_id, directory_url)
);

-- [Encrypted Table #7]
CREATE TABLE dns_credentials (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    provider        TEXT NOT NULL CHECK (provider IN ('aliyun', 'dnspod', 'cloudflare')),
    credentials_enc TEXT NOT NULL,             -- AEAD-encrypted API key/secret JSON
    revision        INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    key_version     INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL,
    UNIQUE (org_id, name)
);

-- [Encrypted Table #8]
CREATE TABLE ssl_certificates (
    id                  TEXT PRIMARY KEY,
    org_id              TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    acme_account_id     TEXT REFERENCES acme_accounts(id) ON DELETE SET NULL,
    issuer              TEXT NOT NULL CHECK (issuer IN ('letsencrypt_http01', 'letsencrypt_dns01', 'custom')),
    dns_credential_id   TEXT REFERENCES dns_credentials(id) ON DELETE SET NULL,
    domains_json        TEXT NOT NULL DEFAULT '[]',
    cert_pem            TEXT NOT NULL,
    key_pem_enc         TEXT NOT NULL,         -- Mandatory AEAD-encrypted private key
    revision            INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    key_version         INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
    leaf_sha256         TEXT NOT NULL DEFAULT '',
    not_before          BIGINT NOT NULL DEFAULT 0,
    not_after           BIGINT NOT NULL DEFAULT 0,
    auto_renew          INTEGER NOT NULL DEFAULT 1 CHECK (auto_renew IN (0, 1)),
    last_error          TEXT NOT NULL DEFAULT '',
    created_at          BIGINT NOT NULL,
    updated_at          BIGINT NOT NULL
);
CREATE INDEX idx_ssl_certs_expiry ON ssl_certificates (org_id, not_after, auto_renew);

CREATE TABLE sites (
    id                  TEXT PRIMARY KEY,
    org_id              TEXT NOT NULL DEFAULT 'default',
    group_id            TEXT REFERENCES server_groups(id) ON DELETE SET NULL,
    server_id           TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    domains_json        TEXT NOT NULL DEFAULT '[]', -- Denormalized cache; authoritative set in site_domains
    type                TEXT NOT NULL CHECK (type IN ('static', 'proxy', 'redirect', 'php', 'app')),
    app_instance_id     TEXT REFERENCES app_instances(id) ON DELETE SET NULL,
    ssl_cert_id         TEXT REFERENCES ssl_certificates(id) ON DELETE SET NULL,
    config_json         TEXT NOT NULL DEFAULT '{}',
    rewrite_template    TEXT NOT NULL DEFAULT '',
    active_nginx_conf   TEXT NOT NULL DEFAULT '', -- Last verified nginx -t live config
    draft_nginx_conf    TEXT NOT NULL DEFAULT '', -- Optional unapplied editor draft
    config_state        TEXT NOT NULL DEFAULT 'applied' CHECK (config_state IN ('applied', 'draft', 'reload_pending')),
    created_at          BIGINT NOT NULL,
    updated_at          BIGINT NOT NULL,
    UNIQUE (server_id, name)
);
CREATE INDEX idx_sites_org_server ON sites (org_id, server_id);
CREATE INDEX idx_sites_ssl_cert ON sites (ssl_cert_id);

-- Normalized domain uniqueness table preventing two sites on the same host claiming the same domain
CREATE TABLE site_domains (
    org_id      TEXT NOT NULL DEFAULT 'default',
    server_id   TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    site_id     TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    domain      TEXT NOT NULL,                 -- Lowercase ASCII / punycode hostname
    is_primary  INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0, 1)),
    created_at  BIGINT NOT NULL,
    PRIMARY KEY (site_id, domain),
    UNIQUE (server_id, domain)
);
CREATE INDEX idx_site_domains_org_domain ON site_domains (org_id, domain);

CREATE TABLE site_config_revisions (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL DEFAULT 'default',
    site_id     TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    revision    INTEGER NOT NULL,
    nginx_conf  TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    applied_by  TEXT NOT NULL DEFAULT '',
    created_at  BIGINT NOT NULL,
    UNIQUE (site_id, revision)
);
CREATE INDEX idx_site_revisions_org_site ON site_config_revisions (org_id, site_id, revision);

-- ============================================================================
-- 8. CONTAINER (Compose projects, exact receipts, app-store deployments)
-- ============================================================================
-- [Encrypted Table #9]
CREATE TABLE compose_projects (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default',
    group_id        TEXT REFERENCES server_groups(id) ON DELETE SET NULL,
    server_id       TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    work_dir        TEXT NOT NULL,
    compose_yaml    TEXT NOT NULL DEFAULT '',
    env_enc         TEXT NOT NULL DEFAULT '',  -- AEAD-encrypted .env content
    revision        INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    key_version     INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
    source          TEXT NOT NULL DEFAULT 'custom' CHECK (source IN ('custom', 'appstore', 'discovered')),
    template_id     TEXT NOT NULL DEFAULT '',
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL,
    UNIQUE (server_id, name)
);

CREATE TABLE compose_operation_receipts (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default',
    audit_entry_id  TEXT NOT NULL,             -- ULID referencing audit_entries.id
    server_id       TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    project_name    TEXT NOT NULL,
    action          TEXT NOT NULL,
    outcome         TEXT NOT NULL,
    detail_json     TEXT NOT NULL DEFAULT '{}',
    created_at      BIGINT NOT NULL
);
CREATE INDEX idx_compose_receipts_server ON compose_operation_receipts (server_id, created_at);

-- ============================================================================
-- 9. DATABASE (MySQL / MariaDB / PostgreSQL / Redis managed instances)
-- ============================================================================
-- [Encrypted Table #10]
CREATE TABLE db_instances (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default',
    group_id        TEXT REFERENCES server_groups(id) ON DELETE SET NULL,
    server_id       TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    type            TEXT NOT NULL CHECK (type IN ('mysql', 'mariadb', 'postgres', 'redis')),
    mode            TEXT NOT NULL CHECK (mode IN ('docker', 'native')),
    container_name  TEXT NOT NULL DEFAULT '',
    host            TEXT NOT NULL DEFAULT '',
    port            INTEGER NOT NULL DEFAULT 0,
    username        TEXT NOT NULL DEFAULT '',
    password_enc    TEXT NOT NULL DEFAULT '',  -- AEAD-encrypted credential
    revision        INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    key_version     INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
    version         TEXT NOT NULL DEFAULT '',
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL
);
CREATE INDEX idx_db_instances_org_server ON db_instances (org_id, server_id);

-- ============================================================================
-- 10. AUTOMATION (Cron jobs & runs, Backup storages/jobs/records with SHA-256)
-- ============================================================================
CREATE TABLE cron_jobs (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default',
    group_id        TEXT REFERENCES server_groups(id) ON DELETE SET NULL,
    server_id       TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('shell', 'url', 'log_rotate', 'backup_trigger')),
    cron_expr       TEXT NOT NULL,             -- Standard 5-field cron expression
    timezone        TEXT NOT NULL DEFAULT 'UTC',
    payload_json    TEXT NOT NULL DEFAULT '{}',-- script / url / target backup_job_id
    timeout_seconds INTEGER NOT NULL DEFAULT 300,
    enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    next_run_at     BIGINT NOT NULL DEFAULT 0,
    last_run_at     BIGINT NOT NULL DEFAULT 0,
    last_status     TEXT NOT NULL DEFAULT '',
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL
);
CREATE INDEX idx_cron_jobs_due ON cron_jobs (enabled, next_run_at);

CREATE TABLE cron_executions (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default',
    job_id          TEXT NOT NULL REFERENCES cron_jobs(id) ON DELETE CASCADE,
    server_id       TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    trigger_type    TEXT NOT NULL CHECK (trigger_type IN ('schedule', 'manual')),
    status          TEXT NOT NULL CHECK (status IN ('running', 'success', 'failed', 'timeout')),
    exit_code       INTEGER NOT NULL DEFAULT 0,
    duration_ms     BIGINT NOT NULL DEFAULT 0,
    output_tail     TEXT NOT NULL DEFAULT '',  -- Bounded tail (64 KiB max)
    started_at      BIGINT NOT NULL,
    finished_at     BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX idx_cron_exec_job ON cron_executions (job_id, started_at);

-- [Encrypted Table #11]
CREATE TABLE backup_storages (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    type        TEXT NOT NULL CHECK (type IN ('server', 's3', 'minio', 'oss', 'cos')),
    config_enc  TEXT NOT NULL,                 -- AEAD-encrypted endpoint/bucket/keys JSON
    revision    INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    key_version INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
    created_at  BIGINT NOT NULL,
    updated_at  BIGINT NOT NULL
);

CREATE TABLE backup_jobs (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default',
    group_id        TEXT REFERENCES server_groups(id) ON DELETE SET NULL,
    server_id       TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('dir', 'mysql', 'postgres', 'redis')),
    source_json     TEXT NOT NULL,             -- Uses ULID `instance_id` for DB backups
    storage_id      TEXT NOT NULL REFERENCES backup_storages(id),
    cron_expr       TEXT NOT NULL,             -- Standard 5-field cron expression
    keep_count      INTEGER NOT NULL DEFAULT 7,
    enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    next_run_at     BIGINT NOT NULL DEFAULT 0,
    last_run_at     BIGINT NOT NULL DEFAULT 0,
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL
);
CREATE INDEX idx_backup_jobs_due ON backup_jobs (enabled, next_run_at);

CREATE TABLE backup_records (
    id                  TEXT PRIMARY KEY,
    org_id              TEXT NOT NULL DEFAULT 'default',
    job_id              TEXT REFERENCES backup_jobs(id) ON DELETE SET NULL,
    server_id           TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    kind                TEXT NOT NULL CHECK (kind IN ('dir', 'mysql', 'postgres', 'redis')),
    source_json         TEXT NOT NULL,
    label               TEXT NOT NULL,
    storage_id          TEXT NOT NULL REFERENCES backup_storages(id),
    storage_revision    INTEGER NOT NULL DEFAULT 1,
    location            TEXT NOT NULL DEFAULT '',
    size_bytes          BIGINT NOT NULL DEFAULT 0,
    sha256              TEXT NOT NULL DEFAULT '', -- SHA-256 bound integrity digest
    verify_outcome      TEXT NOT NULL DEFAULT '', -- From automation/domain.VerifyOutcome
    status              TEXT NOT NULL CHECK (status IN ('running', 'success', 'failed')),
    error_message       TEXT NOT NULL DEFAULT '',
    started_at          BIGINT NOT NULL,
    finished_at         BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX idx_backup_records_job ON backup_records (job_id, started_at);
CREATE INDEX idx_backup_records_org_started ON backup_records (org_id, started_at);

-- ============================================================================
-- 11. ALERTING (Rules engine, alert events, notification channels & deliveries)
-- ============================================================================
-- [Encrypted Table #12]
CREATE TABLE notification_channels (
    id                  TEXT PRIMARY KEY,
    org_id              TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    provider            TEXT NOT NULL CHECK (provider IN ('smtp', 'wecom', 'feishu', 'dingtalk', 'telegram', 'aliyun_sms', 'tencent_sms', 'webhook')),
    config_enc          TEXT NOT NULL,         -- AEAD-encrypted provider config/secrets
    enabled             INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    revision            INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    key_version         INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
    last_test_status    TEXT NOT NULL DEFAULT '',
    last_test_at        BIGINT NOT NULL DEFAULT 0,
    created_at          BIGINT NOT NULL,
    updated_at          BIGINT NOT NULL
);

CREATE TABLE alert_rules (
    id                      TEXT PRIMARY KEY,
    org_id                  TEXT NOT NULL DEFAULT 'default' REFERENCES organizations(id) ON DELETE CASCADE,
    group_id                TEXT REFERENCES server_groups(id) ON DELETE SET NULL,
    server_id               TEXT REFERENCES servers(id) ON DELETE CASCADE, -- NULL = all hosts in scope
    name                    TEXT NOT NULL,
    metric_type             TEXT NOT NULL CHECK (metric_type IN (
                                'cpu_percent', 'mem_percent', 'disk_percent', 'load1',
                                'host_offline', 'container_exit', 'backup_failed', 'ssl_expiring'
                            )),
    operator                TEXT NOT NULL DEFAULT 'gt' CHECK (operator IN ('gt', 'gte', 'lt', 'lte', 'eq')),
    threshold               DOUBLE PRECISION NOT NULL DEFAULT 0,
    duration_seconds        INTEGER NOT NULL DEFAULT 180, -- Debounce window (e.g. 3 min)
    silence_seconds         INTEGER NOT NULL DEFAULT 900, -- Repeat suppression
    severity                TEXT NOT NULL DEFAULT 'warning' CHECK (severity IN ('info', 'warning', 'critical')),
    notify_on_recovery      INTEGER NOT NULL DEFAULT 1 CHECK (notify_on_recovery IN (0, 1)),
    channel_ids_json        TEXT NOT NULL DEFAULT '[]',
    enabled                 INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    is_builtin              INTEGER NOT NULL DEFAULT 0 CHECK (is_builtin IN (0, 1)),
    created_at              BIGINT NOT NULL,
    updated_at              BIGINT NOT NULL
);
CREATE INDEX idx_alert_rules_org_enabled ON alert_rules (org_id, enabled);

CREATE TABLE alert_events (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default',
    rule_id         TEXT REFERENCES alert_rules(id) ON DELETE SET NULL,
    server_id       TEXT REFERENCES servers(id) ON DELETE CASCADE,
    target_label    TEXT NOT NULL DEFAULT '',
    severity        TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    state           TEXT NOT NULL CHECK (state IN ('firing', 'resolved', 'acknowledged')),
    current_value   DOUBLE PRECISION NOT NULL DEFAULT 0,
    summary         TEXT NOT NULL,
    fingerprint     TEXT NOT NULL,             -- Deduplication key for active alert state
    fired_at        BIGINT NOT NULL,
    resolved_at     BIGINT NOT NULL DEFAULT 0,
    acked_by        TEXT NOT NULL DEFAULT '',
    acked_at        BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX idx_alert_events_org_state ON alert_events (org_id, state, fired_at);
CREATE INDEX idx_alert_events_server_state ON alert_events (server_id, state, fired_at);
CREATE INDEX idx_alert_events_fp ON alert_events (fingerprint, state);

CREATE TABLE notification_deliveries (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL DEFAULT 'default',
    channel_id      TEXT REFERENCES notification_channels(id) ON DELETE SET NULL,
    alert_event_id  TEXT REFERENCES alert_events(id) ON DELETE SET NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('alert_fire', 'alert_resolve', 'manual_test')),
    status          TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
    error_message   TEXT NOT NULL DEFAULT '',
    created_at      BIGINT NOT NULL,
    finished_at     BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX idx_notif_deliveries_org ON notification_deliveries (org_id, created_at);

-- ============================================================================
-- 12. AUDIT (Operational audit trail)
-- ============================================================================
CREATE TABLE audit_entries (
    id              TEXT PRIMARY KEY,          -- ULID (monotonically sortable for cursor paging)
    org_id          TEXT NOT NULL DEFAULT 'default',
    actor_id        TEXT NOT NULL DEFAULT '',
    username        TEXT NOT NULL DEFAULT '',
    module          TEXT NOT NULL DEFAULT '',  -- e.g. 'site', 'firewall', 'backup', 'auth'
    action          TEXT NOT NULL,
    target          TEXT NOT NULL DEFAULT '',
    client_ip       TEXT NOT NULL DEFAULT '',
    request_id      TEXT NOT NULL DEFAULT '',
    http_status     INTEGER NOT NULL DEFAULT 0,
    outcome         TEXT NOT NULL DEFAULT 'pending' CHECK (outcome IN ('pending', 'response_recorded', 'interrupted', 'legacy_recorded')),
    metadata_json   TEXT NOT NULL DEFAULT '{}',
    created_at      BIGINT NOT NULL,
    finished_at     BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX idx_audit_org_created ON audit_entries (org_id, created_at);
CREATE INDEX idx_audit_org_module_id ON audit_entries (org_id, module, id);
CREATE INDEX idx_audit_org_actor_action ON audit_entries (org_id, actor_id, action, created_at);
CREATE INDEX idx_audit_org_outcome ON audit_entries (org_id, outcome, created_at);
CREATE INDEX idx_audit_request_id ON audit_entries (request_id);
```

---

### 2.3 Dedicated Telemetry / Metrics Store (`metrics.db` / PostgreSQL Metrics Schema)

Separating telemetry into `<data>/metrics.db` (SQLite WAL) or a dedicated PostgreSQL schema eliminates write-lock contention against `opshub.db`, keeps control-plane backups compact, and supports deterministic retention sweeps via `(ts)` indexes.

```sql
-- 1-minute raw samples (retained 7 days by default)
CREATE TABLE metrics_1m (
    server_id       TEXT NOT NULL,
    ts              BIGINT NOT NULL,           -- Minute-aligned UTC Unix seconds
    cpu_status      TEXT NOT NULL DEFAULT 'unknown',
    cpu             DOUBLE PRECISION NOT NULL DEFAULT 0,
    memory_status   TEXT NOT NULL DEFAULT 'unknown',
    mem_used        BIGINT NOT NULL DEFAULT 0,
    mem_total       BIGINT NOT NULL DEFAULT 0,
    disk_status     TEXT NOT NULL DEFAULT 'unknown',
    disk_used       BIGINT NOT NULL DEFAULT 0,
    disk_total      BIGINT NOT NULL DEFAULT 0,
    load_status     TEXT NOT NULL DEFAULT 'unknown',
    load1           DOUBLE PRECISION NOT NULL DEFAULT 0,
    load5           DOUBLE PRECISION NOT NULL DEFAULT 0,
    load15          DOUBLE PRECISION NOT NULL DEFAULT 0,
    network_status  TEXT NOT NULL DEFAULT 'unknown',
    net_rx_rate     DOUBLE PRECISION NOT NULL DEFAULT 0,
    net_tx_rate     DOUBLE PRECISION NOT NULL DEFAULT 0,
    PRIMARY KEY (server_id, ts)
);
CREATE INDEX idx_metrics_1m_ts ON metrics_1m (ts);

-- 5-minute downsampled rollup (retained 30 days by default)
CREATE TABLE metrics_5m (
    server_id       TEXT NOT NULL,
    ts              BIGINT NOT NULL,           -- 5-minute-aligned UTC Unix seconds
    cpu_status      TEXT NOT NULL DEFAULT 'unknown',
    cpu             DOUBLE PRECISION NOT NULL DEFAULT 0,
    memory_status   TEXT NOT NULL DEFAULT 'unknown',
    mem_used        BIGINT NOT NULL DEFAULT 0,
    mem_total       BIGINT NOT NULL DEFAULT 0,
    disk_status     TEXT NOT NULL DEFAULT 'unknown',
    disk_used       BIGINT NOT NULL DEFAULT 0,
    disk_total      BIGINT NOT NULL DEFAULT 0,
    load_status     TEXT NOT NULL DEFAULT 'unknown',
    load1           DOUBLE PRECISION NOT NULL DEFAULT 0,
    load5           DOUBLE PRECISION NOT NULL DEFAULT 0,
    load15          DOUBLE PRECISION NOT NULL DEFAULT 0,
    network_status  TEXT NOT NULL DEFAULT 'unknown',
    net_rx_rate     DOUBLE PRECISION NOT NULL DEFAULT 0,
    net_tx_rate     DOUBLE PRECISION NOT NULL DEFAULT 0,
    PRIMARY KEY (server_id, ts)
);
CREATE INDEX idx_metrics_5m_ts ON metrics_5m (ts);

-- 1-hour downsampled rollup (retained 180 days by default; EE configurable)
CREATE TABLE metrics_1h (
    server_id       TEXT NOT NULL,
    ts              BIGINT NOT NULL,           -- Hour-aligned UTC Unix seconds
    cpu_status      TEXT NOT NULL DEFAULT 'unknown',
    cpu             DOUBLE PRECISION NOT NULL DEFAULT 0,
    memory_status   TEXT NOT NULL DEFAULT 'unknown',
    mem_used        BIGINT NOT NULL DEFAULT 0,
    mem_total       BIGINT NOT NULL DEFAULT 0,
    disk_status     TEXT NOT NULL DEFAULT 'unknown',
    disk_used       BIGINT NOT NULL DEFAULT 0,
    disk_total      BIGINT NOT NULL DEFAULT 0,
    load_status     TEXT NOT NULL DEFAULT 'unknown',
    load1           DOUBLE PRECISION NOT NULL DEFAULT 0,
    load5           DOUBLE PRECISION NOT NULL DEFAULT 0,
    load15          DOUBLE PRECISION NOT NULL DEFAULT 0,
    network_status  TEXT NOT NULL DEFAULT 'unknown',
    net_rx_rate     DOUBLE PRECISION NOT NULL DEFAULT 0,
    net_tx_rate     DOUBLE PRECISION NOT NULL DEFAULT 0,
    PRIMARY KEY (server_id, ts)
);
CREATE INDEX idx_metrics_1h_ts ON metrics_1h (ts);

-- Multi-mountpoint disk telemetry (retained 7 days by default)
CREATE TABLE disk_metrics_1m (
    server_id   TEXT NOT NULL,
    mount_point TEXT NOT NULL,
    ts          BIGINT NOT NULL,
    fs_type     TEXT NOT NULL DEFAULT '',
    used_bytes  BIGINT NOT NULL DEFAULT 0,
    total_bytes BIGINT NOT NULL DEFAULT 0,
    inodes_pct  DOUBLE PRECISION NOT NULL DEFAULT 0,
    PRIMARY KEY (server_id, mount_point, ts)
);
CREATE INDEX idx_disk_metrics_1m_ts ON disk_metrics_1m (ts);
```

---

### 2.4 Deterministic Upgrade Path from Legacy 0.x Schema

When `opshub-server` detects legacy `schema_version` without `schema_migrations`, it executes a single transactional offline-safe migrator before binding listeners:

1. **Consistent WAL Backup**:
   - Execute `PRAGMA wal_checkpoint(TRUNCATE);` on the legacy database.
   - Execute `VACUUM INTO '<data>/opshub.db.pre-v1.bak';` (mode `0600`) to produce a single-file, transactionally consistent snapshot even under active WAL files.
2. **Create Target Databases**:
   - Initialize fresh `<data>/opshub.v1.db` (Control-Plane DDL) and `<data>/metrics.db` (Telemetry DDL).
   - Seed `organizations('default')` and built-in `roles` (`role_owner`, `role_operator`, `role_viewer`).
3. **Entity Migration & ID/Schema Transformations**:
   - `users`: assign ULID per legacy `int64` ID (`userIDMap[old] = newULID`), set `is_admin_seat = 1`, bind each migrated user to `role_owner` in `user_role_bindings`.
   - `sessions` & `enroll_tokens`: migrate active non-expired rows remapping `user_id`/`created_by` via `userIDMap`.
   - `servers`: **preserve existing 16-hex `servers.id`** (Decision D1) with `mtls_enabled = 0`, retaining `secret_hash` for transition until first `RotateCertificate` (Decision D2).
   - `web_envs`: migrate 1:1 with `org_id = 'default'`.
   - `sites` & on-disk `<data>/acme/account.key`:
     - Import any plaintext on-disk ACME account key into `acme_accounts.account_key_enc` (AEAD-encrypted, `revision = 1`, `key_version = 1`), then securely unlink the plaintext file after commit.
     - Extract non-empty `(cert_pem, key_pem)` from legacy `sites` into `ssl_certificates`, **encrypting `key_pem` -> `key_pem_enc`** under v1 AAD `(purpose="ssl_cert", org_id="default", entity_id=certULID, revision=1, key_version=1)`.
     - Populate normalized `site_domains` rows from `sites.domains` JSON (first entry `is_primary = 1`).
   - `db_instances`: assign ULID (`dbIDMap[oldInt] = newULID`), map legacy `mode` (`'container'` -> `'docker'`, `'host'` -> `'native'`), and **re-encrypt `password` -> `password_enc`** under v1 AAD binding `(purpose="db_instance", org_id="default", entity_id=newULID, revision=1, key_version=1)`.
   - `ssh_connections`: **decrypt legacy `encrypted_credential` using old AAD** `(purpose="opshub.ssh-connection.v1", server_id, revision)` and **re-encrypt into `credential_enc`** under v1 AAD `(purpose="ssh_connection", org_id="default", entity_id=server_id, revision, key_version=1)`.
   - `backup_storages`: assign ULID (`storageIDMap[oldInt] = newULID`) and **re-encrypt `config` -> `config_enc`** under v1 AAD `(purpose="backup_storage", org_id="default", entity_id=newULID, revision, key_version=1)`.
   - `backup_jobs`: assign ULID (`jobIDMap[oldInt] = newULID`), remap `storage_id`, **rewrite `source` JSON** replacing legacy integer `instance_id` with `dbIDMap[oldInt]`, and **convert legacy `schedule` JSON/presets into 5-field `cron_expr`** (e.g. `hourly` -> `0 * * * *`, `daily` / `{"kind":"daily","hour":H,"minute":M}` -> `M H * * *`, `weekly` / `{"kind":"weekly","weekday":D,"hour":H,"minute":M}` -> `M H * * D`).
   - `backup_records`: assign ULID, remap `job_id` and `storage_id`, **rewrite `source` JSON** remapping legacy integer `instance_id` -> `dbIDMap[oldInt]`, and preserve existing `sha256` / `storage_revision`.
   - `notification_channels`: assign ULID (`channelIDMap[old] = newULID`) and **re-encrypt `encrypted_config` -> `config_enc`** under v1 AAD `(purpose="notification_channel", org_id="default", entity_id=newULID, revision, key_version=1)`.
   - `audit_entries`: assign monotonic ULID per legacy row (`auditIDMap[oldInt] = newULID`) preserving `created_at` order.
   - `settings` -> `system_settings` (`org_id = 'default'`, `revision = 1`, `key_version = 1`).
   - `metrics` -> copy into `<data>/metrics.db` (`metrics_1m`).
4. **Explicit Disposition of All Remaining Legacy Tables (Zero Unaccounted Tables)**:

| Legacy Table (0.x) | v1 Migration Disposition | Rationale |
|---|---|---|
| `compose_operation_receipts` | **Migrated** -> `compose_operation_receipts` | Preserves exact operation evidence; remaps integer `audit_entry_id` -> `auditIDMap[oldInt]` ULID. |
| `notification_test_deliveries` | **Migrated** -> `notification_deliveries` | Mapped with `kind = 'manual_test'`, remapping `channel_id` via `channelIDMap`. |
| `notification_tencent_attempt_identity` | **Dropped** (archived in `.pre-v1.bak`) | Ephemeral pre-v1 SMS test receipt lookup identity; superseded by `notification_deliveries`. |
| `notification_aliyun_attempt_identity` | **Dropped** (archived in `.pre-v1.bak`) | Ephemeral pre-v1 SMS test receipt lookup identity; superseded by `notification_deliveries`. |
| `notification_sms_receipt_lookup_limit` | **Dropped** | Ephemeral local rate-limit counter; resets safely on upgrade. |
| `compose_tickets_v1` | **Dropped** | Short-lived isolated preview execution tickets; expired/ephemeral. |
| `native_setup_attempts` | **Dropped** (archived in `.pre-v1.bak`) | Pre-v1 native Nginx preflight scratch records; v1 records operations via `audit_entries`. |
| `ssh_verification_eligibility_records` | **Dropped** (archived in `.pre-v1.bak`) | Pre-v1 loopback SSH eligibility scratch records; superseded by v1 audit trail. |
| `postgres_backup_publications` | **Dropped** (archived in `.pre-v1.bak`) | Pre-v1 publication receipts; v1 stores `sha256` + `verify_outcome` directly on `backup_records`. |
| `ce_sessions` | **Dropped** | Retired CE-preview isolated sessions; active users re-authenticate cleanly on v1 `sessions`. |

5. **Verification & Atomic Cutover**:
   - Run `PRAGMA integrity_check;` and `PRAGMA foreign_key_check;` on `opshub.v1.db` and `metrics.db`.
   - Sync and atomically `os.Rename("opshub.v1.db", "opshub.db")` (removing stale `-wal`/`-shm` sidecars from the old DB).

---

## 3. gRPC Proto Additions Proposal (`opshub.agent.v1`)

All extensions are strictly additive on existing proto3 files, preserving every existing field tag and RPC signature.

### 3.1 `agent.proto` Additions (mTLS Bootstrap/Rotation, Capabilities & Multi-Mount Metrics)

Existing tags preserved:
- `HostInfo`: `1..11` -> **new tag `12` (`capabilities`)**
- `RegisterRequest`: `1..2` -> **new tag `3` (`csr_pem`)**
- `RegisterResponse`: `1..2` -> **new tags `3..6`**
- `ConnectResponse.payload`: `1` (`welcome`) -> **new tag `2` (`rotate_cert`)**
- `Metrics`: `1..17` -> **new tags `18..19`**

> **Concurrency Requirement on `AgentService.Connect`**: gRPC `ServerStream.Send` is **not goroutine-safe**. The server Hub MUST serialize all outbound `ConnectResponse` messages (`Welcome` and asynchronous `RotateCertNotice`) through a single dedicated per-connection writer goroutine or send mutex so concurrent heartbeats/rotation triggers never race on `stream.Send`.

```protobuf
service AgentService {
  // Existing RPCs unchanged:
  // rpc Register(RegisterRequest) returns (RegisterResponse);
  // rpc Connect(stream ConnectRequest) returns (stream ConnectResponse);
  // rpc Tunnel(stream TunnelRequest) returns (stream TunnelResponse);

  // NEW: RotateCertificate lets an authenticated agent submit a fresh Ed25519
  // PKCS#10 CSR and receive a newly signed client certificate.
  // - For mTLS agents: server stages the new leaf pin (dual-pin rollover) and
  //   commits + revokes the previous pin once the agent reconnects with the new cert.
  // - For legacy upgraded agents (Decision D2): first successful RotateCertificate
  //   irreversibly flips mtls_enabled = 1 and clears secret_hash = '' upon mTLS reconnect.
  rpc RotateCertificate(RotateCertificateRequest) returns (RotateCertificateResponse);
}

// Addition to HostInfo (existing 1..11 untouched)
//   repeated string capabilities = 12;
//   e.g. ["mtls", "systemd", "firewall", "runtime", "files_v2", "backup_s3_direct"]

// Addition to RegisterRequest (existing 1..2 untouched)
//   bytes csr_pem = 3; // Ed25519 PKCS#10 CSR generated locally on the host

// Addition to RegisterResponse (existing 1..2 untouched)
//   bytes ca_cert_pem = 3;
//   bytes client_cert_pem = 4;
//   int64 cert_not_after = 5;
//   string cert_fingerprint = 6; // Lowercase hex SHA-256 of leaf DER

message RotateCertificateRequest {
  bytes csr_pem = 1;                // Fresh Ed25519 PKCS#10 CSR PEM
  string current_fingerprint = 2;   // Leaf SHA-256 being rotated (empty on legacy->mTLS upgrade)
}

message RotateCertificateResponse {
  bytes ca_cert_pem = 1;
  bytes client_cert_pem = 2;
  int64 cert_not_after = 3;
  string cert_fingerprint = 4;
}

// Addition to ConnectResponse (existing 1 untouched)
//   oneof payload {
//     Welcome welcome = 1;
//     RotateCertNotice rotate_cert = 2;
//   }

message RotateCertNotice {
  string reason = 1;                // "expiring_soon" | "admin_forced" | "ca_rollover"
  int64 deadline_unix = 2;
}

message DiskMountMetrics {
  string mount_point = 1;           // e.g. "/", "/data", "/var/lib/docker"
  string device = 2;
  string fs_type = 3;
  uint64 used_bytes = 4;
  uint64 total_bytes = 5;
  double inodes_used_percent = 6;
}

// Additions to Metrics (existing 1..17 untouched)
//   repeated DiskMountMetrics disk_mounts = 18;
//   string load_status = 19; // "valid" | "unavailable"
```

---

### 3.2 `control.proto` Additions (Systemd, Firewall, Runtimes, File Power-Tools & Direct Backup Transfer)

> **Terminal Recording Architecture Note (EE `terminal_record`)**: Terminal session recording is implemented **entirely on the control-plane Server** by teeing/intercepting the existing `AgentControlService.Terminal` bidirectional byte stream (`TerminalStart`, `input`, `output`, `resize`, `exit_code`) into an encrypted asciicast/event recorder. **Zero Proto changes are required** for terminal recording.

> **Subprocess Lifecycle & Timeout Guarantee**: Every long-running RPC (`InstallRuntime`, `RemoveRuntime`, `ManageAppInstance`, `CompressFiles`, `ExtractArchive`, `SearchFiles`, `DownloadURL`, `UploadBackupArtifact`, `DownloadBackupArtifact`) accepts `uint32 timeout_seconds` (enforced alongside gRPC context deadline). Any spawned child process MUST run in its own process group (`SysProcAttr{Setpgid: true}` on Linux) and be terminated via `syscall.Kill(-pgid, syscall.SIGKILL)` immediately upon `ctx.Done()` or timeout so no orphan processes survive cancellation.

```protobuf
service AgentControlService {
  // ---- Existing RPCs (unchanged) ----
  // Terminal, ListDir, ReadFile, WriteFile, MakeDir, Rename, Remove, Chmod, Exec, Docker

  // ---- NEW: systemd Service Management ----
  rpc ListSystemdUnits(ListSystemdUnitsRequest) returns (ListSystemdUnitsResponse);
  rpc ControlSystemdUnit(ControlSystemdUnitRequest) returns (ControlSystemdUnitResponse);
  rpc StreamUnitLogs(StreamUnitLogsRequest) returns (stream StreamUnitLogsResponse);

  // ---- NEW: Host Firewall Management (UFW / firewalld / iptables) ----
  rpc GetFirewallStatus(GetFirewallStatusRequest) returns (GetFirewallStatusResponse);
  rpc SetFirewallEnabled(SetFirewallEnabledRequest) returns (SetFirewallEnabledResponse);
  rpc ListFirewallRules(ListFirewallRulesRequest) returns (ListFirewallRulesResponse);
  rpc MutateFirewallRule(MutateFirewallRuleRequest) returns (MutateFirewallRuleResponse);

  // ---- NEW: Multi-Language RuntimeInstaller & AppInstance ----
  rpc InspectRuntimes(InspectRuntimesRequest) returns (InspectRuntimesResponse);
  rpc InstallRuntime(InstallRuntimeRequest) returns (stream InstallRuntimeProgress);
  rpc RemoveRuntime(RemoveRuntimeRequest) returns (RemoveRuntimeResponse);
  rpc ManageAppInstance(ManageAppInstanceRequest) returns (ManageAppInstanceResponse);
  rpc GetAppInstanceStatus(GetAppInstanceStatusRequest) returns (ManageAppInstanceResponse);
  rpc StreamAppLogs(StreamAppLogsRequest) returns (stream StreamAppLogsResponse);

  // ---- NEW: File Archive, Search, Recycle Bin & Remote Download ----
  rpc CompressFiles(CompressFilesRequest) returns (stream FileOpProgress);
  rpc ExtractArchive(ExtractArchiveRequest) returns (stream FileOpProgress);
  rpc SearchFiles(SearchFilesRequest) returns (stream SearchFilesHit);
  rpc TrashFiles(TrashFilesRequest) returns (TrashFilesResponse);
  rpc ListTrash(ListTrashRequest) returns (ListTrashResponse);
  rpc RestoreTrash(RestoreTrashRequest) returns (RestoreTrashResponse);
  rpc EmptyTrash(EmptyTrashRequest) returns (EmptyTrashResponse);
  rpc DownloadURL(DownloadURLRequest) returns (stream FileOpProgress);

  // ---- NEW: Agent Direct S3/Object-Storage Backup Transfer (Decision D3) ----
  rpc UploadBackupArtifact(UploadBackupArtifactRequest) returns (stream BackupTransferProgress);
  rpc DownloadBackupArtifact(DownloadBackupArtifactRequest) returns (stream BackupTransferProgress);
}
```

#### 3.2.1 `systemd` & `journalctl` Messages

- **Validation & Safety**:
  - `unit` MUST match `^[a-zA-Z0-9_][a-zA-Z0-9@_.:-]*\.service$` (cannot begin with `-`).
  - Agent MUST pass `--` before unit arguments in `systemctl` and `journalctl` invocations.
  - Agent built-in self-preservation guard refuses `stop`, `disable`, or `mask` on `opshub-agent.service`, `sshd.service`, and `ssh.service` with `FAILED_PRECONDITION`.
  - `StreamUnitLogsResponse` batches log lines into `repeated UnitLogEntry entries` (max 16 KiB per line; oversized lines are truncated with `truncated = true`).

```protobuf
message SystemdUnit {
  string name = 1;            // e.g. "nginx.service"
  string description = 2;
  string load_state = 3;      // "loaded" | "not-found" | "masked"
  string active_state = 4;    // "active" | "inactive" | "failed" | "activating"
  string sub_state = 5;       // "running" | "dead" | "exited" | "failed"
  string unit_file_state = 6; // "enabled" | "disabled" | "static"
  int32 main_pid = 7;
  uint64 memory_bytes = 8;
  int64 active_enter_ts = 9;  // unix seconds
}

message ListSystemdUnitsRequest {
  string query = 1;
  string state_filter = 2;    // "" | "running" | "stopped" | "failed"
  bool include_static = 3;
}

message ListSystemdUnitsResponse {
  bool systemd_available = 1;
  repeated SystemdUnit units = 2;
}

message ControlSystemdUnitRequest {
  string unit = 1;            // validated ^[a-zA-Z0-9_][a-zA-Z0-9@_.:-]*\.service$
  string action = 2;          // "start" | "stop" | "restart" | "reload" | "enable" | "disable"
}

message ControlSystemdUnitResponse {
  SystemdUnit unit = 1;       // refreshed post-action unit state
}

message StreamUnitLogsRequest {
  string unit = 1;
  uint32 tail_lines = 2;      // default 200, max 5000
  bool follow = 3;
  int64 since_unix = 4;
  string priority = 5;        // optional journalctl -p
}

message UnitLogEntry {
  int64 timestamp_ms = 1;
  string priority = 2;
  string line = 3;            // capped at 16384 bytes
  bool truncated = 4;
}

message StreamUnitLogsResponse {
  repeated UnitLogEntry entries = 1; // batched frames for high-throughput journals
}
```

#### 3.2.2 Firewall Messages (CAS Ruleset Hash + Canonical Tuple Delete + L2 Anti-Lockout)

- `ListFirewallRulesResponse` returns `ruleset_hash` (SHA-256 of canonicalized active ruleset).
- `MutateFirewallRuleRequest` carries `expected_ruleset_hash` (agent returns `ABORTED` if rules changed out-of-band) and deletes rules by canonical 5-tuple `(direction, action, protocol, port_spec, source_cidr, zone)` rather than fragile numeric indexes.
- `force_override_lockout_guard = true` may ONLY be set by the Server after completing the L2 two-step confirmation token + `ChangeGate` flow (Decision D5).

```protobuf
message FirewallRule {
  string id = 1;              // canonical rule key / backend handle
  string direction = 2;       // "in" | "out"
  string action = 3;          // "allow" | "deny" | "reject"
  string protocol = 4;        // "tcp" | "udp" | "any"
  string port_spec = 5;       // "80", "443", "8000:8080", "any"
  string source_cidr = 6;     // "0.0.0.0/0", "::/0", "10.0.0.0/8"
  string zone = 7;            // firewalld zone (e.g. "public")
  string comment = 8;
  bool protects_ssh = 9;      // computed by agent from sshd_config / active sockets
}

message GetFirewallStatusRequest {}

message GetFirewallStatusResponse {
  string backend = 1;             // "ufw" | "firewalld" | "iptables" | "none"
  bool enabled = 2;
  string default_incoming = 3;    // "deny" | "allow" | "reject"
  string default_outgoing = 4;
  repeated uint32 detected_ssh_ports = 5;
  repeated uint32 detected_panel_ports = 6;
  string ruleset_hash = 7;
}

message SetFirewallEnabledRequest {
  bool enabled = 1;
  bool ensure_ssh_allowed = 2;
  repeated uint32 protected_ports = 3;
  string expected_ruleset_hash = 4;
}

message SetFirewallEnabledResponse {
  GetFirewallStatusResponse status = 1;
}

message ListFirewallRulesRequest {
  string zone = 1;
}

message ListFirewallRulesResponse {
  string backend = 1;
  string ruleset_hash = 2;
  repeated FirewallRule rules = 3;
}

message MutateFirewallRuleRequest {
  string operation = 1;           // "add" | "delete"
  FirewallRule rule = 2;          // canonical tuple used for both add and exact delete
  repeated uint32 protected_ports = 3;
  bool force_override_lockout_guard = 4; // Server sets ONLY after L2 confirmation token + ChangeGate
  string expected_ruleset_hash = 5;      // CAS guard; mismatch returns ABORTED
}

message MutateFirewallRuleResponse {
  bool applied = 1;
  string warning = 2;
  string ruleset_hash = 3;
  repeated FirewallRule rules = 4;
}
```

#### 3.2.3 Multi-Language `RuntimeInstaller` & `AppInstance` Messages

- **No Shell Injection**: `AppInstanceSpec` uses `repeated string start_argv = 7` (never a raw shell string). Agent validates `name`, `root_dir`, `run_as_user`, `start_argv`, and `env` keys/values strictly rejecting `\r`, `\n`, and `\x00` (preventing systemd unit directive injection).
- **Minimal Secret Exposure**: `GetAppInstanceStatus` queries status/metrics using only `(instance_id, mode, runtime_ref)` without transmitting sensitive `env` secrets over the tunnel; `ManageAppInstance` only requires `spec.env` on `deploy`.

```protobuf
message InstalledRuntime {
  string language = 1;        // "php" | "node" | "python" | "java"
  string version = 2;
  string mode = 3;            // "docker" | "native"
  string path_or_image = 4;
  repeated string extensions = 5;
  bool healthy = 6;
}

message InspectRuntimesRequest {
  string language = 1;        // empty = all 4 languages
}

message InspectRuntimesResponse {
  bool docker_available = 1;
  repeated InstalledRuntime runtimes = 2;
}

message InstallRuntimeRequest {
  string language = 1;        // "php" | "node" | "python" | "java"
  string version = 2;
  string mode = 3;            // "docker" | "native" (no host source compilation)
  string artifact_url = 4;
  string expected_sha256 = 5; // mandatory SHA-256 verification for native downloads
  repeated string php_extensions = 6;
  uint32 timeout_seconds = 7; // default 600
}

message InstallRuntimeProgress {
  string stage = 1;           // "downloading" | "verifying" | "extracting" | "pulling" | "ready" | "error"
  uint32 percent = 2;         // 0..100
  string message = 3;
  InstalledRuntime runtime = 4;
}

message RemoveRuntimeRequest {
  string language = 1;
  string version = 2;
  string mode = 3;            // "docker" | "native"
  string path_or_image = 4;
  uint32 timeout_seconds = 5; // default 120
}

message RemoveRuntimeResponse {
  bool removed = 1;
  string message = 2;
}

message AppInstanceSpec {
  string instance_id = 1;
  string name = 2;            // forbidden: \r, \n, \x00
  string language = 3;        // "php" | "node" | "python" | "java"
  string runtime_version = 4;
  string mode = 5;            // "docker" | "native"
  string root_dir = 6;        // absolute host path; forbidden: \r, \n, \x00
  repeated string start_argv = 7; // argv[0] + args (no shell interpolation!)
  uint32 listen_port = 8;
  map<string, string> env = 9;    // populated on "deploy" only; forbidden: \r, \n, \x00
  string runtime_path_or_image = 10;
  string run_as_user = 11;        // forbidden: \r, \n, \x00
}

message ManageAppInstanceRequest {
  string action = 1;          // "deploy" | "start" | "stop" | "restart" | "delete"
  AppInstanceSpec spec = 2;
  uint32 timeout_seconds = 3; // default 120
}

message GetAppInstanceStatusRequest {
  string instance_id = 1;
  string mode = 2;            // "docker" | "native"
  string runtime_ref = 3;     // systemd unit name or container name/ID
}

message ManageAppInstanceResponse {
  string status = 1;          // "running" | "stopped" | "error"
  string runtime_ref = 2;
  int32 pid = 3;
  double cpu_percent = 4;
  uint64 mem_bytes = 5;
  string message = 6;
}

message StreamAppLogsRequest {
  string instance_id = 1;
  string mode = 2;            // "docker" | "native"
  string runtime_ref = 3;
  uint32 tail_lines = 4;
  bool follow = 5;
  int64 since_unix = 6;       // optional unix seconds cursor
}

message StreamAppLogsResponse {
  int64 timestamp_ms = 1;
  string stream = 2;          // "stdout" | "stderr"
  bytes data = 3;
}
```

#### 3.2.4 Enhanced File Operations (Archive, Extract, Search, Recycle Bin, SSRF-Safe Download)

```protobuf
message FileOpProgress {
  string stage = 1;           // "running" | "done" | "error"
  uint64 bytes_processed = 2;
  uint64 total_bytes = 3;
  uint32 items_processed = 4;
  string target_path = 5;
  string message = 6;
}

message CompressFilesRequest {
  repeated string source_paths = 1;
  string destination_path = 2; // must end with .zip or .tar.gz
  string format = 3;           // "zip" | "tar.gz"
  uint32 timeout_seconds = 4;  // default 300
}

message ExtractArchiveRequest {
  string archive_path = 1;
  string destination_dir = 2;
  bool overwrite = 3;
  uint64 max_expanded_bytes = 4; // zip-bomb guard (default 4 GiB)
  uint32 max_entries = 5;        // entry count guard (default 100,000)
  uint32 timeout_seconds = 6;    // default 300
  // Agent enforces strict Zip-Slip protection: rejects absolute member paths,
  // ".." traversal, and symlinks/hardlinks escaping destination_dir.
}

message SearchFilesRequest {
  string root_dir = 1;
  string name_pattern = 2;
  string content_query = 3;
  bool case_sensitive = 4;
  uint32 max_depth = 5;          // default 10
  uint32 max_results = 6;        // default 200
  uint64 max_file_bytes = 7;     // skip files larger than cap (default 4 MiB)
  repeated string exclude_globs = 8; // e.g. [".git", "node_modules", "*.bin"]
  bool follow_symlinks = 9;      // default false (strictly non-following unless explicit)
  uint32 timeout_seconds = 10;   // default 60
}

message SearchFilesHit {
  FileInfo info = 1;
  uint32 line_number = 2;
  string line_preview = 3;       // truncated to 256 bytes
}

message TrashItem {
  string id = 1;
  string original_path = 2;
  string trash_path = 3;
  int64 size = 4;
  bool is_dir = 5;
  int64 deleted_at = 6;
}

message TrashFilesRequest {
  repeated string paths = 1;     // rejects protected system paths (/, /etc, /usr, /bin, /sbin, /lib, /proc, /sys, /dev)
}

message TrashFilesResponse {
  repeated TrashItem items = 1;
}

message ListTrashRequest {}

message ListTrashResponse {
  repeated TrashItem items = 1;
  uint64 total_bytes = 2;
}

message RestoreTrashRequest {
  repeated string ids = 1;
  bool overwrite = 2;
}

message RestoreTrashResponse {
  repeated string restored_paths = 1;
}

message EmptyTrashRequest {
  repeated string ids = 1;       // empty = purge all trash items
}

message EmptyTrashResponse {
  uint32 removed_count = 1;
  uint64 freed_bytes = 2;
}

message DownloadURLRequest {
  string url = 1;                // http:// or https:// only
  string destination_path = 2;
  uint64 max_bytes = 3;          // safety cap (default 2 GiB)
  string expected_sha256 = 4;
  uint32 max_redirects = 5;      // default 5; every redirect target re-checked against SSRF policy
  bool allow_private_net = 6;    // default false: blocks loopback/RFC1918/link-local/metadata IPs at dial time
  uint32 timeout_seconds = 7;    // default 300
}
```

#### 3.2.5 Agent Direct S3 / Object-Storage Backup Transfer (Decision D3)

- Built-in Go HTTP client on the Agent — **never invokes `curl` or a shell**.
- Computes/verifies streaming SHA-256 while uploading or downloading without double-buffering in memory.
- Supports single-PUT presigned URLs for artifacts <= 5 GiB, and presigned multipart part URLs (`multipart_part_urls` + `multipart_part_size`) returning per-part ETags so the Server completes S3 `CompleteMultipartUpload` for artifacts > 5 GiB.

```protobuf
message UploadBackupArtifactRequest {
  string local_path = 1;               // regular file on managed host (O_NOFOLLOW)
  string presigned_put_url = 2;        // used for single-part upload (<= 5 GiB)
  map<string, string> headers = 3;     // required signed headers (e.g. Content-Type)
  uint64 max_bytes = 4;                // hard size ceiling
  uint32 timeout_seconds = 5;          // default 1800
  bytes ca_cert_pem = 6;               // optional custom CA for self-signed MinIO/S3
  // Multipart upload extension for artifacts > 5 GiB:
  repeated string multipart_part_urls = 7;
  uint64 multipart_part_size = 8;      // e.g. 64 MiB..5 GiB
}

message DownloadBackupArtifactRequest {
  string presigned_get_url = 1;
  string destination_path = 2;         // written atomically via temp file + rename
  string expected_sha256 = 3;          // mandatory digest check before atomic commit
  uint64 max_bytes = 4;
  uint32 timeout_seconds = 5;          // default 1800
  bytes ca_cert_pem = 6;               // optional custom CA for self-signed MinIO/S3
}

message BackupTransferProgress {
  string stage = 1;                    // "transferring" | "verifying" | "done" | "error"
  uint64 bytes_transferred = 2;
  uint64 total_bytes = 3;
  string sha256 = 4;                   // populated when stage == "done"
  repeated string part_etags = 5;      // 1-to-1 with multipart_part_urls when multipart used
  string message = 6;
}
```

---

## 4. Unified gRPC Status Code Mapping & Wire Compatibility

### 4.1 Unified gRPC Status Codes for All New RPCs

| gRPC Code | Canonical Meaning Across New RPCs | Example Triggers |
|---|---|---|
| `INVALID_ARGUMENT` | Malformed input, regex failure, forbidden control chars | Unit name fails regex; `\r\n\x00` in `AppInstanceSpec`; non-http(s) URL; invalid CIDR |
| `UNAUTHENTICATED` | Missing/invalid/expired enroll token or mTLS client cert | Forged token in `Register`; cert-less call to `Connect`/`Tunnel` on mTLS-enforced host |
| `PERMISSION_DENIED` | Authenticated caller lacks permission or hits hard host safety deny | SSRF blocked private/metadata IP in `DownloadURL`; Zip-Slip traversal; protected trash root (`/etc`, `/`) |
| `FAILED_PRECONDITION` | Host environment or safety precondition not met | `systemd` unavailable; firewall backend `none`; stopping protected `sshd.service`/`opshub-agent.service`; lockout guard triggered without L2 override; SHA-256 mismatch on verify |
| `RESOURCE_EXHAUSTED` | Quota or bounded safety budget exceeded | CE `managed_hosts` quota reached on `Register`; `max_bytes` / `max_expanded_bytes` / `max_entries` exceeded |
| `NOT_FOUND` | Requested unit, file, trash item, runtime, or app instance missing | Unknown unit/container/trash ID |
| `ABORTED` | Optimistic concurrency / CAS conflict | `expected_ruleset_hash` mismatch on `MutateFirewallRule` or `SetFirewallEnabled` |
| `DEADLINE_EXCEEDED` | Operation exceeded `timeout_seconds` or context deadline | Slow runtime download / archive / backup transfer killed via PGID |
| `UNIMPLEMENTED` | Older agent does not implement v1 RPC | Control plane degrades UI gracefully using `HostInfo.capabilities` |
| `INTERNAL` | Unexpected OS/I/O/storage failure | Unhandled filesystem or DB I/O error |

### 4.2 Backward Compatibility & Field Numbering Verification

| Proto File / Message | Existing Field Numbers | New Field Numbers | Breaking Change? | Wire Compatibility Notes |
|---|---|---|---|---|
| `agent.proto` / `HostInfo` | `1..11` | `12` (`capabilities`) | **No** | Pre-v1 agents report empty `capabilities`; server treats as baseline RPC set |
| `agent.proto` / `RegisterRequest` | `1..2` | `3` (`csr_pem`) | **No** | Upgraded pre-v1 agents omit `csr_pem`; fresh v1 installs require `csr_pem` |
| `agent.proto` / `RegisterResponse` | `1..2` | `3..6` | **No** | Proto3 safely ignores unknown fields on older clients |
| `agent.proto` / `ConnectResponse` | `1` (`welcome`) | `2` (`rotate_cert`) | **No** | Emitted only to agents advertising `"mtls"` in `capabilities` via serialized stream sender |
| `agent.proto` / `Metrics` | `1..17` | `18` (`disk_mounts`), `19` (`load_status`) | **No** | Additive fields; missing `load_status` normalized as `"unknown"` |
| `agent.proto` / `AgentService` | 3 RPCs | +1 RPC (`RotateCertificate`) | **No** | Additive RPC |
| `control.proto` / `AgentControlService` | 10 RPCs | +22 RPCs (5 domains) | **No** | Additive RPCs; server inspects `HostInfo.capabilities` & handles `UNIMPLEMENTED` |
