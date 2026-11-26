-- OpsHub PostgreSQL 16 Canonical Baseline Schema (v1 + Wave 4A Foundations)
-- Applied directly on fresh PostgreSQL deployments instead of replaying legacy SQLite table-rebuild migrations.

CREATE FUNCTION db_instances_mysql_backup_revision_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF ((OLD.type='mysql' OR NEW.type='mysql') AND (
   NEW.server_id IS DISTINCT FROM OLD.server_id OR NEW.type IS DISTINCT FROM OLD.type OR
   NEW.mode IS DISTINCT FROM OLD.mode OR NEW.container IS DISTINCT FROM OLD.container OR
   NEW.host IS DISTINCT FROM OLD.host OR NEW.port IS DISTINCT FROM OLD.port OR
   NEW.username IS DISTINCT FROM OLD.username OR NEW.password IS DISTINCT FROM OLD.password
 )) THEN
  UPDATE db_instances SET mysql_backup_revision=OLD.mysql_backup_revision+1 WHERE id=NEW.id;
END IF;
RETURN NEW;
END;
$$;
CREATE FUNCTION db_instances_postgres_backup_revision_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF ((OLD.type='postgres' OR NEW.type='postgres') AND (
   NEW.server_id IS DISTINCT FROM OLD.server_id OR NEW.type IS DISTINCT FROM OLD.type OR
   NEW.mode IS DISTINCT FROM OLD.mode OR NEW.container IS DISTINCT FROM OLD.container OR
   NEW.host IS DISTINCT FROM OLD.host OR NEW.port IS DISTINCT FROM OLD.port OR
   NEW.username IS DISTINCT FROM OLD.username OR NEW.password IS DISTINCT FROM OLD.password
 )) THEN
  UPDATE db_instances SET postgres_backup_revision=OLD.postgres_backup_revision+1 WHERE id=NEW.id;
END IF;
RETURN NEW;
END;
$$;
CREATE FUNCTION native_setup_history_retained_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
RAISE EXCEPTION 'native setup history retained';
RETURN OLD;
END;
$$;
CREATE FUNCTION native_setup_immutable_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF (NEW.sequence<>OLD.sequence OR NEW.id<>OLD.id OR NEW.server_id<>OLD.server_id OR NEW.actor_id<>OLD.actor_id OR NEW.session_hash<>OLD.session_hash OR NEW.token_hash<>OLD.token_hash OR NEW.config_sha256<>OLD.config_sha256 OR NEW.http_port<>OLD.http_port OR NEW.https_port<>OLD.https_port OR NEW.base_dir<>OLD.base_dir OR NEW.prepare_audit_id<>OLD.prepare_audit_id OR NEW.previous_id<>OLD.previous_id OR NEW.previous_status<>OLD.previous_status OR NEW.created_at<>OLD.created_at OR NEW.expires_at<>OLD.expires_at
 OR NOT ((OLD.status='prepared' AND NEW.status='reserved' AND OLD.execute_audit_id=0 AND NEW.execute_audit_id>0)
 OR (OLD.status='reserved' AND NEW.status IN('dispatching','not_started','unknown') AND NEW.execute_audit_id=OLD.execute_audit_id)
 OR (OLD.status='dispatching' AND NEW.status IN('completed','needs_review','unknown') AND NEW.execute_audit_id=OLD.execute_audit_id))) THEN
  RAISE EXCEPTION 'invalid native setup transition';
END IF;
RETURN NEW;
END;
$$;
CREATE FUNCTION notification_aliyun_witness_required_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF (NEW.status='accepted' AND OLD.requires_aliyun_identity=1
  AND NOT EXISTS(SELECT 1 FROM notification_aliyun_attempt_identity WHERE attempt_id=OLD.id)) THEN
  RAISE EXCEPTION 'Aliyun submission identity required';
END IF;
RETURN NEW;
END;
$$;
CREATE FUNCTION notification_channel_capacity_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF ((SELECT count(*) FROM notification_channels)>=100) THEN
  RAISE EXCEPTION 'notification capacity reached';
END IF;
RETURN NEW;
END;
$$;
CREATE FUNCTION notification_channel_revision_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF (NEW.id<>OLD.id OR NEW.provider<>OLD.provider OR NEW.schema_version<>OLD.schema_version OR NEW.created_at<>OLD.created_at OR NEW.revision<>OLD.revision+1) THEN
  RAISE EXCEPTION 'notification identity or revision invalid';
END IF;
RETURN NEW;
END;
$$;
CREATE FUNCTION notification_tencent_witness_required_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF (NEW.status='accepted' AND OLD.requires_tencent_identity=1
  AND NOT EXISTS(SELECT 1 FROM notification_tencent_attempt_identity WHERE attempt_id=OLD.id)) THEN
  RAISE EXCEPTION 'Tencent submission identity required';
END IF;
RETURN NEW;
END;
$$;
CREATE FUNCTION notification_test_capacity_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF ((SELECT count(*) FROM notification_test_deliveries)>=1000) THEN
  RAISE EXCEPTION 'notification test capacity reached';
END IF;
RETURN NEW;
END;
$$;
CREATE FUNCTION postgres_backup_success_requires_evidence_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF (NEW.status='success'
  AND EXISTS(SELECT 1 FROM postgres_backup_publications
             WHERE record_id=OLD.id AND (archive_bytes<>NEW.size OR archive_location<>NEW.location OR archive_sha256=''))) THEN
  RAISE EXCEPTION 'PostgreSQL publish evidence required';
END IF;
RETURN NEW;
END;
$$;
CREATE FUNCTION server_mode_immutable_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF (NEW.mode<>OLD.mode) THEN
  RAISE EXCEPTION 'server mode immutable';
END IF;
RETURN NEW;
END;
$$;
CREATE FUNCTION ssh_connection_mode_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF (NOT EXISTS(SELECT 1 FROM servers WHERE id=NEW.server_id AND mode='ssh')) THEN
  RAISE EXCEPTION 'SSH server required';
END IF;
RETURN NEW;
END;
$$;
CREATE FUNCTION ssh_connection_revision_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF (NEW.server_id<>OLD.server_id OR NEW.created_at<>OLD.created_at OR NEW.revision<>OLD.revision+1) THEN
  RAISE EXCEPTION 'SSH revision invalid';
END IF;
RETURN NEW;
END;
$$;
CREATE FUNCTION ssh_eligibility_immutable_update_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
RAISE EXCEPTION 'eligibility records immutable';
RETURN NEW;
END;
$$;
CREATE FUNCTION ssh_server_no_agent_secret_insert_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF (NEW.mode='ssh' AND NEW.secret_hash<>'') THEN
  RAISE EXCEPTION 'SSH cannot have agent secret';
END IF;
RETURN NEW;
END;
$$;
CREATE FUNCTION ssh_server_no_agent_secret_update_fn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
IF (NEW.mode='ssh' AND NEW.secret_hash<>'') THEN
  RAISE EXCEPTION 'SSH cannot have agent secret';
END IF;
RETURN NEW;
END;
$$;
CREATE TABLE acme_accounts (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    directory_url text NOT NULL,
    email text DEFAULT ''::text NOT NULL,
    account_uri text DEFAULT ''::text NOT NULL,
    account_key_enc text NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    key_version bigint DEFAULT 1 NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT acme_accounts_key_version_check CHECK ((key_version > 0)),
    CONSTRAINT acme_accounts_revision_check CHECK ((revision > 0))
);
CREATE TABLE agent_certificates (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    server_id text NOT NULL,
    authority_id text NOT NULL,
    serial text NOT NULL,
    fingerprint_sha256 text NOT NULL,
    cert_pem text NOT NULL,
    state text NOT NULL,
    revoke_reason text DEFAULT ''::text NOT NULL,
    not_before bigint NOT NULL,
    not_after bigint NOT NULL,
    revoked_at bigint DEFAULT 0 NOT NULL,
    created_at bigint NOT NULL,
    CONSTRAINT agent_certificates_state_check CHECK ((state = ANY (ARRAY['active'::text, 'rotating'::text, 'revoked'::text, 'expired'::text])))
);
CREATE TABLE alert_events (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    rule_id text DEFAULT ''::text NOT NULL,
    rule_name text DEFAULT ''::text NOT NULL,
    server_id text DEFAULT ''::text NOT NULL,
    server_name text DEFAULT ''::text NOT NULL,
    target_ref text DEFAULT ''::text NOT NULL,
    severity text DEFAULT 'warning'::text NOT NULL,
    state text DEFAULT 'firing'::text NOT NULL,
    current_value double precision DEFAULT 0 NOT NULL,
    threshold_value double precision DEFAULT 0 NOT NULL,
    message text DEFAULT ''::text NOT NULL,
    fired_at bigint DEFAULT 0 NOT NULL,
    resolved_at bigint DEFAULT 0 NOT NULL,
    last_notified_at bigint DEFAULT 0 NOT NULL,
    delivery_status text DEFAULT 'no_channel'::text NOT NULL,
    delivery_error text DEFAULT ''::text NOT NULL,
    CONSTRAINT alert_events_delivery_status_check CHECK ((delivery_status = ANY (ARRAY['sent'::text, 'failed'::text, 'no_channel'::text]))),
    CONSTRAINT alert_events_severity_check CHECK ((severity = ANY (ARRAY['critical'::text, 'warning'::text, 'info'::text]))),
    CONSTRAINT alert_events_state_check CHECK ((state = ANY (ARRAY['firing'::text, 'resolved'::text])))
);
CREATE TABLE alert_rules (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    name text NOT NULL,
    metric_type text NOT NULL,
    operator text DEFAULT 'gte'::text NOT NULL,
    threshold double precision DEFAULT 0 NOT NULL,
    duration_seconds bigint DEFAULT 0 NOT NULL,
    silence_seconds bigint DEFAULT 900 NOT NULL,
    severity text DEFAULT 'warning'::text NOT NULL,
    notify_on_recovery bigint DEFAULT 1 NOT NULL,
    channel_ids_json text DEFAULT '[]'::text NOT NULL,
    scope_json text DEFAULT '{}'::text NOT NULL,
    enabled bigint DEFAULT 1 NOT NULL,
    builtin bigint DEFAULT 0 NOT NULL,
    created_at bigint DEFAULT 0 NOT NULL,
    updated_at bigint DEFAULT 0 NOT NULL,
    CONSTRAINT alert_rules_builtin_check CHECK ((builtin = ANY (ARRAY[(0)::bigint, (1)::bigint]))),
    CONSTRAINT alert_rules_enabled_check CHECK ((enabled = ANY (ARRAY[(0)::bigint, (1)::bigint]))),
    CONSTRAINT alert_rules_metric_type_check CHECK ((metric_type = ANY (ARRAY['cpu'::text, 'memory'::text, 'disk'::text, 'load'::text, 'host_offline'::text, 'container_exit'::text, 'backup_failed'::text, 'ssl_expiring'::text]))),
    CONSTRAINT alert_rules_notify_on_recovery_check CHECK ((notify_on_recovery = ANY (ARRAY[(0)::bigint, (1)::bigint]))),
    CONSTRAINT alert_rules_operator_check CHECK ((operator = ANY (ARRAY['gt'::text, 'gte'::text, 'lt'::text, 'lte'::text, 'eq'::text]))),
    CONSTRAINT alert_rules_severity_check CHECK ((severity = ANY (ARRAY['critical'::text, 'warning'::text, 'info'::text])))
);
CREATE TABLE app_instances (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    server_id text NOT NULL,
    name text NOT NULL,
    language text NOT NULL,
    runtime_version text NOT NULL,
    mode text NOT NULL,
    root_dir text NOT NULL,
    start_argv_json text DEFAULT '[]'::text NOT NULL,
    port bigint DEFAULT 0 NOT NULL,
    env_enc text DEFAULT ''::text NOT NULL,
    run_as_user text DEFAULT ''::text NOT NULL,
    auto_restart bigint DEFAULT 1 NOT NULL,
    status text DEFAULT 'stopped'::text NOT NULL,
    pid_or_container_id text DEFAULT ''::text NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    key_version bigint DEFAULT 1 NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT app_instances_auto_restart_check CHECK ((auto_restart = ANY (ARRAY[(0)::bigint, (1)::bigint]))),
    CONSTRAINT app_instances_key_version_check CHECK ((key_version > 0)),
    CONSTRAINT app_instances_language_check CHECK ((language = ANY (ARRAY['php'::text, 'node'::text, 'python'::text, 'java'::text]))),
    CONSTRAINT app_instances_mode_check CHECK ((mode = ANY (ARRAY['docker'::text, 'native'::text]))),
    CONSTRAINT app_instances_revision_check CHECK ((revision > 0)),
    CONSTRAINT app_instances_status_check CHECK ((status = ANY (ARRAY['running'::text, 'stopped'::text, 'starting'::text, 'error'::text])))
);
CREATE TABLE audit_entries (
    id bigint NOT NULL,
    created_at bigint NOT NULL,
    actor_id bigint NOT NULL,
    username text NOT NULL,
    action text NOT NULL,
    target text NOT NULL,
    http_status bigint DEFAULT 0 NOT NULL,
    outcome text DEFAULT 'pending'::text NOT NULL,
    finished_at bigint DEFAULT 0 NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    module text DEFAULT ''::text NOT NULL,
    client_ip text DEFAULT ''::text NOT NULL,
    request_id text DEFAULT ''::text NOT NULL,
    metadata_json text DEFAULT '{}'::text NOT NULL,
    CONSTRAINT audit_entries_outcome_check CHECK ((outcome = ANY (ARRAY['pending'::text, 'legacy_recorded'::text, 'response_recorded'::text, 'interrupted'::text])))
);
CREATE SEQUENCE audit_entries_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE audit_entries_id_seq OWNED BY audit_entries.id;
CREATE TABLE backup_jobs (
    id bigint NOT NULL,
    name text NOT NULL,
    server_id text NOT NULL,
    kind text NOT NULL,
    source text NOT NULL,
    storage_id bigint NOT NULL,
    schedule text NOT NULL,
    keep bigint NOT NULL,
    enabled bigint NOT NULL,
    next_run_at bigint DEFAULT 0 NOT NULL,
    last_run_at bigint DEFAULT 0 NOT NULL,
    created_at bigint NOT NULL,
    cron_expr text DEFAULT ''::text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL
);
CREATE SEQUENCE backup_jobs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE backup_jobs_id_seq OWNED BY backup_jobs.id;
CREATE TABLE backup_records (
    id bigint NOT NULL,
    job_id bigint,
    server_id text NOT NULL,
    kind text NOT NULL,
    source text NOT NULL,
    label text NOT NULL,
    storage_id bigint NOT NULL,
    location text DEFAULT ''::text NOT NULL,
    size bigint DEFAULT 0 NOT NULL,
    status text NOT NULL,
    error text DEFAULT ''::text NOT NULL,
    started_at bigint NOT NULL,
    finished_at bigint DEFAULT 0 NOT NULL,
    artifact_sha256 text DEFAULT ''::text NOT NULL,
    storage_revision bigint DEFAULT 0 NOT NULL,
    sha256 text DEFAULT ''::text NOT NULL,
    verify_outcome text DEFAULT ''::text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    CONSTRAINT backup_records_artifact_sha256_check CHECK (((artifact_sha256 = ''::text) OR ((length(artifact_sha256) = 64) AND (ltrim(artifact_sha256, '0123456789abcdef'::text) = ''::text)))),
    CONSTRAINT backup_records_check CHECK ((((storage_revision >= 0) AND (storage_revision <= '9007199254740991'::bigint)) AND (((storage_revision = 0) AND (artifact_sha256 = ''::text)) OR ((storage_revision > 0) AND (artifact_sha256 <> ''::text) AND (status = 'success'::text) AND (error = ''::text) AND (kind = 'dir'::text) AND ((size >= 1) AND (size <= 1073741824)) AND (started_at > 0) AND (finished_at >= started_at) AND (location <> ''::text)))))
);
CREATE SEQUENCE backup_records_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE backup_records_id_seq OWNED BY backup_records.id;
CREATE TABLE backup_storages (
    id bigint NOT NULL,
    name text NOT NULL,
    type text NOT NULL,
    config text NOT NULL,
    created_at bigint NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    CONSTRAINT backup_storages_revision_check CHECK (((revision >= 1) AND (revision <= '9007199254740991'::bigint)))
);
CREATE SEQUENCE backup_storages_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE backup_storages_id_seq OWNED BY backup_storages.id;
CREATE TABLE compose_operation_receipts (
    server_id text NOT NULL,
    project text NOT NULL,
    audit_id bigint NOT NULL,
    status text NOT NULL,
    CONSTRAINT compose_operation_receipts_audit_id_check CHECK ((audit_id > 0)),
    CONSTRAINT compose_operation_receipts_project_check CHECK (((length(project) >= 1) AND (length(project) <= 128))),
    CONSTRAINT compose_operation_receipts_status_check CHECK ((status = ANY (ARRAY['unresolved'::text, 'completed'::text])))
);
CREATE TABLE compose_projects (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    server_id text NOT NULL,
    name text NOT NULL,
    work_dir text NOT NULL,
    compose_file text DEFAULT 'docker-compose.yml'::text NOT NULL,
    env_enc text DEFAULT ''::text NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    key_version bigint DEFAULT 1 NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT compose_projects_key_version_check CHECK ((key_version > 0)),
    CONSTRAINT compose_projects_revision_check CHECK ((revision > 0))
);
CREATE TABLE compose_tickets_v1 (
    k text NOT NULL,
    server_id text NOT NULL,
    project text NOT NULL,
    action text NOT NULL,
    actor_id bigint NOT NULL,
    phase text NOT NULL,
    first_use_until bigint NOT NULL,
    retained_until bigint DEFAULT 0 NOT NULL,
    audit_id bigint DEFAULT 0 NOT NULL,
    issuer_session_hash text DEFAULT ''::text NOT NULL,
    CONSTRAINT compose_tickets_v1_action_check CHECK ((action = ANY (ARRAY['up'::text, 'down'::text, 'start'::text, 'stop'::text, 'restart'::text, 'update'::text]))),
    CONSTRAINT compose_tickets_v1_check CHECK ((((phase = 'prepared'::text) AND (retained_until = 0) AND (audit_id = 0)) OR ((phase = 'unresolved'::text) AND (retained_until = 0) AND (audit_id > 0)) OR ((phase = 'completed'::text) AND (retained_until > 0) AND (audit_id > 0)) OR ((phase = 'not_started'::text) AND (retained_until > 0) AND (audit_id = 0)))),
    CONSTRAINT compose_tickets_v1_first_use_until_check CHECK ((first_use_until > 0)),
    CONSTRAINT compose_tickets_v1_issuer_session_hash_check CHECK (((issuer_session_hash = ''::text) OR ((length(issuer_session_hash) = 64) AND (ltrim(issuer_session_hash, '0123456789abcdef'::text) = ''::text)))),
    CONSTRAINT compose_tickets_v1_k_check CHECK ((length(k) = 64)),
    CONSTRAINT compose_tickets_v1_phase_check CHECK ((phase = ANY (ARRAY['prepared'::text, 'unresolved'::text, 'completed'::text, 'not_started'::text]))),
    CONSTRAINT compose_tickets_v1_project_check CHECK (((length(project) >= 1) AND (length(project) <= 128)))
);
CREATE TABLE cron_executions (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    job_id text NOT NULL,
    server_id text NOT NULL,
    trigger text NOT NULL,
    started_at bigint NOT NULL,
    finished_at bigint DEFAULT 0 NOT NULL,
    duration_ms bigint DEFAULT 0 NOT NULL,
    exit_code bigint DEFAULT 0 NOT NULL,
    status text NOT NULL,
    output_text text DEFAULT ''::text NOT NULL,
    CONSTRAINT cron_executions_status_check CHECK ((status = ANY (ARRAY['running'::text, 'succeeded'::text, 'failed'::text]))),
    CONSTRAINT cron_executions_trigger_check CHECK ((trigger = ANY (ARRAY['schedule'::text, 'manual'::text])))
);
CREATE TABLE cron_jobs (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    server_id text NOT NULL,
    name text NOT NULL,
    task_type text NOT NULL,
    cron_expr text NOT NULL,
    timezone text DEFAULT 'UTC'::text NOT NULL,
    payload_json text DEFAULT '{}'::text NOT NULL,
    enabled bigint DEFAULT 1 NOT NULL,
    timeout_seconds bigint DEFAULT 300 NOT NULL,
    last_run_at bigint DEFAULT 0 NOT NULL,
    last_status text DEFAULT ''::text NOT NULL,
    next_run_at bigint DEFAULT 0 NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT cron_jobs_enabled_check CHECK ((enabled = ANY (ARRAY[(0)::bigint, (1)::bigint]))),
    CONSTRAINT cron_jobs_task_type_check CHECK ((task_type = ANY (ARRAY['shell'::text, 'url'::text, 'log_rotate'::text, 'backup_trigger'::text])))
);
CREATE TABLE db_instances (
    id bigint NOT NULL,
    server_id text NOT NULL,
    name text NOT NULL,
    type text NOT NULL,
    mode text NOT NULL,
    container text DEFAULT ''::text NOT NULL,
    host text DEFAULT ''::text NOT NULL,
    port bigint DEFAULT 0 NOT NULL,
    username text DEFAULT ''::text NOT NULL,
    password text DEFAULT ''::text NOT NULL,
    auth_source text DEFAULT ''::text NOT NULL,
    version text DEFAULT ''::text NOT NULL,
    created_at bigint NOT NULL,
    postgres_backup_revision bigint DEFAULT 1 NOT NULL,
    mysql_backup_revision bigint DEFAULT 1 NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    CONSTRAINT db_instances_mysql_backup_revision_check CHECK (((mysql_backup_revision >= 1) AND (mysql_backup_revision <= '9007199254740991'::bigint))),
    CONSTRAINT db_instances_postgres_backup_revision_check CHECK (((postgres_backup_revision >= 1) AND (postgres_backup_revision <= '9007199254740991'::bigint)))
);
CREATE SEQUENCE db_instances_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE db_instances_id_seq OWNED BY db_instances.id;
CREATE TABLE disk_metrics_1m (
    org_id text DEFAULT 'default'::text NOT NULL,
    server_id text NOT NULL,
    ts bigint NOT NULL,
    mount_point text NOT NULL,
    device text DEFAULT ''::text NOT NULL,
    fs_type text DEFAULT ''::text NOT NULL,
    used_bytes bigint DEFAULT 0 NOT NULL,
    total_bytes bigint DEFAULT 0 NOT NULL,
    inodes_used bigint DEFAULT 0 NOT NULL,
    inodes_total bigint DEFAULT 0 NOT NULL,
    read_bytes_rate double precision DEFAULT 0 NOT NULL,
    write_bytes_rate double precision DEFAULT 0 NOT NULL,
    read_iops double precision DEFAULT 0 NOT NULL,
    write_iops double precision DEFAULT 0 NOT NULL
);
CREATE TABLE docker_registries (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    name text NOT NULL,
    server_url text NOT NULL,
    username text DEFAULT ''::text NOT NULL,
    password_enc text DEFAULT ''::text NOT NULL,
    email text DEFAULT ''::text NOT NULL,
    is_default bigint DEFAULT 0 NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    key_version bigint DEFAULT 1 NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT docker_registries_is_default_check CHECK ((is_default = ANY (ARRAY[(0)::bigint, (1)::bigint]))),
    CONSTRAINT docker_registries_key_version_check CHECK ((key_version > 0)),
    CONSTRAINT docker_registries_revision_check CHECK ((revision > 0))
);
CREATE TABLE installed_apps (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    server_id text NOT NULL,
    app_key text NOT NULL,
    name text NOT NULL,
    version text DEFAULT 'latest'::text NOT NULL,
    compose_project text NOT NULL,
    work_dir text NOT NULL,
    params_enc text DEFAULT ''::text NOT NULL,
    status text DEFAULT 'running'::text NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    key_version bigint DEFAULT 1 NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT installed_apps_key_version_check CHECK ((key_version > 0)),
    CONSTRAINT installed_apps_revision_check CHECK ((revision > 0))
);
CREATE TABLE dns_credentials (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    name text NOT NULL,
    provider text NOT NULL,
    credentials_enc text NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    key_version bigint DEFAULT 1 NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT dns_credentials_key_version_check CHECK ((key_version > 0)),
    CONSTRAINT dns_credentials_provider_check CHECK ((provider = ANY (ARRAY['aliyun'::text, 'dnspod'::text, 'cloudflare'::text]))),
    CONSTRAINT dns_credentials_revision_check CHECK ((revision > 0))
);
CREATE TABLE enroll_tokens (
    token_hash text NOT NULL,
    created_by bigint NOT NULL,
    expires_at bigint NOT NULL,
    used_at bigint
);
CREATE TABLE file_trash_records (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    server_id text NOT NULL,
    original_path text NOT NULL,
    trash_path text NOT NULL,
    is_dir bigint DEFAULT 0 NOT NULL,
    size_bytes bigint DEFAULT 0 NOT NULL,
    deleted_by text DEFAULT ''::text NOT NULL,
    deleted_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    restored_at bigint DEFAULT 0 NOT NULL,
    CONSTRAINT file_trash_records_is_dir_check CHECK ((is_dir = ANY (ARRAY[(0)::bigint, (1)::bigint])))
);
CREATE TABLE firewall_rule_notes (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    server_id text NOT NULL,
    backend text NOT NULL,
    rule_key text NOT NULL,
    comment text DEFAULT ''::text NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT firewall_rule_notes_backend_check CHECK ((backend = ANY (ARRAY['ufw'::text, 'firewalld'::text, 'iptables'::text])))
);
CREATE TABLE ha_agent_routes (
    agent_id text NOT NULL,
    owner_node_id text NOT NULL,
    peer_addr text DEFAULT ''::text NOT NULL,
    epoch bigint DEFAULT 1 NOT NULL,
    lease_expires_at_ms bigint NOT NULL,
    updated_at_ms bigint NOT NULL
);
CREATE TABLE ha_cluster_nodes (
    node_id text NOT NULL,
    hostname text DEFAULT ''::text NOT NULL,
    advertise_addr text DEFAULT ''::text NOT NULL,
    version text DEFAULT ''::text NOT NULL,
    last_heartbeat_at_ms bigint NOT NULL,
    is_leader bigint DEFAULT 0 NOT NULL,
    CONSTRAINT ha_cluster_nodes_is_leader_check CHECK ((is_leader = ANY (ARRAY[(0)::bigint, (1)::bigint])))
);
CREATE TABLE ha_leases (
    lease_name text NOT NULL,
    holder_id text NOT NULL,
    expires_at_ms bigint NOT NULL,
    fencing_token bigint DEFAULT 1 NOT NULL,
    updated_at_ms bigint NOT NULL
);
CREATE TABLE lockout_token_jtis (
    jti text NOT NULL,
    expires_at bigint NOT NULL
);
CREATE TABLE metrics (
    server_id text NOT NULL,
    ts bigint NOT NULL,
    cpu real NOT NULL,
    mem_used bigint NOT NULL,
    mem_total bigint NOT NULL,
    disk_used bigint NOT NULL,
    disk_total bigint NOT NULL,
    load1 real NOT NULL,
    load5 real NOT NULL,
    load15 real NOT NULL,
    net_rx_rate real NOT NULL,
    net_tx_rate real NOT NULL,
    cpu_status text DEFAULT 'unknown'::text NOT NULL,
    memory_status text DEFAULT 'unknown'::text NOT NULL,
    disk_status text DEFAULT 'unknown'::text NOT NULL,
    network_status text DEFAULT 'unknown'::text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    CONSTRAINT metrics_cpu_status_check CHECK ((cpu_status = ANY (ARRAY['valid'::text, 'unavailable'::text, 'unknown'::text]))),
    CONSTRAINT metrics_disk_status_check CHECK ((disk_status = ANY (ARRAY['valid'::text, 'unavailable'::text, 'unknown'::text]))),
    CONSTRAINT metrics_memory_status_check CHECK ((memory_status = ANY (ARRAY['valid'::text, 'unavailable'::text, 'unknown'::text]))),
    CONSTRAINT metrics_network_status_check CHECK ((network_status = ANY (ARRAY['valid'::text, 'unavailable'::text, 'unknown'::text])))
);
CREATE TABLE native_setup_attempts (
    sequence bigint NOT NULL,
    id text NOT NULL,
    server_id text NOT NULL,
    actor_id bigint NOT NULL,
    session_hash text NOT NULL,
    token_hash text NOT NULL,
    config_sha256 text NOT NULL,
    http_port bigint NOT NULL,
    https_port bigint NOT NULL,
    base_dir text NOT NULL,
    prepare_audit_id bigint NOT NULL,
    execute_audit_id bigint DEFAULT 0 NOT NULL,
    previous_id text NOT NULL,
    previous_status text NOT NULL,
    status text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    started_at bigint DEFAULT 0 NOT NULL,
    finished_at bigint DEFAULT 0 NOT NULL,
    diagnostic_json text DEFAULT '{}'::text NOT NULL,
    CONSTRAINT native_setup_attempts_status_check CHECK ((status = ANY (ARRAY['prepared'::text, 'reserved'::text, 'dispatching'::text, 'completed'::text, 'not_started'::text, 'needs_review'::text, 'unknown'::text])))
);
CREATE SEQUENCE native_setup_attempts_sequence_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE native_setup_attempts_sequence_seq OWNED BY native_setup_attempts.sequence;
CREATE TABLE notification_aliyun_attempt_identity (
    attempt_id text NOT NULL,
    sealed_identity text NOT NULL,
    CONSTRAINT notification_aliyun_attempt_identity_sealed_identity_check CHECK (((length(sealed_identity) >= 48) AND (length(sealed_identity) <= 2048)))
);
CREATE TABLE notification_channel_test_status (
    channel_id text NOT NULL,
    last_test_at bigint DEFAULT 0 NOT NULL,
    last_test_status text DEFAULT ''::text NOT NULL,
    last_test_error text DEFAULT ''::text NOT NULL,
    CONSTRAINT notification_channel_test_status_last_test_status_check CHECK ((last_test_status = ANY (ARRAY[''::text, 'ok'::text, 'failed'::text])))
);
CREATE TABLE notification_channels (
    id text NOT NULL,
    name text NOT NULL,
    provider text NOT NULL,
    schema_version bigint NOT NULL,
    revision bigint NOT NULL,
    enabled bigint DEFAULT 0 NOT NULL,
    encrypted_config text NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    CONSTRAINT notification_channels_enabled_check CHECK ((enabled = 0)),
    CONSTRAINT notification_channels_encrypted_config_check CHECK (((octet_length(encrypted_config) >= 1) AND (octet_length(encrypted_config) <= 22000))),
    CONSTRAINT notification_channels_id_check CHECK (((length(id) = 16) AND (ltrim(id, '0123456789abcdef'::text) = ''::text))),
    CONSTRAINT notification_channels_name_check CHECK (((octet_length(name) >= 1) AND (octet_length(name) <= 64))),
    CONSTRAINT notification_channels_provider_check CHECK ((provider = ANY (ARRAY['smtp'::text, 'aliyun_sms'::text, 'tencent_sms'::text, 'wecom'::text, 'feishu'::text, 'dingtalk'::text, 'telegram'::text]))),
    CONSTRAINT notification_channels_revision_check CHECK (((revision >= 1) AND (revision <= '9007199254740991'::bigint))),
    CONSTRAINT notification_channels_schema_version_check CHECK ((schema_version = 1))
);
CREATE TABLE notification_sms_receipt_lookup_limit (
    singleton bigint NOT NULL,
    next_at bigint NOT NULL,
    CONSTRAINT notification_sms_receipt_lookup_limit_next_at_check CHECK ((next_at > 0)),
    CONSTRAINT notification_sms_receipt_lookup_limit_singleton_check CHECK ((singleton = 1))
);
CREATE TABLE notification_tencent_attempt_identity (
    attempt_id text NOT NULL,
    sealed_identity text NOT NULL,
    CONSTRAINT notification_tencent_attempt_identity_sealed_identity_check CHECK (((length(sealed_identity) >= 48) AND (length(sealed_identity) <= 2048)))
);
CREATE TABLE notification_test_deliveries (
    sequence bigint NOT NULL,
    id text NOT NULL,
    actor_id bigint NOT NULL,
    channel_id text NOT NULL,
    channel_revision bigint NOT NULL,
    policy_hash text NOT NULL,
    session_hash text NOT NULL,
    token_hash text NOT NULL,
    target_label text NOT NULL,
    target_hint text NOT NULL,
    status text NOT NULL,
    reason text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    started_at bigint DEFAULT 0 NOT NULL,
    finished_at bigint DEFAULT 0 NOT NULL,
    audit_id bigint NOT NULL,
    dispatch_audit_id bigint DEFAULT 0 NOT NULL,
    provider text DEFAULT 'wecom'::text NOT NULL,
    smtp_recipient_hint text DEFAULT ''::text NOT NULL,
    sms_recipient_hint text DEFAULT ''::text NOT NULL,
    sms_sign_name text DEFAULT ''::text NOT NULL,
    sms_template_code text DEFAULT ''::text NOT NULL,
    sms_params_json text DEFAULT ''::text NOT NULL,
    sms_sdk_app_id text DEFAULT ''::text NOT NULL,
    sms_region text DEFAULT ''::text NOT NULL,
    requires_tencent_identity bigint DEFAULT 0 NOT NULL,
    requires_aliyun_identity bigint DEFAULT 0 NOT NULL,
    CONSTRAINT notification_test_deliveries_id_check CHECK (((length(id) = 32) AND (ltrim(id, '0123456789abcdef'::text) = ''::text))),
    CONSTRAINT notification_test_deliveries_policy_hash_check CHECK ((length(policy_hash) = 64)),
    CONSTRAINT notification_test_deliveries_provider_check CHECK ((provider = ANY (ARRAY['wecom'::text, 'feishu'::text, 'dingtalk'::text, 'telegram'::text, 'smtp'::text, 'aliyun_sms'::text, 'tencent_sms'::text]))),
    CONSTRAINT notification_test_deliveries_reason_check CHECK ((reason = ANY (ARRAY['awaiting_confirmation'::text, 'dispatch_started'::text, 'provider_accepted'::text, 'provider_rejected'::text, 'outcome_unknown'::text, 'preflight_rejected'::text, 'process_interrupted'::text]))),
    CONSTRAINT notification_test_deliveries_requires_aliyun_identity_check CHECK ((requires_aliyun_identity = ANY (ARRAY[(0)::bigint, (1)::bigint]))),
    CONSTRAINT notification_test_deliveries_requires_tencent_identity_check CHECK ((requires_tencent_identity = ANY (ARRAY[(0)::bigint, (1)::bigint]))),
    CONSTRAINT notification_test_deliveries_session_hash_check CHECK ((length(session_hash) = 64)),
    CONSTRAINT notification_test_deliveries_status_check CHECK ((status = ANY (ARRAY['prepared'::text, 'sending'::text, 'accepted'::text, 'rejected'::text, 'unknown'::text, 'not_attempted'::text]))),
    CONSTRAINT notification_test_deliveries_token_hash_check CHECK ((length(token_hash) = 64))
);
CREATE SEQUENCE notification_test_deliveries_sequence_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE notification_test_deliveries_sequence_seq OWNED BY notification_test_deliveries.sequence;
CREATE TABLE organizations (
    id text NOT NULL,
    slug text NOT NULL,
    name text NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL
);
CREATE TABLE pki_authorities (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    common_name text NOT NULL,
    cert_pem text NOT NULL,
    key_enc text NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    key_version bigint DEFAULT 1 NOT NULL,
    fingerprint text NOT NULL,
    is_active bigint DEFAULT 1 NOT NULL,
    not_before bigint NOT NULL,
    not_after bigint NOT NULL,
    created_at bigint NOT NULL,
    CONSTRAINT pki_authorities_is_active_check CHECK ((is_active = ANY (ARRAY[(0)::bigint, (1)::bigint]))),
    CONSTRAINT pki_authorities_key_version_check CHECK ((key_version > 0)),
    CONSTRAINT pki_authorities_revision_check CHECK ((revision > 0))
);
CREATE TABLE postgres_backup_publications (
    record_id bigint NOT NULL,
    version bigint NOT NULL,
    instance_revision bigint NOT NULL,
    storage_revision bigint NOT NULL,
    format text NOT NULL,
    archive_location text NOT NULL,
    archive_bytes bigint DEFAULT 0 NOT NULL,
    archive_sha256 text DEFAULT ''::text NOT NULL,
    CONSTRAINT postgres_backup_publications_archive_location_check CHECK (((length(archive_location) >= 1) AND (length(archive_location) <= 4096))),
    CONSTRAINT postgres_backup_publications_check CHECK ((((archive_bytes = 0) AND (archive_sha256 = ''::text)) OR (((archive_bytes >= 1) AND (archive_bytes <= 1073741824)) AND (length(archive_sha256) = 64) AND (ltrim(archive_sha256, '0123456789abcdef'::text) = ''::text)))),
    CONSTRAINT postgres_backup_publications_format_check CHECK ((format = 'pg_dump_plain_gzip'::text)),
    CONSTRAINT postgres_backup_publications_instance_revision_check CHECK (((instance_revision >= 1) AND (instance_revision <= '9007199254740991'::bigint))),
    CONSTRAINT postgres_backup_publications_storage_revision_check CHECK (((storage_revision >= 1) AND (storage_revision <= '9007199254740991'::bigint))),
    CONSTRAINT postgres_backup_publications_version_check CHECK ((version = 1))
);
CREATE TABLE roles (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    name text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    permissions_json text DEFAULT '[]'::text NOT NULL,
    is_system bigint DEFAULT 0 NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT roles_is_system_check CHECK ((is_system = ANY (ARRAY[(0)::bigint, (1)::bigint])))
);
CREATE TABLE runtime_installations (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    server_id text NOT NULL,
    language text NOT NULL,
    version text NOT NULL,
    mode text NOT NULL,
    install_path text DEFAULT ''::text NOT NULL,
    status text DEFAULT 'installed'::text NOT NULL,
    meta_json text DEFAULT '{}'::text NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT runtime_installations_language_check CHECK ((language = ANY (ARRAY['php'::text, 'node'::text, 'python'::text, 'java'::text]))),
    CONSTRAINT runtime_installations_mode_check CHECK ((mode = ANY (ARRAY['docker'::text, 'native'::text]))),
    CONSTRAINT runtime_installations_status_check CHECK ((status = ANY (ARRAY['installing'::text, 'installed'::text, 'failed'::text, 'removing'::text])))
);
CREATE TABLE server_groups (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    name text NOT NULL,
    color text DEFAULT '#6366f1'::text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    sort_order bigint DEFAULT 0 NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL
);
CREATE TABLE server_tags (
    org_id text DEFAULT 'default'::text NOT NULL,
    server_id text NOT NULL,
    tag text NOT NULL
);
CREATE TABLE servers (
    id text NOT NULL,
    name text NOT NULL,
    secret_hash text NOT NULL,
    host_json text DEFAULT '{}'::text NOT NULL,
    created_at bigint NOT NULL,
    last_seen_at bigint,
    mode text DEFAULT 'agent'::text NOT NULL,
    group_id text,
    mtls_enabled bigint DEFAULT 0 NOT NULL,
    active_cert_sha256 text DEFAULT ''::text NOT NULL,
    note text DEFAULT ''::text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    CONSTRAINT servers_mode_check CHECK ((mode = ANY (ARRAY['agent'::text, 'ssh'::text]))),
    CONSTRAINT servers_mtls_enabled_check CHECK ((mtls_enabled = ANY (ARRAY[(0)::bigint, (1)::bigint])))
);
CREATE TABLE sessions (
    token_hash text NOT NULL,
    user_id bigint NOT NULL,
    expires_at bigint NOT NULL,
    created_at bigint NOT NULL,
    id text DEFAULT ''::text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    client_ip text DEFAULT ''::text NOT NULL,
    user_agent text DEFAULT ''::text NOT NULL,
    mfa_verified bigint DEFAULT 0 NOT NULL,
    last_active_at bigint DEFAULT 0 NOT NULL,
    CONSTRAINT sessions_mfa_verified_check CHECK ((mfa_verified = ANY (ARRAY[(0)::bigint, (1)::bigint])))
);
CREATE TABLE settings (
    key text NOT NULL,
    value text NOT NULL
);
CREATE TABLE site_config_revisions (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    site_id bigint NOT NULL,
    config_text text NOT NULL,
    comment text DEFAULT ''::text NOT NULL,
    actor text DEFAULT ''::text NOT NULL,
    created_at bigint NOT NULL
);
CREATE TABLE site_domains (
    org_id text DEFAULT 'default'::text NOT NULL,
    server_id text NOT NULL,
    site_id bigint NOT NULL,
    domain text NOT NULL,
    is_primary bigint DEFAULT 0 NOT NULL,
    created_at bigint DEFAULT 0 NOT NULL,
    CONSTRAINT site_domains_is_primary_check CHECK ((is_primary = ANY (ARRAY[(0)::bigint, (1)::bigint])))
);
CREATE TABLE sites (
    id bigint NOT NULL,
    server_id text NOT NULL,
    name text NOT NULL,
    domains text NOT NULL,
    type text NOT NULL,
    config text NOT NULL,
    cert_issuer text DEFAULT ''::text NOT NULL,
    cert_pem text DEFAULT ''::text NOT NULL,
    key_pem text DEFAULT ''::text NOT NULL,
    cert_domains text DEFAULT '[]'::text NOT NULL,
    cert_not_after bigint DEFAULT 0 NOT NULL,
    cert_auto_renew bigint DEFAULT 1 NOT NULL,
    cert_error text DEFAULT ''::text NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    app_instance_id text DEFAULT ''::text NOT NULL,
    rewrite_preset text DEFAULT ''::text NOT NULL,
    rate_limit_json text DEFAULT ''::text NOT NULL,
    hotlink_json text DEFAULT ''::text NOT NULL,
    default_docs text DEFAULT ''::text NOT NULL,
    cert_challenge_type text DEFAULT ''::text NOT NULL,
    cert_dns_credential_id text DEFAULT ''::text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL
);
CREATE SEQUENCE sites_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE sites_id_seq OWNED BY sites.id;
CREATE TABLE ssh_connections (
    server_id text NOT NULL,
    revision bigint NOT NULL,
    host text NOT NULL,
    port bigint NOT NULL,
    username text NOT NULL,
    auth_type text NOT NULL,
    host_public_key text NOT NULL,
    encrypted_credential text NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    CONSTRAINT ssh_connections_auth_type_check CHECK ((auth_type = ANY (ARRAY['password'::text, 'private_key'::text]))),
    CONSTRAINT ssh_connections_encrypted_credential_check CHECK ((length(encrypted_credential) > 0)),
    CONSTRAINT ssh_connections_port_check CHECK (((port >= 1) AND (port <= 65535))),
    CONSTRAINT ssh_connections_revision_check CHECK ((revision > 0))
);
CREATE TABLE ssh_verification_eligibility_records (
    id bigint NOT NULL,
    actor_id bigint NOT NULL,
    target_id text NOT NULL,
    connection_revision bigint NOT NULL,
    scope_digest text NOT NULL,
    target_digest text NOT NULL,
    checked_at bigint NOT NULL,
    result text NOT NULL,
    CONSTRAINT ssh_verification_eligibility_records_actor_id_check CHECK ((actor_id > 0)),
    CONSTRAINT ssh_verification_eligibility_records_checked_at_check CHECK ((checked_at > 0)),
    CONSTRAINT ssh_verification_eligibility_records_connection_revision_check CHECK ((connection_revision > 0)),
    CONSTRAINT ssh_verification_eligibility_records_result_check CHECK ((result = 'eligibility_checked_no_dispatch'::text)),
    CONSTRAINT ssh_verification_eligibility_records_scope_digest_check CHECK ((length(scope_digest) = 64)),
    CONSTRAINT ssh_verification_eligibility_records_target_digest_check CHECK ((length(target_digest) = 64))
);
CREATE SEQUENCE ssh_verification_eligibility_records_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE ssh_verification_eligibility_records_id_seq OWNED BY ssh_verification_eligibility_records.id;
CREATE TABLE system_settings (
    org_id text DEFAULT 'default'::text NOT NULL,
    key text NOT NULL,
    value text NOT NULL,
    is_secret bigint DEFAULT 0 NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    key_version bigint DEFAULT 1 NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT system_settings_is_secret_check CHECK ((is_secret = ANY (ARRAY[(0)::bigint, (1)::bigint]))),
    CONSTRAINT system_settings_key_version_check CHECK ((key_version > 0)),
    CONSTRAINT system_settings_revision_check CHECK ((revision > 0))
);
CREATE TABLE terminal_snippets (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    name text NOT NULL,
    category text DEFAULT 'general'::text NOT NULL,
    command text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    is_builtin bigint DEFAULT 0 NOT NULL,
    created_by text DEFAULT ''::text NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT terminal_snippets_is_builtin_check CHECK ((is_builtin = ANY (ARRAY[(0)::bigint, (1)::bigint])))
);
CREATE TABLE user_mfa_recovery_codes (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    user_id bigint NOT NULL,
    code_hash text NOT NULL,
    used_at bigint DEFAULT 0 NOT NULL,
    created_at bigint NOT NULL
);
CREATE TABLE user_mfa_secrets (
    user_id bigint NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    method text DEFAULT 'totp'::text NOT NULL,
    secret_enc text NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    key_version bigint DEFAULT 1 NOT NULL,
    last_used_step bigint DEFAULT '-1'::integer NOT NULL,
    verified_at bigint DEFAULT 0 NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT user_mfa_secrets_key_version_check CHECK ((key_version > 0)),
    CONSTRAINT user_mfa_secrets_method_check CHECK ((method = 'totp'::text)),
    CONSTRAINT user_mfa_secrets_revision_check CHECK ((revision > 0))
);
CREATE TABLE user_role_bindings (
    id text NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    user_id bigint NOT NULL,
    role_id text NOT NULL,
    group_id text,
    created_at bigint NOT NULL
);
CREATE TABLE users (
    id bigint NOT NULL,
    username text NOT NULL,
    password_hash text NOT NULL,
    created_at bigint NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL,
    role text DEFAULT 'owner'::text NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    is_admin_seat bigint DEFAULT 1 NOT NULL,
    mfa_enabled bigint DEFAULT 0 NOT NULL,
    display_name text DEFAULT ''::text NOT NULL,
    email text DEFAULT ''::text NOT NULL,
    last_login_at bigint DEFAULT 0 NOT NULL,
    last_login_ip text DEFAULT ''::text NOT NULL,
    updated_at bigint DEFAULT 0 NOT NULL,
    CONSTRAINT users_is_admin_seat_check CHECK ((is_admin_seat = ANY (ARRAY[(0)::bigint, (1)::bigint]))),
    CONSTRAINT users_mfa_enabled_check CHECK ((mfa_enabled = ANY (ARRAY[(0)::bigint, (1)::bigint]))),
    CONSTRAINT users_role_check CHECK ((role = ANY (ARRAY['owner'::text, 'admin'::text, 'operator'::text, 'viewer'::text]))),
    CONSTRAINT users_status_check CHECK ((status = ANY (ARRAY['active'::text, 'disabled'::text, 'locked'::text])))
);
CREATE SEQUENCE users_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE users_id_seq OWNED BY users.id;
CREATE TABLE web_envs (
    server_id text NOT NULL,
    mode text NOT NULL,
    base_dir text NOT NULL,
    http_port bigint NOT NULL,
    https_port bigint NOT NULL,
    nginx_version text DEFAULT ''::text NOT NULL,
    created_at bigint NOT NULL,
    org_id text DEFAULT 'default'::text NOT NULL
);
ALTER TABLE ONLY audit_entries ALTER COLUMN id SET DEFAULT nextval('audit_entries_id_seq'::regclass);
ALTER TABLE ONLY backup_jobs ALTER COLUMN id SET DEFAULT nextval('backup_jobs_id_seq'::regclass);
ALTER TABLE ONLY backup_records ALTER COLUMN id SET DEFAULT nextval('backup_records_id_seq'::regclass);
ALTER TABLE ONLY backup_storages ALTER COLUMN id SET DEFAULT nextval('backup_storages_id_seq'::regclass);
ALTER TABLE ONLY db_instances ALTER COLUMN id SET DEFAULT nextval('db_instances_id_seq'::regclass);
ALTER TABLE ONLY native_setup_attempts ALTER COLUMN sequence SET DEFAULT nextval('native_setup_attempts_sequence_seq'::regclass);
ALTER TABLE ONLY notification_test_deliveries ALTER COLUMN sequence SET DEFAULT nextval('notification_test_deliveries_sequence_seq'::regclass);
ALTER TABLE ONLY sites ALTER COLUMN id SET DEFAULT nextval('sites_id_seq'::regclass);
ALTER TABLE ONLY ssh_verification_eligibility_records ALTER COLUMN id SET DEFAULT nextval('ssh_verification_eligibility_records_id_seq'::regclass);
ALTER TABLE ONLY users ALTER COLUMN id SET DEFAULT nextval('users_id_seq'::regclass);
ALTER TABLE ONLY acme_accounts
    ADD CONSTRAINT acme_accounts_org_id_directory_url_key UNIQUE (org_id, directory_url);
ALTER TABLE ONLY acme_accounts
    ADD CONSTRAINT acme_accounts_pkey PRIMARY KEY (id);
ALTER TABLE ONLY agent_certificates
    ADD CONSTRAINT agent_certificates_fingerprint_sha256_key UNIQUE (fingerprint_sha256);
ALTER TABLE ONLY agent_certificates
    ADD CONSTRAINT agent_certificates_pkey PRIMARY KEY (id);
ALTER TABLE ONLY agent_certificates
    ADD CONSTRAINT agent_certificates_serial_key UNIQUE (serial);
ALTER TABLE ONLY alert_events
    ADD CONSTRAINT alert_events_pkey PRIMARY KEY (id);
ALTER TABLE ONLY alert_rules
    ADD CONSTRAINT alert_rules_pkey PRIMARY KEY (id);
ALTER TABLE ONLY app_instances
    ADD CONSTRAINT app_instances_pkey PRIMARY KEY (id);
ALTER TABLE ONLY app_instances
    ADD CONSTRAINT app_instances_server_id_name_key UNIQUE (server_id, name);
ALTER TABLE ONLY audit_entries
    ADD CONSTRAINT audit_entries_pkey PRIMARY KEY (id);
ALTER TABLE ONLY backup_jobs
    ADD CONSTRAINT backup_jobs_pkey PRIMARY KEY (id);
ALTER TABLE ONLY backup_records
    ADD CONSTRAINT backup_records_pkey PRIMARY KEY (id);
ALTER TABLE ONLY backup_storages
    ADD CONSTRAINT backup_storages_pkey PRIMARY KEY (id);
ALTER TABLE ONLY compose_operation_receipts
    ADD CONSTRAINT compose_operation_receipts_audit_id_key UNIQUE (audit_id);
ALTER TABLE ONLY compose_operation_receipts
    ADD CONSTRAINT compose_operation_receipts_pkey PRIMARY KEY (server_id, project);
ALTER TABLE ONLY compose_projects
    ADD CONSTRAINT compose_projects_pkey PRIMARY KEY (id);
ALTER TABLE ONLY compose_projects
    ADD CONSTRAINT compose_projects_server_id_name_key UNIQUE (server_id, name);
ALTER TABLE ONLY compose_tickets_v1
    ADD CONSTRAINT compose_tickets_v1_pkey PRIMARY KEY (k);
ALTER TABLE ONLY cron_executions
    ADD CONSTRAINT cron_executions_pkey PRIMARY KEY (id);
ALTER TABLE ONLY cron_jobs
    ADD CONSTRAINT cron_jobs_pkey PRIMARY KEY (id);
ALTER TABLE ONLY db_instances
    ADD CONSTRAINT db_instances_pkey PRIMARY KEY (id);
ALTER TABLE ONLY disk_metrics_1m
    ADD CONSTRAINT disk_metrics_1m_pkey PRIMARY KEY (server_id, mount_point, ts);
ALTER TABLE ONLY docker_registries
    ADD CONSTRAINT docker_registries_pkey PRIMARY KEY (id);
ALTER TABLE ONLY docker_registries
    ADD CONSTRAINT docker_registries_org_id_server_url_key UNIQUE (org_id, server_url);
ALTER TABLE ONLY installed_apps
    ADD CONSTRAINT installed_apps_pkey PRIMARY KEY (id);
ALTER TABLE ONLY installed_apps
    ADD CONSTRAINT installed_apps_server_id_compose_project_key UNIQUE (server_id, compose_project);
ALTER TABLE ONLY dns_credentials
    ADD CONSTRAINT dns_credentials_org_id_name_key UNIQUE (org_id, name);
ALTER TABLE ONLY dns_credentials
    ADD CONSTRAINT dns_credentials_pkey PRIMARY KEY (id);
ALTER TABLE ONLY enroll_tokens
    ADD CONSTRAINT enroll_tokens_pkey PRIMARY KEY (token_hash);
ALTER TABLE ONLY file_trash_records
    ADD CONSTRAINT file_trash_records_pkey PRIMARY KEY (id);
ALTER TABLE ONLY firewall_rule_notes
    ADD CONSTRAINT firewall_rule_notes_pkey PRIMARY KEY (id);
ALTER TABLE ONLY firewall_rule_notes
    ADD CONSTRAINT firewall_rule_notes_server_id_backend_rule_key_key UNIQUE (server_id, backend, rule_key);
ALTER TABLE ONLY ha_agent_routes
    ADD CONSTRAINT ha_agent_routes_pkey PRIMARY KEY (agent_id);
ALTER TABLE ONLY ha_cluster_nodes
    ADD CONSTRAINT ha_cluster_nodes_pkey PRIMARY KEY (node_id);
ALTER TABLE ONLY ha_leases
    ADD CONSTRAINT ha_leases_pkey PRIMARY KEY (lease_name);
ALTER TABLE ONLY lockout_token_jtis
    ADD CONSTRAINT lockout_token_jtis_pkey PRIMARY KEY (jti);
ALTER TABLE ONLY metrics
    ADD CONSTRAINT metrics_pkey PRIMARY KEY (server_id, ts);
ALTER TABLE ONLY native_setup_attempts
    ADD CONSTRAINT native_setup_attempts_id_key UNIQUE (id);
ALTER TABLE ONLY native_setup_attempts
    ADD CONSTRAINT native_setup_attempts_pkey PRIMARY KEY (sequence);
ALTER TABLE ONLY native_setup_attempts
    ADD CONSTRAINT native_setup_attempts_prepare_audit_id_key UNIQUE (prepare_audit_id);
ALTER TABLE ONLY native_setup_attempts
    ADD CONSTRAINT native_setup_attempts_token_hash_key UNIQUE (token_hash);
ALTER TABLE ONLY notification_aliyun_attempt_identity
    ADD CONSTRAINT notification_aliyun_attempt_identity_pkey PRIMARY KEY (attempt_id);
ALTER TABLE ONLY notification_channel_test_status
    ADD CONSTRAINT notification_channel_test_status_pkey PRIMARY KEY (channel_id);
ALTER TABLE ONLY notification_channels
    ADD CONSTRAINT notification_channels_pkey PRIMARY KEY (id);
ALTER TABLE ONLY notification_sms_receipt_lookup_limit
    ADD CONSTRAINT notification_sms_receipt_lookup_limit_pkey PRIMARY KEY (singleton);
ALTER TABLE ONLY notification_tencent_attempt_identity
    ADD CONSTRAINT notification_tencent_attempt_identity_pkey PRIMARY KEY (attempt_id);
ALTER TABLE ONLY notification_test_deliveries
    ADD CONSTRAINT notification_test_deliveries_id_key UNIQUE (id);
ALTER TABLE ONLY notification_test_deliveries
    ADD CONSTRAINT notification_test_deliveries_pkey PRIMARY KEY (sequence);
ALTER TABLE ONLY notification_test_deliveries
    ADD CONSTRAINT notification_test_deliveries_token_hash_key UNIQUE (token_hash);
ALTER TABLE ONLY organizations
    ADD CONSTRAINT organizations_pkey PRIMARY KEY (id);
ALTER TABLE ONLY organizations
    ADD CONSTRAINT organizations_slug_key UNIQUE (slug);
ALTER TABLE ONLY pki_authorities
    ADD CONSTRAINT pki_authorities_fingerprint_key UNIQUE (fingerprint);
ALTER TABLE ONLY pki_authorities
    ADD CONSTRAINT pki_authorities_pkey PRIMARY KEY (id);
ALTER TABLE ONLY postgres_backup_publications
    ADD CONSTRAINT postgres_backup_publications_archive_location_key UNIQUE (archive_location);
ALTER TABLE ONLY postgres_backup_publications
    ADD CONSTRAINT postgres_backup_publications_pkey PRIMARY KEY (record_id);
ALTER TABLE ONLY roles
    ADD CONSTRAINT roles_org_id_name_key UNIQUE (org_id, name);
ALTER TABLE ONLY roles
    ADD CONSTRAINT roles_pkey PRIMARY KEY (id);
ALTER TABLE ONLY runtime_installations
    ADD CONSTRAINT runtime_installations_pkey PRIMARY KEY (id);
ALTER TABLE ONLY runtime_installations
    ADD CONSTRAINT runtime_installations_server_id_language_version_mode_key UNIQUE (server_id, language, version, mode);
ALTER TABLE ONLY server_groups
    ADD CONSTRAINT server_groups_org_id_name_key UNIQUE (org_id, name);
ALTER TABLE ONLY server_groups
    ADD CONSTRAINT server_groups_pkey PRIMARY KEY (id);
ALTER TABLE ONLY server_tags
    ADD CONSTRAINT server_tags_pkey PRIMARY KEY (server_id, tag);
ALTER TABLE ONLY servers
    ADD CONSTRAINT servers_pkey PRIMARY KEY (id);
ALTER TABLE ONLY sessions
    ADD CONSTRAINT sessions_pkey PRIMARY KEY (token_hash);
ALTER TABLE ONLY settings
    ADD CONSTRAINT settings_pkey PRIMARY KEY (key);
ALTER TABLE ONLY site_config_revisions
    ADD CONSTRAINT site_config_revisions_pkey PRIMARY KEY (id);
ALTER TABLE ONLY site_domains
    ADD CONSTRAINT site_domains_pkey PRIMARY KEY (site_id, domain);
ALTER TABLE ONLY site_domains
    ADD CONSTRAINT site_domains_server_id_domain_key UNIQUE (server_id, domain);
ALTER TABLE ONLY sites
    ADD CONSTRAINT sites_pkey PRIMARY KEY (id);
ALTER TABLE ONLY sites
    ADD CONSTRAINT sites_server_id_name_key UNIQUE (server_id, name);
ALTER TABLE ONLY ssh_connections
    ADD CONSTRAINT ssh_connections_pkey PRIMARY KEY (server_id);
ALTER TABLE ONLY ssh_verification_eligibility_records
    ADD CONSTRAINT ssh_verification_eligibility_records_pkey PRIMARY KEY (id);
ALTER TABLE ONLY system_settings
    ADD CONSTRAINT system_settings_pkey PRIMARY KEY (org_id, key);
ALTER TABLE ONLY terminal_snippets
    ADD CONSTRAINT terminal_snippets_pkey PRIMARY KEY (id);
ALTER TABLE ONLY user_mfa_recovery_codes
    ADD CONSTRAINT user_mfa_recovery_codes_pkey PRIMARY KEY (id);
ALTER TABLE ONLY user_mfa_recovery_codes
    ADD CONSTRAINT user_mfa_recovery_codes_user_id_code_hash_key UNIQUE (user_id, code_hash);
ALTER TABLE ONLY user_mfa_secrets
    ADD CONSTRAINT user_mfa_secrets_pkey PRIMARY KEY (user_id);
ALTER TABLE ONLY user_role_bindings
    ADD CONSTRAINT user_role_bindings_pkey PRIMARY KEY (id);
ALTER TABLE ONLY users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);
ALTER TABLE ONLY users
    ADD CONSTRAINT users_username_key UNIQUE (username);
ALTER TABLE ONLY web_envs
    ADD CONSTRAINT web_envs_pkey PRIMARY KEY (server_id);
CREATE INDEX backup_records_job ON backup_records USING btree (job_id, started_at);
CREATE INDEX compose_tickets_actor_v1 ON compose_tickets_v1 USING btree (actor_id, phase);
CREATE UNIQUE INDEX compose_tickets_audit_v1 ON compose_tickets_v1 USING btree (audit_id) WHERE (audit_id > 0);
CREATE INDEX idx_agent_certs_server_state ON agent_certificates USING btree (server_id, state);
CREATE INDEX idx_agent_certs_state_expiry ON agent_certificates USING btree (state, not_after);
CREATE INDEX idx_alert_events_org_state ON alert_events USING btree (org_id, state, fired_at);
CREATE INDEX idx_alert_events_rule_target ON alert_events USING btree (rule_id, server_id, target_ref, state);
CREATE INDEX idx_alert_events_server_state ON alert_events USING btree (server_id, state, fired_at);
CREATE INDEX idx_alert_rules_org_enabled ON alert_rules USING btree (org_id, enabled);
CREATE INDEX idx_app_instances_org_server ON app_instances USING btree (org_id, server_id);
CREATE INDEX idx_audit_org_actor_action ON audit_entries USING btree (org_id, actor_id, action, created_at);
CREATE INDEX idx_audit_org_created ON audit_entries USING btree (org_id, created_at);
CREATE INDEX idx_audit_org_module_id ON audit_entries USING btree (org_id, module, id);
CREATE INDEX idx_audit_org_outcome ON audit_entries USING btree (org_id, outcome, created_at);
CREATE INDEX idx_audit_request_id ON audit_entries USING btree (request_id);
CREATE INDEX idx_backup_jobs_org ON backup_jobs USING btree (org_id, server_id);
CREATE INDEX idx_backup_records_org ON backup_records USING btree (org_id, started_at);
CREATE INDEX idx_backup_storages_org ON backup_storages USING btree (org_id);
CREATE INDEX idx_compose_projects_org_server ON compose_projects USING btree (org_id, server_id);
CREATE INDEX idx_cron_exec_job ON cron_executions USING btree (job_id, started_at);
CREATE INDEX idx_cron_exec_org_server ON cron_executions USING btree (org_id, server_id, started_at);
CREATE INDEX idx_cron_jobs_due ON cron_jobs USING btree (enabled, next_run_at);
CREATE INDEX idx_cron_jobs_org_server ON cron_jobs USING btree (org_id, server_id);
CREATE INDEX idx_db_instances_org ON db_instances USING btree (org_id, server_id);
CREATE INDEX idx_disk_metrics_1m_org_ts ON disk_metrics_1m USING btree (org_id, server_id, ts);
CREATE INDEX idx_disk_metrics_1m_ts ON disk_metrics_1m USING btree (ts);
CREATE INDEX idx_docker_registries_org ON docker_registries USING btree (org_id, name);
CREATE INDEX idx_installed_apps_org_server ON installed_apps USING btree (org_id, server_id);
CREATE INDEX idx_installed_apps_org_key ON installed_apps USING btree (org_id, app_key);
CREATE INDEX idx_terminal_snippets_org_cat ON terminal_snippets USING btree (org_id, category, created_at);
CREATE INDEX idx_dns_credentials_org ON dns_credentials USING btree (org_id, provider);
CREATE INDEX idx_file_trash_expires ON file_trash_records USING btree (expires_at);
CREATE INDEX idx_file_trash_server ON file_trash_records USING btree (server_id, deleted_at);
CREATE INDEX idx_ha_agent_routes_expires ON ha_agent_routes USING btree (lease_expires_at_ms);
CREATE INDEX idx_ha_agent_routes_owner ON ha_agent_routes USING btree (owner_node_id, lease_expires_at_ms);
CREATE INDEX idx_ha_cluster_nodes_hb ON ha_cluster_nodes USING btree (last_heartbeat_at_ms);
CREATE INDEX idx_ha_leases_expires ON ha_leases USING btree (expires_at_ms);
CREATE INDEX idx_lockout_token_jtis_exp ON lockout_token_jtis USING btree (expires_at);
CREATE INDEX idx_metrics_org_ts ON metrics USING btree (org_id, ts);
CREATE INDEX idx_metrics_ts ON metrics USING btree (ts);
CREATE INDEX idx_mfa_recovery_org_user ON user_mfa_recovery_codes USING btree (org_id, user_id);
CREATE INDEX idx_notification_channels_org ON notification_channels USING btree (org_id);
CREATE INDEX idx_pki_authorities_org_active ON pki_authorities USING btree (org_id, is_active);
CREATE INDEX idx_runtime_installs_org_server ON runtime_installations USING btree (org_id, server_id);
CREATE INDEX idx_server_groups_org_sort ON server_groups USING btree (org_id, sort_order, name);
CREATE INDEX idx_server_tags_org_tag ON server_tags USING btree (org_id, tag);
CREATE INDEX idx_servers_org ON servers USING btree (org_id, created_at);
CREATE INDEX idx_sessions_user ON sessions USING btree (user_id, expires_at);
CREATE INDEX idx_site_config_revisions_site ON site_config_revisions USING btree (org_id, site_id, created_at);
CREATE INDEX idx_site_domains_org_domain ON site_domains USING btree (org_id, domain);
CREATE INDEX idx_sites_org ON sites USING btree (org_id, server_id);
CREATE INDEX idx_ssh_connections_org ON ssh_connections USING btree (org_id);
CREATE INDEX idx_users_org_seat ON users USING btree (org_id, status, is_admin_seat);
CREATE INDEX idx_web_envs_org ON web_envs USING btree (org_id);
CREATE UNIQUE INDEX native_setup_active ON native_setup_attempts USING btree (server_id) WHERE (status = ANY (ARRAY['reserved'::text, 'dispatching'::text, 'needs_review'::text, 'unknown'::text]));
CREATE UNIQUE INDEX native_setup_execute_audit ON native_setup_attempts USING btree (execute_audit_id) WHERE (execute_audit_id <> 0);
CREATE INDEX native_setup_target ON native_setup_attempts USING btree (server_id, sequence DESC);
CREATE INDEX notification_test_actor ON notification_test_deliveries USING btree (actor_id, created_at);
CREATE UNIQUE INDEX uq_user_role_bindings_group ON user_role_bindings USING btree (org_id, user_id, role_id, group_id) WHERE (group_id IS NOT NULL);
CREATE UNIQUE INDEX uq_user_role_bindings_org ON user_role_bindings USING btree (org_id, user_id, role_id) WHERE (group_id IS NULL);
CREATE TRIGGER db_instances_mysql_backup_revision AFTER UPDATE OF server_id, type, mode, container, host, port, username, password ON db_instances FOR EACH ROW EXECUTE FUNCTION db_instances_mysql_backup_revision_fn();
CREATE TRIGGER db_instances_postgres_backup_revision AFTER UPDATE OF server_id, type, mode, container, host, port, username, password ON db_instances FOR EACH ROW EXECUTE FUNCTION db_instances_postgres_backup_revision_fn();
CREATE TRIGGER native_setup_history_retained BEFORE DELETE ON native_setup_attempts FOR EACH ROW EXECUTE FUNCTION native_setup_history_retained_fn();
CREATE TRIGGER native_setup_immutable BEFORE UPDATE ON native_setup_attempts FOR EACH ROW EXECUTE FUNCTION native_setup_immutable_fn();
CREATE TRIGGER notification_aliyun_witness_required BEFORE UPDATE OF status ON notification_test_deliveries FOR EACH ROW EXECUTE FUNCTION notification_aliyun_witness_required_fn();
CREATE TRIGGER notification_channel_capacity BEFORE INSERT ON notification_channels FOR EACH ROW EXECUTE FUNCTION notification_channel_capacity_fn();
CREATE TRIGGER notification_channel_revision BEFORE UPDATE ON notification_channels FOR EACH ROW EXECUTE FUNCTION notification_channel_revision_fn();
CREATE TRIGGER notification_tencent_witness_required BEFORE UPDATE OF status ON notification_test_deliveries FOR EACH ROW EXECUTE FUNCTION notification_tencent_witness_required_fn();
CREATE TRIGGER notification_test_capacity BEFORE INSERT ON notification_test_deliveries FOR EACH ROW EXECUTE FUNCTION notification_test_capacity_fn();
CREATE TRIGGER postgres_backup_success_requires_evidence BEFORE UPDATE OF status ON backup_records FOR EACH ROW EXECUTE FUNCTION postgres_backup_success_requires_evidence_fn();
CREATE TRIGGER server_mode_immutable BEFORE UPDATE OF mode ON servers FOR EACH ROW EXECUTE FUNCTION server_mode_immutable_fn();
CREATE TRIGGER ssh_connection_mode BEFORE INSERT ON ssh_connections FOR EACH ROW EXECUTE FUNCTION ssh_connection_mode_fn();
CREATE TRIGGER ssh_connection_revision BEFORE UPDATE ON ssh_connections FOR EACH ROW EXECUTE FUNCTION ssh_connection_revision_fn();
CREATE TRIGGER ssh_eligibility_immutable_update BEFORE UPDATE ON ssh_verification_eligibility_records FOR EACH ROW EXECUTE FUNCTION ssh_eligibility_immutable_update_fn();
CREATE TRIGGER ssh_server_no_agent_secret_insert BEFORE INSERT ON servers FOR EACH ROW EXECUTE FUNCTION ssh_server_no_agent_secret_insert_fn();
CREATE TRIGGER ssh_server_no_agent_secret_update BEFORE UPDATE OF secret_hash ON servers FOR EACH ROW EXECUTE FUNCTION ssh_server_no_agent_secret_update_fn();
ALTER TABLE ONLY agent_certificates
    ADD CONSTRAINT agent_certificates_authority_id_fkey FOREIGN KEY (authority_id) REFERENCES pki_authorities(id);
ALTER TABLE ONLY agent_certificates
    ADD CONSTRAINT agent_certificates_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY app_instances
    ADD CONSTRAINT app_instances_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY backup_jobs
    ADD CONSTRAINT backup_jobs_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY backup_jobs
    ADD CONSTRAINT backup_jobs_storage_id_fkey FOREIGN KEY (storage_id) REFERENCES backup_storages(id);
ALTER TABLE ONLY backup_records
    ADD CONSTRAINT backup_records_job_id_fkey FOREIGN KEY (job_id) REFERENCES backup_jobs(id) ON DELETE SET NULL;
ALTER TABLE ONLY backup_records
    ADD CONSTRAINT backup_records_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY backup_records
    ADD CONSTRAINT backup_records_storage_id_fkey FOREIGN KEY (storage_id) REFERENCES backup_storages(id);
ALTER TABLE ONLY compose_operation_receipts
    ADD CONSTRAINT compose_operation_receipts_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY compose_projects
    ADD CONSTRAINT compose_projects_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY compose_tickets_v1
    ADD CONSTRAINT compose_tickets_v1_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY cron_executions
    ADD CONSTRAINT cron_executions_job_id_fkey FOREIGN KEY (job_id) REFERENCES cron_jobs(id) ON DELETE CASCADE;
ALTER TABLE ONLY cron_executions
    ADD CONSTRAINT cron_executions_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY cron_jobs
    ADD CONSTRAINT cron_jobs_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY db_instances
    ADD CONSTRAINT db_instances_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY disk_metrics_1m
    ADD CONSTRAINT disk_metrics_1m_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY enroll_tokens
    ADD CONSTRAINT enroll_tokens_created_by_fkey FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE;
ALTER TABLE ONLY file_trash_records
    ADD CONSTRAINT file_trash_records_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY firewall_rule_notes
    ADD CONSTRAINT firewall_rule_notes_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY installed_apps
    ADD CONSTRAINT installed_apps_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY metrics
    ADD CONSTRAINT metrics_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY notification_aliyun_attempt_identity
    ADD CONSTRAINT notification_aliyun_attempt_identity_attempt_id_fkey FOREIGN KEY (attempt_id) REFERENCES notification_test_deliveries(id) ON DELETE RESTRICT;
ALTER TABLE ONLY notification_channel_test_status
    ADD CONSTRAINT notification_channel_test_status_channel_id_fkey FOREIGN KEY (channel_id) REFERENCES notification_channels(id) ON DELETE CASCADE;
ALTER TABLE ONLY notification_tencent_attempt_identity
    ADD CONSTRAINT notification_tencent_attempt_identity_attempt_id_fkey FOREIGN KEY (attempt_id) REFERENCES notification_test_deliveries(id) ON DELETE RESTRICT;
ALTER TABLE ONLY postgres_backup_publications
    ADD CONSTRAINT postgres_backup_publications_record_id_fkey FOREIGN KEY (record_id) REFERENCES backup_records(id) ON DELETE CASCADE;
ALTER TABLE ONLY roles
    ADD CONSTRAINT roles_org_id_fkey FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE;
ALTER TABLE ONLY runtime_installations
    ADD CONSTRAINT runtime_installations_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY server_groups
    ADD CONSTRAINT server_groups_org_id_fkey FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE;
ALTER TABLE ONLY server_tags
    ADD CONSTRAINT server_tags_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY servers
    ADD CONSTRAINT servers_group_id_fkey FOREIGN KEY (group_id) REFERENCES server_groups(id) ON DELETE SET NULL;
ALTER TABLE ONLY sessions
    ADD CONSTRAINT sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;
ALTER TABLE ONLY site_config_revisions
    ADD CONSTRAINT site_config_revisions_site_id_fkey FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE;
ALTER TABLE ONLY site_domains
    ADD CONSTRAINT site_domains_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY site_domains
    ADD CONSTRAINT site_domains_site_id_fkey FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE;
ALTER TABLE ONLY sites
    ADD CONSTRAINT sites_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY ssh_connections
    ADD CONSTRAINT ssh_connections_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE ONLY user_mfa_recovery_codes
    ADD CONSTRAINT user_mfa_recovery_codes_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;
ALTER TABLE ONLY user_mfa_secrets
    ADD CONSTRAINT user_mfa_secrets_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;
ALTER TABLE ONLY user_role_bindings
    ADD CONSTRAINT user_role_bindings_group_id_fkey FOREIGN KEY (group_id) REFERENCES server_groups(id) ON DELETE CASCADE;
ALTER TABLE ONLY user_role_bindings
    ADD CONSTRAINT user_role_bindings_org_id_fkey FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE;
ALTER TABLE ONLY user_role_bindings
    ADD CONSTRAINT user_role_bindings_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE;
ALTER TABLE ONLY user_role_bindings
    ADD CONSTRAINT user_role_bindings_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;
ALTER TABLE ONLY web_envs
    ADD CONSTRAINT web_envs_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE;

-- Seed rows (idempotent)
INSERT INTO organizations (id, slug, name, created_at, updated_at)
VALUES ('default', 'default', 'Default Organization', 0, 0)
ON CONFLICT (id) DO NOTHING;

INSERT INTO roles (id, org_id, name, description, permissions_json, is_system, created_at, updated_at) VALUES
('role_owner', 'default', 'owner', 'Organization owner with full permissions', '["*"]', 1, 0, 0),
('role_admin', 'default', 'admin', 'Administrator managing users, security, and infrastructure', '["users:*","security:*","audit:read","audit:export","hosts:*","sites:*","docker:*","databases:*","backups:*","cron:*","alerts:*","settings:read","settings:write","auth:self"]', 1, 0, 0),
('role_operator', 'default', 'operator', 'Operator managing hosts and workloads', '["hosts:*","sites:*","docker:*","databases:*","backups:*","cron:*","alerts:*","audit:read","auth:self"]', 1, 0, 0),
('role_viewer', 'default', 'viewer', 'Read-only observer', '["hosts:read","sites:read","docker:read","databases:read","backups:read","cron:read","alerts:read","audit:read","auth:self"]', 1, 0, 0)
ON CONFLICT (id) DO NOTHING;

INSERT INTO backup_storages (name, type, config, created_at)
SELECT '服务器本地', 'server', '{"dir":"/opt/opshub/backups"}', CAST(EXTRACT(EPOCH FROM NOW()) AS BIGINT)
WHERE NOT EXISTS (SELECT 1 FROM backup_storages);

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

INSERT INTO terminal_snippets (id, org_id, name, category, command, description, is_builtin, created_by, created_at, updated_at)
VALUES
('snip_builtin_disk_top', 'default', 'Disk Usage Top 15', 'disk', 'du -h --max-depth=1 / 2>/dev/null | sort -hr | head -n 15', 'Show largest top-level directories by disk usage', 1, 'system', 1700000000, 1700000000),
('snip_builtin_inodes', 'default', 'Filesystem Inodes', 'disk', 'df -hiT', 'Check filesystem inode usage and mount types', 1, 'system', 1700000000, 1700000000),
('snip_builtin_ports', 'default', 'Listening TCP/UDP Ports', 'network', 'ss -tulpn', 'List listening sockets and owning processes', 1, 'system', 1700000000, 1700000000),
('snip_builtin_mem_top', 'default', 'Top Memory Processes', 'system', 'ps aux --sort=-%mem | head -n 20', 'Display top 20 processes by resident memory usage', 1, 'system', 1700000000, 1700000000),
('snip_builtin_systemd_failed', 'default', 'Failed Systemd Units', 'system', 'systemctl --failed --no-pager', 'List systemd services currently in failed state', 1, 'system', 1700000000, 1700000000),
('snip_builtin_journal_err', 'default', 'Recent System Errors', 'logs', 'journalctl -p err -n 50 --no-pager', 'Inspect the latest 50 error-level journal entries', 1, 'system', 1700000000, 1700000000),
('snip_builtin_docker_stats', 'default', 'Docker Container Stats', 'docker', 'docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}"', 'One-shot snapshot of running container CPU, memory, and network IO', 1, 'system', 1700000000, 1700000000),
('snip_builtin_nginx_test', 'default', 'Nginx Syntax Check', 'web', 'nginx -t', 'Validate active Nginx configuration syntax without reloading', 1, 'system', 1700000000, 1700000000)
ON CONFLICT (id) DO NOTHING;
