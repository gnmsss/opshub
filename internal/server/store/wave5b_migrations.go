package store

// wave5bHostOpsMigration adds IOPS columns to disk_metrics_1m and creates the
// portable terminal_snippets library table seeded with built-in ops commands.
const wave5bHostOpsMigration = `
ALTER TABLE disk_metrics_1m ADD COLUMN read_iops DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE disk_metrics_1m ADD COLUMN write_iops DOUBLE PRECISION NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS terminal_snippets (
	id          TEXT PRIMARY KEY,
	org_id      TEXT NOT NULL DEFAULT 'default',
	name        TEXT NOT NULL,
	category    TEXT NOT NULL DEFAULT 'general',
	command     TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	is_builtin  INTEGER NOT NULL DEFAULT 0 CHECK (is_builtin IN (0, 1)),
	created_by  TEXT NOT NULL DEFAULT '',
	created_at  BIGINT NOT NULL,
	updated_at  BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_terminal_snippets_org_cat ON terminal_snippets (org_id, category, created_at);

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
`
