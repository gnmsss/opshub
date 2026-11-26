package ha

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	platformdb "opshub/internal/platform/db"
)

// SchemaDDL is the single canonical portable DDL for OpsHub's HA tables
// (ha_leases, ha_cluster_nodes, ha_agent_routes). All HA timestamps are stored
// uniformly in Unix milliseconds (*_ms). Reused by store migrations to prevent drift.
const SchemaDDL = `
CREATE TABLE IF NOT EXISTS ha_leases (
	lease_name    TEXT PRIMARY KEY,
	holder_id     TEXT NOT NULL,
	expires_at_ms BIGINT NOT NULL,
	fencing_token BIGINT NOT NULL DEFAULT 1,
	updated_at_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ha_leases_expires ON ha_leases (expires_at_ms);

CREATE TABLE IF NOT EXISTS ha_cluster_nodes (
	node_id              TEXT PRIMARY KEY,
	hostname             TEXT NOT NULL DEFAULT '',
	advertise_addr       TEXT NOT NULL DEFAULT '',
	version              TEXT NOT NULL DEFAULT '',
	last_heartbeat_at_ms BIGINT NOT NULL,
	is_leader            INTEGER NOT NULL DEFAULT 0 CHECK (is_leader IN (0, 1))
);
CREATE INDEX IF NOT EXISTS idx_ha_cluster_nodes_hb ON ha_cluster_nodes (last_heartbeat_at_ms);

CREATE TABLE IF NOT EXISTS ha_agent_routes (
	agent_id            TEXT PRIMARY KEY,
	owner_node_id       TEXT NOT NULL,
	peer_addr           TEXT NOT NULL DEFAULT '',
	epoch               BIGINT NOT NULL DEFAULT 1,
	lease_expires_at_ms BIGINT NOT NULL,
	updated_at_ms       BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ha_agent_routes_owner ON ha_agent_routes (owner_node_id, lease_expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_ha_agent_routes_expires ON ha_agent_routes (lease_expires_at_ms);
`

// DBConfig configures a database-backed LeaderElector (PostgreSQL HA or
// portable SQLite in tests).
type DBConfig struct {
	NodeID        string
	LeaseTTL      time.Duration
	RenewInterval time.Duration
	RetryInterval time.Duration
	Logger        *slog.Logger
	Now           func() time.Time
}

// DBElector implements LeaderElector, ClusterRegistry, and AgentRouteRegistry
// using portable atomic compare-and-renew SQL on ha_leases, ha_cluster_nodes,
// and ha_agent_routes, plus pinned-connection PostgreSQL advisory-lock helpers.
type DBElector struct {
	db            *platformdb.DB
	nodeID        string
	leaseTTL      time.Duration
	renewInterval time.Duration
	retryInterval time.Duration
	log           *slog.Logger
	now           func() time.Time

	mu      sync.RWMutex
	leaders map[string]bool
}

var (
	_ LeaderElector      = (*DBElector)(nil)
	_ ClusterRegistry    = (*DBElector)(nil)
	_ AgentRouteRegistry = (*DBElector)(nil)
)

// NewDBElector constructs a database-backed HA leader elector.
func NewDBElector(db *platformdb.DB, cfg DBConfig) *DBElector {
	nodeID := strings.TrimSpace(cfg.NodeID)
	if nodeID == "" {
		nodeID = DefaultNodeID()
	}
	ttl := cfg.LeaseTTL
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	renew := cfg.RenewInterval
	if renew <= 0 {
		renew = ttl / 3
		if renew < 100*time.Millisecond {
			renew = 100 * time.Millisecond
		}
	}
	retry := cfg.RetryInterval
	if retry <= 0 {
		retry = 2 * time.Second
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &DBElector{
		db:            db,
		nodeID:        nodeID,
		leaseTTL:      ttl,
		renewInterval: renew,
		retryInterval: retry,
		log:           log,
		now:           nowFn,
		leaders:       make(map[string]bool),
	}
}

// EnsureSchema creates ha_leases, ha_cluster_nodes, and ha_agent_routes if they do not exist.
func (e *DBElector) EnsureSchema(ctx context.Context) error {
	ddl := platformdb.TranslateDDL(e.db.Dialect(), SchemaDDL)
	_, err := e.db.ExecContext(ctx, ddl)
	return err
}

func (e *DBElector) NodeID() string { return e.nodeID }

// AcquireLease atomically claims lease name if it is unclaimed, already held by
// this node, or expired. On PostgreSQL, timestamps are computed on the database
// server via clock_timestamp() to eliminate multi-replica clock-skew split-brain.
func (e *DBElector) AcquireLease(ctx context.Context, name string, ttl time.Duration) (Lease, bool, error) {
	if strings.TrimSpace(name) == "" {
		return Lease{}, false, fmt.Errorf("ha: lease name is required")
	}
	if ttl <= 0 {
		ttl = e.leaseTTL
	}
	ttlMs := ttl.Milliseconds()
	if ttlMs <= 0 {
		ttlMs = 1
	}

	var token, storedExpMs, dbNowMs int64
	var err error
	if e.db.Dialect() == platformdb.DialectPostgres {
		const pgUpsertQ = `
			WITH now_ts AS (
				SELECT FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT AS now_ms
			)
			INSERT INTO ha_leases (lease_name, holder_id, expires_at_ms, fencing_token, updated_at_ms)
			SELECT ?, ?, now_ts.now_ms + ?, 1, now_ts.now_ms FROM now_ts
			ON CONFLICT (lease_name) DO UPDATE SET
				holder_id     = EXCLUDED.holder_id,
				expires_at_ms = EXCLUDED.expires_at_ms,
				fencing_token = ha_leases.fencing_token + 1,
				updated_at_ms = EXCLUDED.updated_at_ms
			WHERE ha_leases.holder_id = EXCLUDED.holder_id
			   OR ha_leases.expires_at_ms <= EXCLUDED.updated_at_ms
			RETURNING fencing_token, expires_at_ms, updated_at_ms`
		err = e.db.QueryRowContext(ctx, pgUpsertQ, name, e.nodeID, ttlMs).Scan(&token, &storedExpMs, &dbNowMs)
	} else {
		now := e.now().UTC()
		nowMs := now.UnixMilli()
		expMs := nowMs + ttlMs
		const sqliteUpsertQ = `
			INSERT INTO ha_leases (lease_name, holder_id, expires_at_ms, fencing_token, updated_at_ms)
			VALUES (?, ?, ?, 1, ?)
			ON CONFLICT (lease_name) DO UPDATE SET
				holder_id     = EXCLUDED.holder_id,
				expires_at_ms = EXCLUDED.expires_at_ms,
				fencing_token = ha_leases.fencing_token + 1,
				updated_at_ms = EXCLUDED.updated_at_ms
			WHERE ha_leases.holder_id = EXCLUDED.holder_id
			   OR ha_leases.expires_at_ms <= EXCLUDED.updated_at_ms
			RETURNING fencing_token, expires_at_ms, updated_at_ms`
		err = e.db.QueryRowContext(ctx, sqliteUpsertQ, name, e.nodeID, expMs, nowMs).Scan(&token, &storedExpMs, &dbNowMs)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return Lease{}, false, nil
	}
	if err != nil {
		return Lease{}, false, err
	}
	remaining := time.Duration(storedExpMs-dbNowMs) * time.Millisecond
	if remaining < 0 {
		remaining = 0
	}
	return Lease{
		Name:         name,
		HolderID:     e.nodeID,
		FencingToken: token,
		ExpiresAt:    e.now().UTC().Add(remaining),
	}, true, nil
}

// RenewLease atomically extends expires_at_ms ONLY if this node is still the active
// holder and the lease has not yet expired. On PostgreSQL, server-side clock_timestamp()
// is used to prevent replica wall-clock drift from extending expired leases.
func (e *DBElector) RenewLease(ctx context.Context, name string, ttl time.Duration) (Lease, bool, error) {
	if strings.TrimSpace(name) == "" {
		return Lease{}, false, fmt.Errorf("ha: lease name is required")
	}
	if ttl <= 0 {
		ttl = e.leaseTTL
	}
	ttlMs := ttl.Milliseconds()
	if ttlMs <= 0 {
		ttlMs = 1
	}

	var token, storedExpMs, dbNowMs int64
	var err error
	if e.db.Dialect() == platformdb.DialectPostgres {
		const pgRenewQ = `
			WITH now_ts AS (
				SELECT FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT AS now_ms
			)
			UPDATE ha_leases
			SET expires_at_ms = now_ts.now_ms + ?, updated_at_ms = now_ts.now_ms
			FROM now_ts
			WHERE lease_name = ? AND holder_id = ? AND expires_at_ms > now_ts.now_ms
			RETURNING fencing_token, expires_at_ms, updated_at_ms`
		err = e.db.QueryRowContext(ctx, pgRenewQ, ttlMs, name, e.nodeID).Scan(&token, &storedExpMs, &dbNowMs)
	} else {
		now := e.now().UTC()
		nowMs := now.UnixMilli()
		expMs := nowMs + ttlMs
		const sqliteRenewQ = `
			UPDATE ha_leases
			SET expires_at_ms = ?, updated_at_ms = ?
			WHERE lease_name = ? AND holder_id = ? AND expires_at_ms > ?
			RETURNING fencing_token, expires_at_ms, updated_at_ms`
		err = e.db.QueryRowContext(ctx, sqliteRenewQ, expMs, nowMs, name, e.nodeID, nowMs).Scan(&token, &storedExpMs, &dbNowMs)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return Lease{}, false, nil
	}
	if err != nil {
		return Lease{}, false, err
	}
	remaining := time.Duration(storedExpMs-dbNowMs) * time.Millisecond
	if remaining < 0 {
		remaining = 0
	}
	return Lease{
		Name:         name,
		HolderID:     e.nodeID,
		FencingToken: token,
		ExpiresAt:    e.now().UTC().Add(remaining),
	}, true, nil
}

// ReleaseLease releases lease name only if this node currently holds it.
func (e *DBElector) ReleaseLease(ctx context.Context, name string) error {
	_, err := e.db.ExecContext(ctx, `DELETE FROM ha_leases WHERE lease_name = ? AND holder_id = ?`, name, e.nodeID)
	e.setLeader(name, false)
	return err
}

// TryAdvisoryLock attempts to acquire a PostgreSQL session advisory lock on a
// dedicated pinned *sql.Conn. When acquired is true, the caller MUST invoke the
// returned unlock function, which unlocks on that exact same connection and
// returns it to the pool (preventing connection-pool lock leaks).
// On SQLite it returns a no-op unlock function and (true, nil).
func (e *DBElector) TryAdvisoryLock(ctx context.Context, lockKey int64) (func(context.Context) error, bool, error) {
	if e.db.Dialect() != platformdb.DialectPostgres {
		return func(context.Context) error { return nil }, true, nil
	}
	conn, err := e.db.Conn(ctx)
	if err != nil {
		return nil, false, err
	}
	var acquired bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(?)`, lockKey).Scan(&acquired); err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	if !acquired {
		_ = conn.Close()
		return nil, false, nil
	}
	var once sync.Once
	unlock := func(uctx context.Context) error {
		var uerr error
		once.Do(func() {
			if uctx == nil {
				uctx = context.Background()
			}
			var released bool
			uerr = conn.QueryRowContext(uctx, `SELECT pg_advisory_unlock(?)`, lockKey).Scan(&released)
			if cerr := conn.Close(); cerr != nil && uerr == nil {
				uerr = cerr
			}
		})
		return uerr
	}
	return unlock, true, nil
}

func (e *DBElector) setLeader(name string, v bool) {
	e.mu.Lock()
	if v {
		e.leaders[name] = true
	} else {
		delete(e.leaders, name)
	}
	e.mu.Unlock()
}

func (e *DBElector) IsLeader(name string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.leaders[name]
}

// leaseSafetyMargin returns a conservative pre-expiry cancellation buffer so a
// leader always steps down strictly before its DB lease expires.
func (e *DBElector) leaseSafetyMargin() time.Duration {
	margin := e.leaseTTL / 5
	if margin > time.Second {
		margin = time.Second
	}
	if margin < 20*time.Millisecond {
		margin = 20 * time.Millisecond
	}
	if margin >= e.leaseTTL {
		margin = e.leaseTTL / 4
	}
	return margin
}

// RunAsLeader continuously campaigns for lease name, runs fn(leaderCtx) while
// leadership is held, cancels leaderCtx strictly before lease expiry if renewal
// stalls or fails, and releases the lease cleanly on parent ctx cancellation.
func (e *DBElector) RunAsLeader(ctx context.Context, name string, fn func(leaderCtx context.Context)) {
	if fn == nil {
		return
	}
	margin := e.leaseSafetyMargin()

	for {
		if ctx.Err() != nil {
			return
		}
		acqStart := time.Now()
		lease, acquired, err := e.AcquireLease(ctx, name, e.leaseTTL)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			e.log.Warn("ha lease acquire error", "lease", name, "node", e.nodeID, "err", err)
			if !sleepContext(ctx, e.retryInterval) {
				return
			}
			continue
		}
		if !acquired {
			if !sleepContext(ctx, e.retryInterval) {
				return
			}
			continue
		}

		// Anchor local deadline monotonically to acqStart so any DB round-trip
		// latency is already subtracted from remaining safe leadership budget.
		safeDeadline := acqStart.Add(e.leaseTTL - margin)
		if rem := time.Until(safeDeadline); rem <= 0 {
			relCtx, relCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = e.ReleaseLease(relCtx, name)
			relCancel()
			continue
		}

		e.setLeader(name, true)
		e.log.Info("ha leadership acquired", "lease", name, "node", e.nodeID, "fencing_token", lease.FencingToken)

		leaderCtx, cancelLeader := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			fn(leaderCtx)
		}()

		renewTicker := time.NewTicker(e.renewInterval)
		deadlineTimer := time.NewTimer(time.Until(safeDeadline))
		lost := false
		for !lost {
			select {
			case <-ctx.Done():
				lost = true
			case <-done:
				lost = true
			case <-deadlineTimer.C:
				e.log.Warn("ha leadership lost: local lease deadline reached before renewal", "lease", name, "node", e.nodeID)
				lost = true
			case <-renewTicker.C:
				rem := time.Until(safeDeadline)
				if rem <= 0 {
					e.log.Warn("ha leadership lost: no remaining lease budget for renewal", "lease", name, "node", e.nodeID)
					lost = true
					break
				}
				renewTimeout := e.renewInterval
				if rem < renewTimeout {
					renewTimeout = rem
				}
				renewStart := time.Now()
				renewCtx, renewCancel := context.WithTimeout(ctx, renewTimeout)
				renewed, ok, rerr := e.RenewLease(renewCtx, name, e.leaseTTL)
				renewCancel()
				if rerr != nil || !ok {
					if ctx.Err() == nil {
						e.log.Warn("ha leadership lost during renewal", "lease", name, "node", e.nodeID, "err", rerr)
					}
					lost = true
				} else {
					lease = renewed
					safeDeadline = renewStart.Add(e.leaseTTL - margin)
					if !deadlineTimer.Stop() {
						select {
						case <-deadlineTimer.C:
						default:
						}
					}
					nextRem := time.Until(safeDeadline)
					if nextRem <= 0 {
						lost = true
					} else {
						deadlineTimer.Reset(nextRem)
					}
				}
			}
		}
		renewTicker.Stop()
		if !deadlineTimer.Stop() {
			select {
			case <-deadlineTimer.C:
			default:
			}
		}
		cancelLeader()
		<-done
		e.setLeader(name, false)

		relCtx, relCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = e.ReleaseLease(relCtx, name)
		relCancel()

		if ctx.Err() != nil {
			return
		}
		if !sleepContext(ctx, e.retryInterval) {
			return
		}
	}
}

// Heartbeat upserts this replica's liveness row into ha_cluster_nodes.
func (e *DBElector) Heartbeat(ctx context.Context, node ClusterNode) error {
	if node.NodeID == "" {
		node.NodeID = e.nodeID
	}
	if node.LastHeartbeatAtMs == 0 {
		node.LastHeartbeatAtMs = e.now().UTC().UnixMilli()
	}
	isLeaderInt := 0
	if node.IsLeader {
		isLeaderInt = 1
	}
	_, err := e.db.ExecContext(ctx, `
		INSERT INTO ha_cluster_nodes (node_id, hostname, advertise_addr, version, last_heartbeat_at_ms, is_leader)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (node_id) DO UPDATE SET
			hostname             = EXCLUDED.hostname,
			advertise_addr       = EXCLUDED.advertise_addr,
			version              = EXCLUDED.version,
			last_heartbeat_at_ms = EXCLUDED.last_heartbeat_at_ms,
			is_leader            = EXCLUDED.is_leader`,
		node.NodeID, node.Hostname, node.AdvertiseAddr, node.Version, node.LastHeartbeatAtMs, isLeaderInt,
	)
	return err
}

// ListNodes returns cluster replicas whose last_heartbeat_at_ms >= activeSince.UnixMilli().
func (e *DBElector) ListNodes(ctx context.Context, activeSince time.Time) ([]ClusterNode, error) {
	rows, err := e.db.QueryContext(ctx, `
		SELECT node_id, hostname, advertise_addr, version, last_heartbeat_at_ms, is_leader
		FROM ha_cluster_nodes
		WHERE last_heartbeat_at_ms >= ?
		ORDER BY node_id`,
		activeSince.UTC().UnixMilli(),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ClusterNode, 0)
	for rows.Next() {
		var n ClusterNode
		var isLeader int
		if err := rows.Scan(&n.NodeID, &n.Hostname, &n.AdvertiseAddr, &n.Version, &n.LastHeartbeatAtMs, &isLeader); err != nil {
			return nil, err
		}
		n.IsLeader = isLeader != 0
		out = append(out, n)
	}
	return out, rows.Err()
}

// StartHeartbeatLoop periodically updates ha_cluster_nodes until ctx is cancelled.
func (e *DBElector) StartHeartbeatLoop(ctx context.Context, node ClusterNode, interval time.Duration, leaderLeaseName string) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	beat := func() {
		n := node
		if n.NodeID == "" {
			n.NodeID = e.nodeID
		}
		n.LastHeartbeatAtMs = e.now().UTC().UnixMilli()
		n.IsLeader = leaderLeaseName != "" && e.IsLeader(leaderLeaseName)
		if err := e.Heartbeat(ctx, n); err != nil && ctx.Err() == nil {
			e.log.Warn("ha cluster heartbeat failed", "node", n.NodeID, "err", err)
		}
	}
	beat()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			beat()
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
