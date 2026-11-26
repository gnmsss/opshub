package ha

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	platformdb "opshub/internal/platform/db"
)

// HeaderPeerHop is attached to internal peer-to-peer mTLS forwarded requests.
// If a replica receives a request with X-OpsHub-Hop: 1 and does not hold the
// target Agent connection locally, it MUST NOT forward again and MUST return
// HTTP 503 AGENT_RECONNECTING to prevent forwarding loops.
const HeaderPeerHop = "X-OpsHub-Hop"

// ErrAgentReconnecting indicates an agent is transitioning between replicas
// (or a peer-forwarded request arrived with X-OpsHub-Hop: 1 and no local conn).
var ErrAgentReconnecting = errors.New("ha: agent reconnecting (503 AGENT_RECONNECTING)")

type peerHopCtxKey struct{}

// WithPeerHop marks ctx as already having traversed one internal peer hop (X-OpsHub-Hop: 1).
func WithPeerHop(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, peerHopCtxKey{}, true)
}

// HasPeerHop reports whether ctx carries the single-hop peer forwarding guard.
func HasPeerHop(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(peerHopCtxKey{}).(bool)
	return v
}

// AgentRoute records which control-plane replica currently owns an Agent's reverse tunnel.
// All timestamps are Unix milliseconds (*_ms), matching ha_leases and ha_cluster_nodes.
type AgentRoute struct {
	AgentID          string `json:"agent_id"`
	OwnerNodeID      string `json:"owner_node_id"`
	PeerAddr         string `json:"peer_addr"`
	Epoch            int64  `json:"epoch"`
	LeaseExpiresAtMs int64  `json:"lease_expires_at_ms"`
	UpdatedAtMs      int64  `json:"updated_at_ms"`
}

// AgentRouteRegistry persists and queries agent_id -> owner_node_id ownership.
type AgentRouteRegistry interface {
	UpsertAgentRoute(ctx context.Context, route AgentRoute) error
	GetAgentRoute(ctx context.Context, agentID string) (*AgentRoute, error)
	// DeleteAgentRoute removes an agent route only if owned by ownerNodeID and
	// (when epoch > 0) matching the exact connection epoch so stale disconnect
	// handlers never delete a newer reconnect route on the same replica.
	DeleteAgentRoute(ctx context.Context, agentID, ownerNodeID string, epoch int64) error
	PruneExpiredRoutes(ctx context.Context, now time.Time) error
}

// UpsertAgentRoute records or refreshes ownership of agentID in ha_agent_routes.
func (e *DBElector) UpsertAgentRoute(ctx context.Context, route AgentRoute) error {
	if route.AgentID == "" || route.OwnerNodeID == "" {
		return fmt.Errorf("ha: agent_id and owner_node_id are required")
	}
	nowMs := e.now().UTC().UnixMilli()
	if route.UpdatedAtMs == 0 {
		route.UpdatedAtMs = nowMs
	}
	if route.Epoch <= 0 {
		route.Epoch = 1
	}
	_, err := e.db.ExecContext(ctx, `
		INSERT INTO ha_agent_routes (agent_id, owner_node_id, peer_addr, epoch, lease_expires_at_ms, updated_at_ms)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (agent_id) DO UPDATE SET
			owner_node_id       = EXCLUDED.owner_node_id,
			peer_addr           = EXCLUDED.peer_addr,
			epoch               = ha_agent_routes.epoch + 1,
			lease_expires_at_ms = EXCLUDED.lease_expires_at_ms,
			updated_at_ms       = EXCLUDED.updated_at_ms`,
		route.AgentID, route.OwnerNodeID, route.PeerAddr, route.Epoch, route.LeaseExpiresAtMs, route.UpdatedAtMs,
	)
	return err
}

// GetAgentRoute returns the active route for agentID if unexpired.
func (e *DBElector) GetAgentRoute(ctx context.Context, agentID string) (*AgentRoute, error) {
	var r AgentRoute
	var err error
	if e.db.Dialect() == platformdb.DialectPostgres {
		err = e.db.QueryRowContext(ctx, `
			SELECT agent_id, owner_node_id, peer_addr, epoch, lease_expires_at_ms, updated_at_ms
			FROM ha_agent_routes
			WHERE agent_id = ? AND lease_expires_at_ms > FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT`,
			agentID,
		).Scan(&r.AgentID, &r.OwnerNodeID, &r.PeerAddr, &r.Epoch, &r.LeaseExpiresAtMs, &r.UpdatedAtMs)
	} else {
		nowMs := e.now().UTC().UnixMilli()
		err = e.db.QueryRowContext(ctx, `
			SELECT agent_id, owner_node_id, peer_addr, epoch, lease_expires_at_ms, updated_at_ms
			FROM ha_agent_routes
			WHERE agent_id = ? AND lease_expires_at_ms > ?`,
			agentID, nowMs,
		).Scan(&r.AgentID, &r.OwnerNodeID, &r.PeerAddr, &r.Epoch, &r.LeaseExpiresAtMs, &r.UpdatedAtMs)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAgentReconnecting
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// DeleteAgentRoute removes an agent route only if owned by ownerNodeID and
// (when epoch > 0) matching the connection's epoch.
func (e *DBElector) DeleteAgentRoute(ctx context.Context, agentID, ownerNodeID string, epoch int64) error {
	if epoch > 0 {
		_, err := e.db.ExecContext(ctx,
			`DELETE FROM ha_agent_routes WHERE agent_id = ? AND owner_node_id = ? AND epoch = ?`,
			agentID, ownerNodeID, epoch,
		)
		return err
	}
	_, err := e.db.ExecContext(ctx,
		`DELETE FROM ha_agent_routes WHERE agent_id = ? AND owner_node_id = ?`,
		agentID, ownerNodeID,
	)
	return err
}

// PruneExpiredRoutes deletes expired rows from ha_agent_routes (backed by idx_ha_agent_routes_expires).
func (e *DBElector) PruneExpiredRoutes(ctx context.Context, now time.Time) error {
	_, err := e.db.ExecContext(ctx, `DELETE FROM ha_agent_routes WHERE lease_expires_at_ms <= ?`, now.UTC().UnixMilli())
	return err
}

// ListAgentRoutes returns all unexpired agent ownership routes.
func (e *DBElector) ListAgentRoutes(ctx context.Context, now time.Time) ([]AgentRoute, error) {
	rows, err := e.db.QueryContext(ctx, `
		SELECT agent_id, owner_node_id, peer_addr, epoch, lease_expires_at_ms, updated_at_ms
		FROM ha_agent_routes
		WHERE lease_expires_at_ms > ?
		ORDER BY agent_id`,
		now.UTC().UnixMilli(),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AgentRoute, 0)
	for rows.Next() {
		var r AgentRoute
		if err := rows.Scan(&r.AgentID, &r.OwnerNodeID, &r.PeerAddr, &r.Epoch, &r.LeaseExpiresAtMs, &r.UpdatedAtMs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListLeases returns all active (unexpired) distributed leases from ha_leases.
func (e *DBElector) ListLeases(ctx context.Context, now time.Time) ([]Lease, error) {
	rows, err := e.db.QueryContext(ctx, `
		SELECT lease_name, holder_id, fencing_token, expires_at_ms
		FROM ha_leases
		WHERE expires_at_ms > ?
		ORDER BY lease_name`,
		now.UTC().UnixMilli(),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Lease, 0)
	for rows.Next() {
		var l Lease
		var expMs int64
		if err := rows.Scan(&l.Name, &l.HolderID, &l.FencingToken, &expMs); err != nil {
			return nil, err
		}
		l.ExpiresAt = time.UnixMilli(expMs).UTC()
		out = append(out, l)
	}
	return out, rows.Err()
}

// ---- ClusterBus (zero Redis/NATS: Local in-process for CE, PG LISTEN/NOTIFY + 30s reconciliation for HA) ----

// BusHandler processes cluster-wide notification messages.
type BusHandler func(ctx context.Context, channel, payload string)

// ClusterBus provides lightweight cross-replica pub/sub for cache/CRL/route invalidation.
type ClusterBus interface {
	Publish(ctx context.Context, channel, payload string) error
	Subscribe(ctx context.Context, channel string, handler BusHandler) (func(), error)
}

var pgChannelRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)

// LocalClusterBus is an in-process ClusterBus for single-node CE deployments.
type LocalClusterBus struct {
	mu   sync.RWMutex
	next uint64
	subs map[string]map[uint64]BusHandler
}

// IsConnected always reports true for an in-process LocalClusterBus.
func (b *LocalClusterBus) IsConnected() bool { return b != nil }

func NewLocalClusterBus() *LocalClusterBus {
	return &LocalClusterBus{subs: make(map[string]map[uint64]BusHandler)}
}

func (b *LocalClusterBus) Publish(ctx context.Context, channel, payload string) error {
	b.mu.RLock()
	m := b.subs[channel]
	handlers := make([]BusHandler, 0, len(m))
	for _, h := range m {
		handlers = append(handlers, h)
	}
	b.mu.RUnlock()
	for _, h := range handlers {
		h(ctx, channel, payload)
	}
	return nil
}

func (b *LocalClusterBus) Subscribe(_ context.Context, channel string, handler BusHandler) (func(), error) {
	if !pgChannelRe.MatchString(channel) {
		return nil, fmt.Errorf("ha: invalid cluster bus channel %q", channel)
	}
	b.mu.Lock()
	b.next++
	id := b.next
	if b.subs[channel] == nil {
		b.subs[channel] = make(map[uint64]BusHandler)
	}
	b.subs[channel][id] = handler
	b.mu.Unlock()
	return func() {
		b.mu.Lock()
		if b.subs[channel] != nil {
			delete(b.subs[channel], id)
		}
		b.mu.Unlock()
	}, nil
}

// PostgresClusterBus implements ClusterBus over PostgreSQL LISTEN/NOTIFY with
// automatic exponential-backoff reconnect, re-LISTEN, and periodic + post-reconnect
// "reconcile" dispatch (zero Redis/NATS required).
type PostgresClusterBus struct {
	db                *platformdb.DB
	dsn               string
	reconcileInterval time.Duration
	log               *slog.Logger
	connected         atomic.Bool
}

// IsConnected reports whether at least one LISTEN connection is currently active.
func (b *PostgresClusterBus) IsConnected() bool {
	if b == nil {
		return false
	}
	return b.connected.Load()
}

// NewPostgresClusterBus builds a PG LISTEN/NOTIFY bus with a default 30s reconciliation interval.
func NewPostgresClusterBus(db *platformdb.DB, dsn string, reconcileInterval time.Duration, log *slog.Logger) *PostgresClusterBus {
	if reconcileInterval <= 0 {
		reconcileInterval = 30 * time.Second
	}
	if log == nil {
		log = slog.Default()
	}
	return &PostgresClusterBus{
		db:                db,
		dsn:               dsn,
		reconcileInterval: reconcileInterval,
		log:               log,
	}
}

func (b *PostgresClusterBus) Publish(ctx context.Context, channel, payload string) error {
	if !pgChannelRe.MatchString(channel) {
		return fmt.Errorf("ha: invalid cluster bus channel %q", channel)
	}
	_, err := b.db.ExecContext(ctx, `SELECT pg_notify(?, ?)`, channel, payload)
	return err
}

func (b *PostgresClusterBus) connectAndListen(ctx context.Context, channel string) (*pgx.Conn, error) {
	conn, err := pgx.Connect(ctx, b.dsn)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Exec(ctx, "LISTEN "+channel); err != nil {
		cctx, ccancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = conn.Close(cctx)
		ccancel()
		return nil, err
	}
	return conn, nil
}

// Subscribe opens a dedicated pgx LISTEN connection for channel and invokes
// handler on every NOTIFY message as well as every reconcileInterval (with
// payload="reconcile"). On connection loss (PG failover/restart/idle drop),
// it closes the broken connection, reconnects with bounded exponential backoff,
// re-issues LISTEN, and immediately dispatches a synthetic "reconcile" event.
func (b *PostgresClusterBus) Subscribe(ctx context.Context, channel string, handler BusHandler) (func(), error) {
	if !pgChannelRe.MatchString(channel) {
		return nil, fmt.Errorf("ha: invalid cluster bus channel %q", channel)
	}
	conn, err := b.connectAndListen(ctx, channel)
	if err != nil {
		return nil, err
	}
	b.connected.Store(true)

	subCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer b.connected.Store(false)
		closeConn := func(c *pgx.Conn) {
			if c == nil {
				return
			}
			cctx, ccancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer ccancel()
			_ = c.Close(cctx)
		}
		defer func() { closeConn(conn) }()

		const (
			initialBackoff = 250 * time.Millisecond
			maxBackoff     = 15 * time.Second
		)
		backoff := initialBackoff

		for subCtx.Err() == nil {
			if conn == nil {
				dialCtx, dialCancel := context.WithTimeout(subCtx, 10*time.Second)
				reconn, rerr := b.connectAndListen(dialCtx, channel)
				dialCancel()
				if rerr != nil {
					if subCtx.Err() != nil {
						return
					}
					b.log.Warn("ha cluster bus reconnect failed; backing off",
						"channel", channel, "backoff", backoff, "err", rerr)
					if !sleepContext(subCtx, backoff) {
						return
					}
					backoff *= 2
					if backoff > maxBackoff {
						backoff = maxBackoff
					}
					continue
				}
				conn = reconn
				b.connected.Store(true)
				backoff = initialBackoff
				b.log.Info("ha cluster bus reconnected", "channel", channel)
				handler(subCtx, channel, "reconcile")
			}

			waitCtx, waitCancel := context.WithTimeout(subCtx, b.reconcileInterval)
			notif, werr := conn.WaitForNotification(waitCtx)
			waitCancel()
			if subCtx.Err() != nil {
				return
			}
			if werr == nil && notif != nil {
				handler(subCtx, notif.Channel, notif.Payload)
				continue
			}
			if errors.Is(werr, context.DeadlineExceeded) {
				handler(subCtx, channel, "reconcile")
				continue
			}
			if werr != nil {
				b.connected.Store(false)
				b.log.Warn("ha cluster bus listen disconnected; reconnecting", "channel", channel, "err", werr)
				closeConn(conn)
				conn = nil
				if !sleepContext(subCtx, backoff) {
					return
				}
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
			}
		}
	}()

	return func() {
		cancel()
		<-done
	}, nil
}
