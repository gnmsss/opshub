// Package ha provides OpsHub's High Availability distributed leader election,
// lease locker, and cluster replica heartbeat primitives.
//
// In CE / single-node SQLite deployments, LocalElector grants immediate
// in-process leadership with zero database overhead. In multi-replica
// PostgreSQL deployments, DBLeaderElector coordinates singleton background
// loops (Cron, Backup, Alerting, ACME Renewal, Metrics Pruner) using atomic
// compare-and-renew leases in ha_leases plus node heartbeats in ha_cluster_nodes.
package ha

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Standard singleton lease names for control-plane background workers.
const (
	LeaseCronScheduler  = "opshub.scheduler.cron"
	LeaseBackupLoop     = "opshub.scheduler.backup"
	LeaseAlertEvaluator = "opshub.scheduler.alerts"
	LeaseACMERenewal    = "opshub.scheduler.acme"
	LeaseMetricsPruner  = "opshub.scheduler.maintenance"
	LeaseClusterUpgrade = "opshub.ee.cluster.upgrade"
)

// Lease represents an acquired named lease with a monotonically increasing fencing token.
type Lease struct {
	Name         string    `json:"lease_name"`
	HolderID     string    `json:"holder_id"`
	FencingToken int64     `json:"fencing_token"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// Locker acquires, renews, and releases named distributed leases.
type Locker interface {
	NodeID() string
	AcquireLease(ctx context.Context, name string, ttl time.Duration) (Lease, bool, error)
	RenewLease(ctx context.Context, name string, ttl time.Duration) (Lease, bool, error)
	ReleaseLease(ctx context.Context, name string) error
}

// LeaderElector runs singleton background loops on whichever control-plane
// replica currently holds the named leader lease.
type LeaderElector interface {
	Locker
	// RunAsLeader campaigns for lease name and invokes fn(leaderCtx) while this
	// node holds the lease. If leadership is lost, leaderCtx is cancelled and fn
	// must return promptly before another election round begins. Blocks until ctx
	// is cancelled.
	RunAsLeader(ctx context.Context, name string, fn func(leaderCtx context.Context))
	// IsLeader reports whether this node currently holds the named lease.
	IsLeader(name string) bool
}

// ClusterNode describes a control-plane replica recorded in ha_cluster_nodes.
type ClusterNode struct {
	NodeID            string `json:"node_id"`
	Hostname          string `json:"hostname"`
	AdvertiseAddr     string `json:"advertise_addr"`
	Version           string `json:"version"`
	LastHeartbeatAtMs int64  `json:"last_heartbeat_at_ms"`
	IsLeader          bool   `json:"is_leader"`
}

// ClusterRegistry tracks control-plane replica heartbeats.
type ClusterRegistry interface {
	Heartbeat(ctx context.Context, node ClusterNode) error
	ListNodes(ctx context.Context, activeSince time.Time) ([]ClusterNode, error)
	StartHeartbeatLoop(ctx context.Context, node ClusterNode, interval time.Duration, leaderLeaseName string)
}

// NodeIDFileName persists the auto-generated control-plane HA node ID inside dataDir
// so restarts and upgrades never drift node_id in ha_cluster_nodes ([BUG-V21-07]).
const NodeIDFileName = "node.id"

func generateRandomNodeID() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "opshub-node"
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return host + "-" + hex.EncodeToString(rnd[:])
}

// DefaultNodeID returns OPSHUB_NODE_ID if set, or "<hostname>-<8-hex-random>".
func DefaultNodeID() string {
	if env := strings.TrimSpace(os.Getenv("OPSHUB_NODE_ID")); env != "" {
		return env
	}
	return generateRandomNodeID()
}

// LoadOrCreateNodeID resolves a stable control-plane node ID with precedence:
//  1. explicitNodeID (--ha-node-id)
//  2. OPSHUB_NODE_ID env var
//  3. persisted <dataDir>/node.id (mode 0600, created atomically on first boot)
func LoadOrCreateNodeID(dataDir, explicitNodeID string) (string, error) {
	if id := strings.TrimSpace(explicitNodeID); id != "" {
		return id, nil
	}
	if env := strings.TrimSpace(os.Getenv("OPSHUB_NODE_ID")); env != "" {
		return env, nil
	}
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		return generateRandomNodeID(), nil
	}
	p := filepath.Join(dir, NodeIDFileName)
	if raw, err := os.ReadFile(p); err == nil {
		if id := strings.TrimSpace(string(raw)); id != "" {
			return id, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read %s: %w", p, err)
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("ensure data dir for %s: %w", NodeIDFileName, err)
	}
	id := generateRandomNodeID()
	tmp, err := os.CreateTemp(dir, ".node.id-*")
	if err != nil {
		return "", fmt.Errorf("create temp %s: %w", NodeIDFileName, err)
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.WriteString(id + "\n"); err != nil {
		return "", err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, p); err != nil {
		return "", err
	}
	ok = true
	_ = os.Chmod(p, 0o600)
	return id, nil
}

// LocalElector is the zero-overhead single-node LeaderElector, ClusterRegistry,
// and AgentRouteRegistry used in SQLite / standalone CE deployments.
type LocalElector struct {
	nodeID string

	mu      sync.RWMutex
	leaders map[string]bool
	leases  map[string]Lease
	routes  map[string]AgentRoute
	node    ClusterNode
	token   atomic.Int64
}

var (
	_ LeaderElector      = (*LocalElector)(nil)
	_ ClusterRegistry    = (*LocalElector)(nil)
	_ AgentRouteRegistry = (*LocalElector)(nil)
)

// NewLocalElector creates a single-node immediate leader elector.
func NewLocalElector(nodeID string) *LocalElector {
	if strings.TrimSpace(nodeID) == "" {
		nodeID = DefaultNodeID()
	}
	host, _ := os.Hostname()
	return &LocalElector{
		nodeID:  nodeID,
		leaders: make(map[string]bool),
		leases:  make(map[string]Lease),
		routes:  make(map[string]AgentRoute),
		node: ClusterNode{
			NodeID:            nodeID,
			Hostname:          host,
			LastHeartbeatAtMs: time.Now().UTC().UnixMilli(),
			IsLeader:          true,
		},
	}
}

func (l *LocalElector) NodeID() string { return l.nodeID }

func (l *LocalElector) AcquireLease(_ context.Context, name string, ttl time.Duration) (Lease, bool, error) {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	tok := l.token.Add(1)
	lease := Lease{
		Name:         name,
		HolderID:     l.nodeID,
		FencingToken: tok,
		ExpiresAt:    time.Now().UTC().Add(ttl),
	}
	l.mu.Lock()
	l.leases[name] = lease
	l.leaders[name] = true
	l.mu.Unlock()
	return lease, true, nil
}

func (l *LocalElector) RenewLease(_ context.Context, name string, ttl time.Duration) (Lease, bool, error) {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur, ok := l.leases[name]
	if !ok {
		return Lease{}, false, nil
	}
	cur.ExpiresAt = time.Now().UTC().Add(ttl)
	l.leases[name] = cur
	return cur, true, nil
}

func (l *LocalElector) ReleaseLease(_ context.Context, name string) error {
	l.mu.Lock()
	delete(l.leases, name)
	delete(l.leaders, name)
	l.mu.Unlock()
	return nil
}

func (l *LocalElector) RunAsLeader(ctx context.Context, name string, fn func(leaderCtx context.Context)) {
	if fn == nil {
		return
	}
	l.mu.Lock()
	l.leaders[name] = true
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.leaders, name)
		l.mu.Unlock()
	}()
	fn(ctx)
}

func (l *LocalElector) IsLeader(name string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.leaders[name]
}

func (l *LocalElector) Heartbeat(_ context.Context, node ClusterNode) error {
	l.mu.Lock()
	if node.NodeID == "" {
		node.NodeID = l.nodeID
	}
	if node.LastHeartbeatAtMs == 0 {
		node.LastHeartbeatAtMs = time.Now().UTC().UnixMilli()
	}
	l.node = node
	l.mu.Unlock()
	return nil
}

func (l *LocalElector) ListNodes(_ context.Context, activeSince time.Time) ([]ClusterNode, error) {
	l.mu.RLock()
	n := l.node
	l.mu.RUnlock()
	if n.LastHeartbeatAtMs < activeSince.UTC().UnixMilli() {
		return []ClusterNode{}, nil
	}
	return []ClusterNode{n}, nil
}

func (l *LocalElector) StartHeartbeatLoop(ctx context.Context, node ClusterNode, interval time.Duration, leaderLeaseName string) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	update := func() {
		n := node
		if n.NodeID == "" {
			n.NodeID = l.nodeID
		}
		n.LastHeartbeatAtMs = time.Now().UTC().UnixMilli()
		n.IsLeader = leaderLeaseName == "" || l.IsLeader(leaderLeaseName)
		_ = l.Heartbeat(ctx, n)
	}
	update()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			update()
		}
	}
}

func (l *LocalElector) UpsertAgentRoute(_ context.Context, route AgentRoute) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if cur, ok := l.routes[route.AgentID]; ok {
		route.Epoch = cur.Epoch + 1
	} else if route.Epoch <= 0 {
		route.Epoch = 1
	}
	if route.UpdatedAtMs == 0 {
		route.UpdatedAtMs = time.Now().UTC().UnixMilli()
	}
	l.routes[route.AgentID] = route
	return nil
}

func (l *LocalElector) GetAgentRoute(_ context.Context, agentID string) (*AgentRoute, error) {
	nowMs := time.Now().UTC().UnixMilli()
	l.mu.RLock()
	r, ok := l.routes[agentID]
	l.mu.RUnlock()
	if !ok || r.LeaseExpiresAtMs <= nowMs {
		return nil, ErrAgentReconnecting
	}
	return &r, nil
}

func (l *LocalElector) DeleteAgentRoute(_ context.Context, agentID, ownerNodeID string, epoch int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if cur, ok := l.routes[agentID]; ok && cur.OwnerNodeID == ownerNodeID {
		if epoch <= 0 || cur.Epoch == epoch {
			delete(l.routes, agentID)
		}
	}
	return nil
}

func (l *LocalElector) PruneExpiredRoutes(_ context.Context, now time.Time) error {
	cutoffMs := now.UTC().UnixMilli()
	l.mu.Lock()
	for id, r := range l.routes {
		if r.LeaseExpiresAtMs <= cutoffMs {
			delete(l.routes, id)
		}
	}
	l.mu.Unlock()
	return nil
}

// ListAgentRoutes returns all unexpired local agent routes.
func (l *LocalElector) ListAgentRoutes(_ context.Context, now time.Time) ([]AgentRoute, error) {
	cutoffMs := now.UTC().UnixMilli()
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]AgentRoute, 0, len(l.routes))
	for _, r := range l.routes {
		if r.LeaseExpiresAtMs > cutoffMs {
			out = append(out, r)
		}
	}
	return out, nil
}

// ListLeases returns all active local leases.
func (l *LocalElector) ListLeases(_ context.Context, now time.Time) ([]Lease, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]Lease, 0, len(l.leases))
	for _, ls := range l.leases {
		if ls.ExpiresAt.After(now) {
			out = append(out, ls)
		}
	}
	return out, nil
}
