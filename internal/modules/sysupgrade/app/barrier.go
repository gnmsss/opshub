package app

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"opshub/internal/platform/extension"
	"opshub/internal/platform/httpkit"
)

const DefaultBarrierTimeout = 30 * time.Second

// HubQuiescer pauses and resumes Agent Hub DB writes while keeping gRPC heartbeats alive.
type HubQuiescer interface {
	SetQuiesceWrites(quiesce bool)
	QuiesceWrites() bool
}

type drainerEntry struct {
	name   string
	pause  func(ctx context.Context) error
	resume func()
}

// MaintenanceBarrier implements the 4-layer pre-upgrade write freeze:
//  1. HTTP middleware returning 503 SYSTEM_UPGRADING on write APIs and new WS terminals
//  2. Background scheduler PauseAndDrain(ctx) hooks
//  3. Agent Hub SetQuiesceWrites(true) (heartbeats remain connected)
//  4. Optional EE HA ClusterUpgradeCoordinator cluster-wide quiesce
type MaintenanceBarrier struct {
	active atomic.Bool

	mu       sync.Mutex
	drainers []drainerEntry
	hub      HubQuiescer
	cluster  extension.ClusterUpgradeCoordinator
	timeout  time.Duration
}

// NewMaintenanceBarrier constructs a 4-layer MaintenanceBarrier.
func NewMaintenanceBarrier(hub HubQuiescer, cluster extension.ClusterUpgradeCoordinator) *MaintenanceBarrier {
	return &MaintenanceBarrier{
		hub:     hub,
		cluster: cluster,
		timeout: DefaultBarrierTimeout,
	}
}

// SetTimeout overrides the barrier acquisition timeout (default 30s).
func (b *MaintenanceBarrier) SetTimeout(d time.Duration) {
	if b == nil || d <= 0 {
		return
	}
	b.mu.Lock()
	b.timeout = d
	b.mu.Unlock()
}

// RegisterDrainer registers a background worker's PauseAndDrain + Resume pair.
func (b *MaintenanceBarrier) RegisterDrainer(name string, pause func(ctx context.Context) error, resume func()) {
	if b == nil || pause == nil {
		return
	}
	b.mu.Lock()
	b.drainers = append(b.drainers, drainerEntry{name: name, pause: pause, resume: resume})
	b.mu.Unlock()
}

// Active reports whether the maintenance write barrier is currently engaged
// locally or via an EE HA peer quiesce broadcast.
func (b *MaintenanceBarrier) Active() bool {
	if b == nil {
		return false
	}
	if b.active.Load() {
		return true
	}
	return b.hub != nil && b.hub.QuiesceWrites()
}

func (b *MaintenanceBarrier) hasCluster() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cluster != nil
}

// Acquire engages all 4 write-freeze layers within the barrier timeout (default 30s).
// If any layer fails or times out, all previously engaged layers are rolled back
// immediately so zero side effects remain.
func (b *MaintenanceBarrier) Acquire(ctx context.Context, upgradeID, targetVersion string) ([]extension.ClusterUpgradeReplica, error) {
	if b == nil {
		return nil, nil
	}
	b.mu.Lock()
	timeout := b.timeout
	if timeout <= 0 {
		timeout = DefaultBarrierTimeout
	}
	drainers := append([]drainerEntry(nil), b.drainers...)
	hub := b.hub
	cluster := b.cluster
	b.mu.Unlock()

	bctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Layer 1: Engage HTTP maintenance mode.
	b.active.Store(true)

	// Layer 3: Quiesce Agent Hub DB writes (streams remain online).
	if hub != nil {
		hub.SetQuiesceWrites(true)
	}

	// Layer 2: Pause and drain registered background schedulers.
	paused := make([]drainerEntry, 0, len(drainers))
	rollbackLayers := func() {
		for i := len(paused) - 1; i >= 0; i-- {
			if paused[i].resume != nil {
				paused[i].resume()
			}
		}
		if hub != nil {
			hub.SetQuiesceWrites(false)
		}
		b.active.Store(false)
	}

	for _, d := range drainers {
		if err := d.pause(bctx); err != nil {
			// [R2-P1-1] Explicitly resume the failing drainer itself before rolling back earlier layers.
			if d.resume != nil {
				d.resume()
			}
			rollbackLayers()
			return nil, fmt.Errorf("maintenance barrier drain %s failed: %w", d.name, err)
		}
		paused = append(paused, d)
	}

	// Layer 4: EE HA cluster-wide quiesce (if registered).
	var replicas []extension.ClusterUpgradeReplica
	if cluster != nil && cluster.IsHAMode() {
		var err error
		replicas, err = cluster.AcquireClusterUpgrade(bctx, upgradeID, targetVersion, 20*time.Second)
		if err != nil {
			rollbackLayers()
			return nil, fmt.Errorf("maintenance barrier cluster quiesce failed: %w", err)
		}
	}

	return replicas, nil
}

// Release disengages all 4 write-freeze layers and releases any HA cluster upgrade lease.
func (b *MaintenanceBarrier) Release(ctx context.Context, upgradeID string) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	drainers := append([]drainerEntry(nil), b.drainers...)
	hub := b.hub
	cluster := b.cluster
	b.mu.Unlock()

	var firstErr error
	if cluster != nil && cluster.IsHAMode() && upgradeID != "" {
		if err := cluster.ReleaseClusterUpgrade(ctx, upgradeID); err != nil {
			firstErr = err
		}
	}
	for i := len(drainers) - 1; i >= 0; i-- {
		if drainers[i].resume != nil {
			drainers[i].resume()
		}
	}
	if hub != nil {
		hub.SetQuiesceWrites(false)
	}
	b.active.Store(false)
	return firstErr
}

func isAllowedDuringMaintenance(r *http.Request) bool {
	p := r.URL.Path
	// Block all WebSocket upgrade handshakes (terminals, log streams, tunnels).
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) != "" ||
		strings.HasSuffix(p, "/terminal") {
		return false
	}
	// [BUG-V21-07] Per RFC 3.1, maintenance barrier blocks business write APIs
	// (POST/PUT/PATCH/DELETE) and WebSocket terminals while keeping read-only
	// GET/HEAD/OPTIONS APIs & static SPA assets accessible.
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	// Allow control-plane upgrade orchestration and auth endpoints during maintenance.
	if strings.HasPrefix(p, "/api/system/upgrade/") || strings.HasPrefix(p, "/api/auth/") {
		return true
	}
	return false
}

// HTTPMiddleware wraps an HTTP handler to enforce 503 SYSTEM_UPGRADING on all
// business write operations and WebSocket terminals while the barrier is active.
func (b *MaintenanceBarrier) HTTPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b != nil && b.Active() && !isAllowedDuringMaintenance(r) {
			httpkit.WriteError(w, r, httpkit.SystemUpgrading("control plane is currently upgrading; write operations are temporarily paused"))
			return
		}
		next.ServeHTTP(w, r)
	})
}
