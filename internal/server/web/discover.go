package web

import (
	"context"
	"encoding/hex"
	"errors"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/modules/site/domain/nginxparser"
	"opshub/internal/server/store"
)

const (
	discoveryTTL       = 20 * time.Second
	discoveryMinScan   = 3 * time.Second
	discoveryBudget    = 8 * time.Second
	discoveryWorkers   = 4
	discoveryRetention = 15 * time.Minute
)

type NginxDiscovery struct {
	ServerID      string                 `json:"server_id"`
	ServerName    string                 `json:"server_name"`
	Status        string                 `json:"status"`
	DiscoveryMode string                 `json:"discovery_mode,omitempty"`
	Truncated     bool                   `json:"truncated,omitempty"`
	Warnings      []string               `json:"warnings,omitempty"`
	ObservedAt    int64                  `json:"observed_at,omitempty"`
	Refreshing    bool                   `json:"refreshing"`
	Stale         bool                   `json:"stale,omitempty"`
	Entries       []NginxDiscoveredEntry `json:"entries"`
}

type NginxDiscoveredEntry struct {
	*agentv1.NginxInventoryEntry
	Conflict bool `json:"conflict,omitempty"`
}

type discoveryTarget struct {
	org, id, bin, dir string
	docker            bool
}

type discoverySlot struct {
	started  time.Time
	finished time.Time
	queued   bool
	seen     time.Time
	running  bool
	result   NginxDiscovery
}

type discoveryJob struct {
	target discoveryTarget
	slot   *discoverySlot
}

type nginxDiscoveryCache struct {
	sync.Mutex
	slots map[discoveryTarget]*discoverySlot
	queue []discoveryJob
	busy  int
}

// NginxDiscovery returns the cached read model and starts a bounded scan when
// requested or when the cache expires. It never waits for control-plane RPCs.
func (m *Manager) NginxDiscovery(ctx context.Context, server *store.Server, online, force bool) (NginxDiscovery, error) {
	target := discoveryTarget{org: server.OrgID, id: server.ID}
	env, err := m.store.GetWebEnv(ctx, server.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return NginxDiscovery{}, err
	}
	if env != nil {
		target.docker = env.Mode == "docker"
		target.bin, target.dir = env.NginxBin, ResolveEnv(env).ConfDir
	}

	now := time.Now()
	cache := &m.discovery
	cache.Lock()
	if cache.slots == nil {
		cache.slots = make(map[discoveryTarget]*discoverySlot)
	}
	var hostScanning bool
	var hostLastScan time.Time
	for k, slot := range cache.slots {
		sameHost := k.org == target.org && k.id == target.id
		if sameHost {
			hostScanning = hostScanning || slot.running || slot.queued
			if slot.started.After(hostLastScan) {
				hostLastScan = slot.started
			}
		}
		if !slot.running && !slot.queued && (now.Sub(slot.seen) > discoveryRetention ||
			sameHost && k != target && now.Sub(slot.started) >= discoveryMinScan) {
			delete(cache.slots, k)
		}
	}
	slot := cache.slots[target]
	if slot == nil {
		slot = &discoverySlot{result: NginxDiscovery{Status: "pending"}}
		cache.slots[target] = slot
	}
	slot.seen = now
	if server.Mode == "agent" && online && !hostScanning &&
		now.Sub(hostLastScan) >= discoveryMinScan && (force || now.Sub(slot.finished) >= discoveryTTL) {
		slot.queued = true
		cache.queue = append(cache.queue, discoveryJob{target, slot})
		m.startDiscoveryScansLocked()
	}
	view := slot.result
	view.Refreshing = slot.queued || slot.running
	cache.Unlock()

	view.ServerID, view.ServerName = server.ID, server.Name
	switch {
	case server.Mode != "agent":
		view.Status = "unsupported"
	case !online:
		view.Status = "offline"
		view.Stale = view.ObservedAt != 0
	}
	view.Entries = append([]NginxDiscoveredEntry{}, view.Entries...)
	if len(view.Entries) > 0 {
		if env == nil {
			env = &store.WebEnv{Mode: "native"}
		}
		sites, err := m.store.ListSites(ctx, server.ID)
		if err != nil {
			return NginxDiscovery{}, err
		}
		view.Entries = externalNginxEntries(view.Entries, ResolveEnv(env), server.OrgID, sites)
	}
	return view, nil
}

// Keep one queue and worker limit for the whole controller. A refresh of
// more than four online hosts schedules the remaining work as slots free.
func (m *Manager) startDiscoveryScansLocked() {
	cache := &m.discovery
	for cache.busy < discoveryWorkers && len(cache.queue) > 0 {
		job := cache.queue[0]
		cache.queue[0] = discoveryJob{}
		cache.queue = cache.queue[1:]
		job.slot.queued, job.slot.running, job.slot.started = false, true, time.Now()
		cache.busy++
		go m.scanNginx(job.target, job.slot)
	}
}

func (m *Manager) scanNginx(target discoveryTarget, slot *discoverySlot) {
	ctx, cancel := context.WithTimeout(context.Background(), discoveryBudget)
	defer cancel()
	result := NginxDiscovery{Status: "unavailable"}
	client, life, err := m.dialVerifiedControl(ctx, target.id)
	if err == nil && client != nil && life != nil && life.Err() == nil {
		stop := context.AfterFunc(life, cancel)
		resp, err := client.DiscoverNginxSites(ctx, &agentv1.DiscoverNginxSitesRequest{
			NginxBin: target.bin, NginxConfDir: target.dir, DockerManaged: target.docker,
		})
		if status.Code(err) == codes.Unimplemented && ctx.Err() == nil && life.Err() == nil {
			resp, err = discoverLegacyNginx(ctx, client, target), nil
		}
		stop()
		if life.Err() == nil && (ctx.Err() == nil || resp.GetStatus() == "partial") {
			result = discoveryObservation(resp, err)
		}
	}
	cache := &m.discovery
	cache.Lock()
	defer cache.Unlock()
	slot.running, slot.finished = false, time.Now()
	cache.busy--
	if result.Status == "unavailable" || result.Status == "permission_denied" {
		if prior := slot.result; prior.ObservedAt != 0 {
			prior.Status, prior.Stale = result.Status, true
			result = prior
		}
	}
	slot.result = result
	m.startDiscoveryScansLocked()
}

func discoveryObservation(resp *agentv1.DiscoverNginxSitesResponse, err error) NginxDiscovery {
	out := NginxDiscovery{Status: "unavailable"}
	switch status.Code(err) {
	case codes.Unimplemented:
		out.Status = "unsupported"
	case codes.PermissionDenied:
		out.Status = "permission_denied"
	case codes.OK:
		if resp == nil {
			return out
		}
		switch resp.GetStatus() {
		case "ready", "partial", "not_detected", "permission_denied":
			out.Status = resp.GetStatus()
		default:
			return out
		}
		if out.Status == "permission_denied" {
			return out
		}
		if resp.GetDiscoveryMode() == "static_fallback" || resp.GetDiscoveryMode() == "nginx_t" {
			out.DiscoveryMode = resp.GetDiscoveryMode()
		}
		out.Truncated = resp.GetTruncated()
		for _, warning := range resp.GetWarnings() {
			if warning = strings.TrimSpace(warning); warning != "" && !slices.Contains(out.Warnings, warning) {
				out.Warnings = append(out.Warnings, warning)
			}
		}
		if out.Truncated && !slices.Contains(out.Warnings, "发现结果达到大小限制。") {
			out.Warnings = append(out.Warnings, "发现结果达到大小限制。")
		}
		out.ObservedAt = time.Now().UnixMilli()
		seen := make(map[string]bool)
		for _, entry := range resp.GetEntries() {
			id := entry.GetId()
			_, badHex := hex.DecodeString(id)
			if entry == nil || len(id) != 32 || badHex != nil || entry.GetProtocol() != "http" && entry.GetProtocol() != "stream" {
				out.Status = "partial"
				continue
			}
			if seen[id] {
				out.Status = "partial"
				continue
			}
			preview := entry.GetPreview()
			if len(preview) > nginxparser.PreviewLimit || strings.Contains(preview, "-----BEGIN ") || strings.Contains(preview, "# configuration file ") {
				out.Status = "partial"
				preview = ""
			}
			seen[id] = true
			entry.Preview = preview
			out.Entries = append(out.Entries, NginxDiscoveredEntry{NginxInventoryEntry: entry})
		}
	}
	return out
}

func externalNginxEntries(entries []NginxDiscoveredEntry, env *Env, org string, sites []*store.Site) []NginxDiscoveredEntry {
	byPath, byDomain := make(map[string]*store.Site), make(map[string]*store.Site)
	for _, site := range sites {
		if site.OrgID != org {
			continue
		}
		byPath[env.ConfPath(site.Name)] = site
		for _, d := range site.Domains {
			byDomain[normalizedNginxName(d)] = site
		}
	}
	out := make([]NginxDiscoveredEntry, 0, len(entries))
	for _, entry := range entries {
		for _, name := range entry.GetNames() {
			entry.Conflict = entry.Conflict || byDomain[normalizedNginxName(name)] != nil
		}
		managed := entry.GetProtocol() == "http" && len(entry.GetSources()) > 0
		for _, source := range entry.GetSources() {
			site := byPath[source.GetPath()]
			if site == nil {
				site = byPath[source.GetCanonicalPath()]
			}
			entry.Conflict = entry.Conflict || site != nil ||
				strings.HasPrefix(path.Base(source.GetPath()), "opshub-")
			// Exact paths are registered site ownership for display. A canonical
			// alias also needs a managed marker to avoid hiding an external file.
			managed = managed && (byPath[source.GetPath()] != nil ||
				site != nil && source.GetManagedHeader())
		}
		if !managed {
			out = append(out, entry)
		}
	}
	return out
}

func normalizedNginxName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
