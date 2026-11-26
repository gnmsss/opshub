// Package infra implements Telemetry bounded context infrastructure adapters.
package infra

import (
	"context"
	"sync"
	"time"

	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	nodedomain "opshub/internal/modules/node/domain"
	"opshub/internal/modules/telemetry/domain"
	"opshub/internal/platform/extension"
	"opshub/internal/server/docker"
	"opshub/internal/server/store"
)

func telemetryOrgFromCtx(ctx context.Context) string {
	if actor, ok := extension.ActorFromContext(ctx); ok && actor.OrgID != "" {
		return actor.OrgID
	}
	return ""
}

func normTelemetryOrg(orgID string) string {
	if orgID == "" {
		return "default"
	}
	return orgID
}

// StoreMetricAdapter adapts *store.Store to telemetry domain.MetricStore.
type StoreMetricAdapter struct {
	st *store.Store
}

// NewStoreMetricAdapter creates a MetricStore backed by st.
func NewStoreMetricAdapter(st *store.Store) *StoreMetricAdapter {
	return &StoreMetricAdapter{st: st}
}

func (a *StoreMetricAdapter) InsertMetric(ctx context.Context, serverID string, point store.MetricPoint) error {
	return a.st.InsertMetric(ctx, serverID, point)
}

func (a *StoreMetricAdapter) QueryMetrics(ctx context.Context, serverID string, since time.Time, bucketSeconds int64) ([]store.MetricPoint, error) {
	return a.st.QueryMetrics(ctx, serverID, since, bucketSeconds)
}

func (a *StoreMetricAdapter) LatestMetrics(ctx context.Context, since time.Time) (map[string]store.MetricPoint, error) {
	return a.st.LatestMetrics(ctx, since)
}

func (a *StoreMetricAdapter) PurgeMetrics(ctx context.Context, before time.Time) error {
	return a.st.PurgeMetrics(ctx, before)
}

// DashboardDataAdapter implements domain.OverviewDataSource over store,
// Node AgentRouter, and Entitlement service.
type DashboardDataAdapter struct {
	st            *store.Store
	router        nodedomain.AgentRouter
	entitlement   *entitlementapp.Service
	alertProvider func(ctx context.Context) domain.AlertOverview
}

// NewDashboardDataAdapter constructs a DashboardDataAdapter.
func NewDashboardDataAdapter(st *store.Store, router nodedomain.AgentRouter, ent *entitlementapp.Service) *DashboardDataAdapter {
	return &DashboardDataAdapter{
		st:          st,
		router:      router,
		entitlement: ent,
	}
}

// SetAlertProvider attaches an optional alert summary source (e.g. future Alerting context).
func (d *DashboardDataAdapter) SetAlertProvider(fn func(ctx context.Context) domain.AlertOverview) {
	d.alertProvider = fn
}

func (d *DashboardDataAdapter) ListServers(ctx context.Context) ([]*store.Server, error) {
	all, err := d.st.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	orgID := telemetryOrgFromCtx(ctx)
	if orgID == "" {
		return all, nil
	}
	out := make([]*store.Server, 0, len(all))
	for _, s := range all {
		if normTelemetryOrg(s.OrgID) == orgID {
			out = append(out, s)
		}
	}
	return out, nil
}

func (d *DashboardDataAdapter) LiveHost(serverID string) domain.LiveHostSample {
	if d.router == nil {
		return domain.LiveHostSample{}
	}
	st := d.router.HostStatus(serverID)
	out := domain.LiveHostSample{Online: st.Online}
	if st.Metrics != nil {
		out.HasMetrics = true
		out.CPUStatus = st.Metrics.CPUStatus
		out.CPUPercent = st.Metrics.CPUPercent
		out.MemoryStatus = st.Metrics.MemoryStatus
		out.MemUsed = float64(st.Metrics.MemUsed)
		out.MemTotal = float64(st.Metrics.MemTotal)
		out.DiskStatus = st.Metrics.DiskStatus
		out.DiskUsed = float64(st.Metrics.DiskUsed)
		out.DiskTotal = float64(st.Metrics.DiskTotal)
	}
	return out
}

func (d *DashboardDataAdapter) ListSites(ctx context.Context) ([]*store.Site, error) {
	all, err := d.st.ListSites(ctx, "")
	if err != nil {
		return nil, err
	}
	orgID := telemetryOrgFromCtx(ctx)
	if orgID == "" {
		return all, nil
	}
	out := make([]*store.Site, 0, len(all))
	for _, s := range all {
		if normTelemetryOrg(s.OrgID) == orgID {
			out = append(out, s)
		}
	}
	return out, nil
}

func (d *DashboardDataAdapter) ListDBInstances(ctx context.Context) ([]*store.DBInstance, error) {
	all, err := d.st.ListDBInstances(ctx)
	if err != nil {
		return nil, err
	}
	orgID := telemetryOrgFromCtx(ctx)
	if orgID == "" {
		return all, nil
	}
	out := make([]*store.DBInstance, 0, len(all))
	for _, item := range all {
		if normTelemetryOrg(item.OrgID) == orgID {
			out = append(out, item)
		}
	}
	return out, nil
}

func (d *DashboardDataAdapter) ListRecentBackupRecords(ctx context.Context, limit int) ([]*store.BackupRecord, error) {
	all, err := d.st.ListRecords(ctx, 0, limit)
	if err != nil {
		return nil, err
	}
	orgID := telemetryOrgFromCtx(ctx)
	if orgID == "" {
		return all, nil
	}
	out := make([]*store.BackupRecord, 0, len(all))
	for _, item := range all {
		if normTelemetryOrg(item.OrgID) == orgID {
			out = append(out, item)
		}
	}
	return out, nil
}

func (d *DashboardDataAdapter) ListRecentAudits(ctx context.Context, limit int) ([]store.AuditEntry, error) {
	all, err := d.st.ListAuditEntries(ctx, 0, limit)
	if err != nil {
		return nil, err
	}
	orgID := telemetryOrgFromCtx(ctx)
	if orgID == "" {
		return all, nil
	}
	out := make([]store.AuditEntry, 0, len(all))
	for _, item := range all {
		if normTelemetryOrg(item.OrgID) == orgID {
			out = append(out, item)
		}
	}
	return out, nil
}

func (d *DashboardDataAdapter) CountContainers(ctx context.Context, servers []*store.Server) (running int, total int) {
	if d.router == nil || len(servers) == 0 {
		return 0, 0
	}
	queryCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		run int
		tot int
	)
	for _, s := range servers {
		if s.Mode != "agent" {
			continue
		}
		st := d.router.HostStatus(s.ID)
		if !st.Online || !st.ControlTunnelAttached {
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			ctrl, err := d.router.DialControl(queryCtx, id)
			if err != nil {
				return
			}
			containers, err := docker.New(ctrl).Containers(queryCtx)
			if err != nil {
				return
			}
			localRun := 0
			for _, c := range containers {
				if c.State == "running" {
					localRun++
				}
			}
			mu.Lock()
			run += localRun
			tot += len(containers)
			mu.Unlock()
		}(s.ID)
	}
	wg.Wait()
	return run, tot
}

func (d *DashboardDataAdapter) HostQuota(ctx context.Context, fallbackUsed int) (used int, limit int) {
	if d.entitlement != nil {
		if snap, err := d.entitlement.Capabilities(ctx, entitlementdomain.ActorSnapshot{}); err == nil && snap != nil {
			return snap.Quotas.ManagedHosts.Used, snap.Quotas.ManagedHosts.Limit
		}
	}
	return fallbackUsed, entitlementdomain.DefaultCEHostLimit
}

func (d *DashboardDataAdapter) AlertSummary(ctx context.Context) domain.AlertOverview {
	if d.alertProvider != nil {
		return d.alertProvider(ctx)
	}
	return domain.AlertOverview{}
}
