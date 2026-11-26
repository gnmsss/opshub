package infra

import (
	"context"
	"math"
	"strconv"
	"time"

	"opshub/internal/modules/alerting/domain"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
)

// StoreHubDataSource adapts *store.Store and *hub.Hub into domain.EvaluationDataSource.
type StoreHubDataSource struct {
	st  *store.Store
	hub *hub.Hub
}

var _ domain.EvaluationDataSource = (*StoreHubDataSource)(nil)

// NewStoreHubDataSource creates an EvaluationDataSource backed by store and hub.
func NewStoreHubDataSource(st *store.Store, h *hub.Hub) *StoreHubDataSource {
	return &StoreHubDataSource{st: st, hub: h}
}

func (d *StoreHubDataSource) ListHostSnapshots(ctx context.Context) ([]domain.HostSnapshot, error) {
	if d.st == nil {
		return nil, nil
	}
	servers, err := d.st.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	latestStored, _ := d.st.LatestMetrics(ctx, time.Now().UTC().Add(-15*time.Minute))

	out := make([]domain.HostSnapshot, 0, len(servers))
	for _, srv := range servers {
		orgID := srv.OrgID
		if orgID == "" {
			orgID = domain.DefaultOrgID
		}
		snap := domain.HostSnapshot{
			OrgID:      orgID,
			ServerID:   srv.ID,
			ServerName: srv.Name,
			GroupID:    srv.GroupID,
			Mode:       srv.Mode,
		}
		var hasLive bool
		if d.hub != nil && srv.Mode == "agent" {
			st := d.hub.Status(srv.ID)
			snap.Online = st.Online
			if st.Metrics != nil {
				hasLive = true
				applyLiveMetrics(&snap, st.Metrics)
			}
		}
		if !hasLive {
			if p, ok := latestStored[srv.ID]; ok {
				applyStoredMetrics(&snap, p)
			}
		}
		out = append(out, snap)
	}
	return out, nil
}

func applyLiveMetrics(snap *domain.HostSnapshot, m *hub.Metrics) {
	if m.CPUStatus != "unavailable" && !math.IsNaN(m.CPUPercent) && !math.IsInf(m.CPUPercent, 0) && m.CPUPercent >= 0 && m.CPUPercent <= 100 {
		snap.CPUValid = true
		snap.CPUPercent = m.CPUPercent
	}
	if m.MemoryStatus != "unavailable" && m.MemTotal > 0 && m.MemUsed <= m.MemTotal {
		snap.MemValid = true
		snap.MemPercent = (float64(m.MemUsed) / float64(m.MemTotal)) * 100
	}
	if m.DiskStatus != "unavailable" && m.DiskTotal > 0 && m.DiskUsed <= m.DiskTotal {
		snap.DiskValid = true
		snap.DiskPercent = (float64(m.DiskUsed) / float64(m.DiskTotal)) * 100
	}
	if !math.IsNaN(m.Load1) && !math.IsInf(m.Load1, 0) && m.Load1 >= 0 {
		snap.LoadValid = true
		snap.Load1 = m.Load1
	}
}

func applyStoredMetrics(snap *domain.HostSnapshot, p store.MetricPoint) {
	if p.CPUStatus != "unavailable" && !math.IsNaN(p.CPU) && !math.IsInf(p.CPU, 0) && p.CPU >= 0 && p.CPU <= 100 {
		snap.CPUValid = true
		snap.CPUPercent = p.CPU
	}
	if p.MemoryStatus != "unavailable" && p.MemTotal > 0 && p.MemUsed >= 0 && p.MemUsed <= p.MemTotal {
		snap.MemValid = true
		snap.MemPercent = (p.MemUsed / p.MemTotal) * 100
	}
	if p.DiskStatus != "unavailable" && p.DiskTotal > 0 && p.DiskUsed >= 0 && p.DiskUsed <= p.DiskTotal {
		snap.DiskValid = true
		snap.DiskPercent = (p.DiskUsed / p.DiskTotal) * 100
	}
	if !math.IsNaN(p.Load1) && !math.IsInf(p.Load1, 0) && p.Load1 >= 0 {
		snap.LoadValid = true
		snap.Load1 = p.Load1
	}
}

func (d *StoreHubDataSource) ListSSLCertSnapshots(ctx context.Context) ([]domain.SSLCertSnapshot, error) {
	if d.st == nil {
		return nil, nil
	}
	sites, err := d.st.ListSites(ctx, "")
	if err != nil {
		return nil, err
	}
	servers, _ := d.st.ListServers(ctx)
	serverMap := make(map[string]*store.Server, len(servers))
	for _, srv := range servers {
		serverMap[srv.ID] = srv
	}

	out := make([]domain.SSLCertSnapshot, 0, len(sites))
	for _, site := range sites {
		if site.CertNotAfter <= 0 {
			continue
		}
		srvName := ""
		groupID := ""
		orgID := site.OrgID
		if srv, ok := serverMap[site.ServerID]; ok {
			srvName = srv.Name
			groupID = srv.GroupID
			if orgID == "" {
				orgID = srv.OrgID
			}
		}
		if orgID == "" {
			orgID = domain.DefaultOrgID
		}
		out = append(out, domain.SSLCertSnapshot{
			OrgID:      orgID,
			TargetRef:  "site:" + strconv.FormatInt(site.ID, 10),
			SiteName:   site.Name,
			ServerID:   site.ServerID,
			ServerName: srvName,
			GroupID:    groupID,
			Domains:    append([]string(nil), site.Domains...),
			NotAfter:   site.CertNotAfter,
		})
	}
	return out, nil
}
