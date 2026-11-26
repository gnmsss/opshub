// Package app implements Telemetry application services including metric range
// queries and global multi-host dashboard overview aggregation.
package app

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"

	"opshub/internal/modules/telemetry/domain"
	"opshub/internal/server/store"
)

const (
	topHostsLimit      = 5
	recentAuditsLimit  = 10
	recentBackupsLimit = 200
)

// Service orchestrates Telemetry queries and Global Dashboard overview aggregation.
type Service struct {
	metrics domain.MetricStore
	source  domain.OverviewDataSource
	now     func() time.Time
}

// NewService constructs a Telemetry application service.
func NewService(metrics domain.MetricStore, source domain.OverviewDataSource) *Service {
	return &Service{
		metrics: metrics,
		source:  source,
		now:     func() time.Time { return time.Now().UTC() },
	}
}

// SetNow overrides the clock for deterministic testing.
func (s *Service) SetNow(fn func() time.Time) {
	if fn != nil {
		s.now = fn
	}
}

func (s *Service) InsertMetric(ctx context.Context, serverID string, point store.MetricPoint) error {
	return s.metrics.InsertMetric(ctx, serverID, point)
}

func (s *Service) QueryMetrics(ctx context.Context, serverID string, since time.Time, bucketSeconds int64) ([]store.MetricPoint, error) {
	return s.metrics.QueryMetrics(ctx, serverID, since, bucketSeconds)
}

func (s *Service) PurgeMetrics(ctx context.Context, before time.Time) error {
	return s.metrics.PurgeMetrics(ctx, before)
}

// Overview aggregates host liveness/quotas, alerts, workloads, cert/backup
// health, prioritized anomalies, top-5 resource consumers, and recent audits.
func (s *Service) Overview(ctx context.Context) (*domain.DashboardOverview, error) {
	now := s.now().UTC()
	nowUnix := now.Unix()
	certCutoff := now.Add(7 * 24 * time.Hour).Unix()
	backupCutoff := now.Add(-24 * time.Hour).Unix()

	servers, err := s.source.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	sites, err := s.source.ListSites(ctx)
	if err != nil {
		return nil, err
	}
	dbs, err := s.source.ListDBInstances(ctx)
	if err != nil {
		return nil, err
	}
	records, err := s.source.ListRecentBackupRecords(ctx, recentBackupsLimit)
	if err != nil {
		return nil, err
	}
	audits, err := s.source.ListRecentAudits(ctx, recentAuditsLimit)
	if err != nil {
		return nil, err
	}
	if audits == nil {
		audits = []store.AuditEntry{}
	}

	var latestStored map[string]store.MetricPoint
	if s.metrics != nil {
		latestStored, _ = s.metrics.LatestMetrics(ctx, now.Add(-24*time.Hour))
	}

	onlineCount := 0
	offlineCount := 0
	anomalies := make([]domain.AnomalyItem, 0)
	cpuRank := make([]domain.TopHostItem, 0, len(servers))
	memRank := make([]domain.TopHostItem, 0, len(servers))
	diskRank := make([]domain.TopHostItem, 0, len(servers))

	for _, srv := range servers {
		live := s.source.LiveHost(srv.ID)
		isOnline := srv.Mode == "agent" && live.Online
		if isOnline {
			onlineCount++
		} else {
			offlineCount++
			if srv.Mode == "agent" {
				anomalies = append(anomalies, domain.AnomalyItem{
					Type:       "host_offline",
					Severity:   "critical",
					TargetID:   srv.ID,
					TargetName: srv.Name,
					Message:    fmt.Sprintf("主机 %s 当前离线", srv.Name),
					ActionPath: "/servers/" + srv.ID,
				})
			}
		}

		// Extract latest valid CPU, memory, and disk utilization for Top-5 rankings.
		var (
			cpuStatus, memStatus, diskStatus string
			cpuVal, memUsed, memTotal        float64
			diskUsed, diskTotal              float64
			hasSample                        bool
		)
		if live.HasMetrics {
			hasSample = true
			cpuStatus, cpuVal = live.CPUStatus, live.CPUPercent
			memStatus, memUsed, memTotal = live.MemoryStatus, live.MemUsed, live.MemTotal
			diskStatus, diskUsed, diskTotal = live.DiskStatus, live.DiskUsed, live.DiskTotal
		} else if stored, ok := latestStored[srv.ID]; ok {
			hasSample = true
			cpuStatus, cpuVal = stored.CPUStatus, stored.CPU
			memStatus, memUsed, memTotal = stored.MemoryStatus, stored.MemUsed, stored.MemTotal
			diskStatus, diskUsed, diskTotal = stored.DiskStatus, stored.DiskUsed, stored.DiskTotal
		}

		if hasSample {
			if cpuStatus != "unavailable" && !math.IsNaN(cpuVal) && !math.IsInf(cpuVal, 0) && cpuVal >= 0 && cpuVal <= 100 {
				cpuRank = append(cpuRank, domain.TopHostItem{
					ServerID: srv.ID,
					Name:     srv.Name,
					Value:    roundPercent(cpuVal),
					Online:   isOnline,
				})
			}
			if memStatus != "unavailable" && memTotal > 0 && memUsed >= 0 && memUsed <= memTotal {
				memRank = append(memRank, domain.TopHostItem{
					ServerID: srv.ID,
					Name:     srv.Name,
					Value:    roundPercent((memUsed / memTotal) * 100),
					Online:   isOnline,
				})
			}
			if diskStatus != "unavailable" && diskTotal > 0 && diskUsed >= 0 && diskUsed <= diskTotal {
				diskRank = append(diskRank, domain.TopHostItem{
					ServerID: srv.ID,
					Name:     srv.Name,
					Value:    roundPercent((diskUsed / diskTotal) * 100),
					Online:   isOnline,
				})
			}
		}
	}

	expiringCerts7d := 0
	totalCerts := 0
	for _, site := range sites {
		if site.CertNotAfter > 0 || site.CertIssuer != "" || site.CertPEM != "" {
			totalCerts++
		}
		if site.CertNotAfter <= 0 || site.CertNotAfter > certCutoff {
			continue
		}
		expiringCerts7d++
		remaining := site.CertNotAfter - nowUnix
		severity := "warning"
		msg := ""
		if remaining <= 0 {
			severity = "critical"
			msg = fmt.Sprintf("站点 %s 的 SSL 证书已过期", site.Name)
		} else if remaining <= 24*3600 {
			severity = "critical"
			msg = fmt.Sprintf("站点 %s 的 SSL 证书将在 24 小时内过期", site.Name)
		} else {
			days := int(math.Ceil(float64(remaining) / 86400.0))
			msg = fmt.Sprintf("站点 %s 的 SSL 证书将在 %d 天内过期", site.Name, days)
		}
		anomalies = append(anomalies, domain.AnomalyItem{
			Type:       "ssl_expiring",
			Severity:   severity,
			TargetID:   strconv.FormatInt(site.ID, 10),
			TargetName: site.Name,
			Message:    msg,
			ActionPath: "/sites",
		})
	}

	failedBackups24h := 0
	for _, rec := range records {
		if rec.Status != "failed" {
			continue
		}
		refTime := rec.FinishedAt
		if refTime == 0 {
			refTime = rec.StartedAt
		}
		if refTime < backupCutoff {
			continue
		}
		failedBackups24h++
		msg := fmt.Sprintf("备份任务 %s 执行失败", rec.Label)
		if rec.Error != "" {
			msg = fmt.Sprintf("备份 %s 失败：%s", rec.Label, rec.Error)
		}
		anomalies = append(anomalies, domain.AnomalyItem{
			Type:       "backup_failed",
			Severity:   "warning",
			TargetID:   strconv.FormatInt(rec.ID, 10),
			TargetName: rec.Label,
			Message:    msg,
			ActionPath: "/backups",
		})
	}

	sortAnomalies(anomalies)
	topCPU := topNHosts(cpuRank, topHostsLimit)
	topMem := topNHosts(memRank, topHostsLimit)
	topDisk := topNHosts(diskRank, topHostsLimit)

	containersRunning, containersTotal := s.source.CountContainers(ctx, servers)
	quotaUsed, quotaLimit := s.source.HostQuota(ctx, len(servers))
	alerts := s.source.AlertSummary(ctx)

	return &domain.DashboardOverview{
		Hosts: domain.HostOverview{
			Total:      len(servers),
			Online:     onlineCount,
			Offline:    offlineCount,
			QuotaUsed:  quotaUsed,
			QuotaLimit: quotaLimit,
		},
		Alerts: alerts,
		Workloads: domain.WorkloadOverview{
			Sites:             len(sites),
			ContainersRunning: containersRunning,
			ContainersTotal:   containersTotal,
			Databases:         len(dbs),
		},
		Health: domain.HealthOverview{
			ExpiringCerts7d:  expiringCerts7d,
			FailedBackups24h: failedBackups24h,
			TotalCerts:       totalCerts,
			TotalBackups:     len(records),
		},
		Anomalies: anomalies,
		TopHosts: domain.TopHostsOverview{
			CPU:    topCPU,
			Memory: topMem,
			Disk:   topDisk,
		},
		RecentAudits: audits,
	}, nil
}

func roundPercent(v float64) float64 {
	if v < 0 {
		v = 0
	}
	if v > 100 {
		v = 100
	}
	return math.Round(v*10) / 10
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "warning":
		return 1
	default:
		return 2
	}
}

func anomalyTypeRank(t string) int {
	switch t {
	case "host_offline":
		return 0
	case "ssl_expiring":
		return 1
	case "backup_failed":
		return 2
	default:
		return 3
	}
}

func sortAnomalies(items []domain.AnomalyItem) {
	sort.Slice(items, func(i, j int) bool {
		if si, sj := severityRank(items[i].Severity), severityRank(items[j].Severity); si != sj {
			return si < sj
		}
		if ti, tj := anomalyTypeRank(items[i].Type), anomalyTypeRank(items[j].Type); ti != tj {
			return ti < tj
		}
		if items[i].TargetName != items[j].TargetName {
			return items[i].TargetName < items[j].TargetName
		}
		return items[i].TargetID < items[j].TargetID
	})
}

func topNHosts(items []domain.TopHostItem, limit int) []domain.TopHostItem {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Value != items[j].Value {
			return items[i].Value > items[j].Value
		}
		if items[i].Online != items[j].Online {
			return items[i].Online
		}
		if items[i].Name != items[j].Name {
			return items[i].Name < items[j].Name
		}
		return items[i].ServerID < items[j].ServerID
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}
