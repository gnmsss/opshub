// Package domain defines ports and read models for the Telemetry bounded
// context (metric storage abstraction and global overview dashboard aggregation).
package domain

import (
	"context"
	"time"

	"opshub/internal/server/store"
)

// MetricStore abstracts time-series metric persistence, range queries,
// latest-point lookups, and retention pruning.
type MetricStore interface {
	InsertMetric(ctx context.Context, serverID string, point store.MetricPoint) error
	QueryMetrics(ctx context.Context, serverID string, since time.Time, bucketSeconds int64) ([]store.MetricPoint, error)
	LatestMetrics(ctx context.Context, since time.Time) (map[string]store.MetricPoint, error)
	PurgeMetrics(ctx context.Context, before time.Time) error
}

// HostOverview summarizes managed host counts and commercial quota usage.
type HostOverview struct {
	Total      int `json:"total"`
	Online     int `json:"online"`
	Offline    int `json:"offline"`
	QuotaUsed  int `json:"quota_used"`
	QuotaLimit int `json:"quota_limit"`
}

// AlertOverview summarizes active firing alerts by severity.
type AlertOverview struct {
	ActiveTotal int `json:"active_total"`
	Critical    int `json:"critical"`
	Warning     int `json:"warning"`
}

// WorkloadOverview summarizes deployed sites, containers, and database instances.
type WorkloadOverview struct {
	Sites             int `json:"sites"`
	ContainersRunning int `json:"containers_running"`
	ContainersTotal   int `json:"containers_total"`
	Databases         int `json:"databases"`
}

// HealthOverview summarizes SSL certificate and backup health risks.
type HealthOverview struct {
	ExpiringCerts7d  int `json:"expiring_certs_7d"`
	FailedBackups24h int `json:"failed_backups_24h"`
	TotalCerts       int `json:"total_certs"`
	TotalBackups     int `json:"total_backups"`
}

// AnomalyItem represents a prioritized actionable issue surfaced on the global dashboard.
type AnomalyItem struct {
	Type       string `json:"type"`
	Severity   string `json:"severity"`
	TargetID   string `json:"target_id"`
	TargetName string `json:"target_name"`
	Message    string `json:"message"`
	ActionPath string `json:"action_path"`
}

// TopHostItem represents one host's utilization entry in a top-N ranking.
type TopHostItem struct {
	ServerID string  `json:"server_id"`
	Name     string  `json:"name"`
	Value    float64 `json:"value"`
	Online   bool    `json:"online"`
}

// TopHostsOverview groups top-5 resource rankings across CPU, memory, and disk.
type TopHostsOverview struct {
	CPU    []TopHostItem `json:"cpu"`
	Memory []TopHostItem `json:"memory"`
	Disk   []TopHostItem `json:"disk"`
}

// DashboardOverview is the aggregated payload returned by GET /api/dashboard/overview.
type DashboardOverview struct {
	Hosts        HostOverview       `json:"hosts"`
	Alerts       AlertOverview      `json:"alerts"`
	Workloads    WorkloadOverview   `json:"workloads"`
	Health       HealthOverview     `json:"health"`
	Anomalies    []AnomalyItem      `json:"anomalies"`
	TopHosts     TopHostsOverview   `json:"top_hosts"`
	RecentAudits []store.AuditEntry `json:"recent_audits"`
}

// LiveHostSample captures real-time status and metrics for one host.
type LiveHostSample struct {
	Online       bool
	HasMetrics   bool
	CPUStatus    string
	CPUPercent   float64
	MemoryStatus string
	MemUsed      float64
	MemTotal     float64
	DiskStatus   string
	DiskUsed     float64
	DiskTotal    float64
}

// OverviewDataSource provides read-only cross-context snapshots for dashboard aggregation.
type OverviewDataSource interface {
	ListServers(ctx context.Context) ([]*store.Server, error)
	LiveHost(serverID string) LiveHostSample
	ListSites(ctx context.Context) ([]*store.Site, error)
	ListDBInstances(ctx context.Context) ([]*store.DBInstance, error)
	ListRecentBackupRecords(ctx context.Context, limit int) ([]*store.BackupRecord, error)
	ListRecentAudits(ctx context.Context, limit int) ([]store.AuditEntry, error)
	CountContainers(ctx context.Context, servers []*store.Server) (running int, total int)
	HostQuota(ctx context.Context, fallbackUsed int) (used int, limit int)
	AlertSummary(ctx context.Context) AlertOverview
}
