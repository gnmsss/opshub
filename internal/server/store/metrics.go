package store

import (
	"context"
	"math"
	"time"
)

// MetricPoint is one aggregated sample. Rates are bytes/second.
const metricValidityMigration = `ALTER TABLE metrics ADD COLUMN cpu_status TEXT NOT NULL DEFAULT 'unknown' CHECK(cpu_status IN ('valid','unavailable','unknown'));
ALTER TABLE metrics ADD COLUMN memory_status TEXT NOT NULL DEFAULT 'unknown' CHECK(memory_status IN ('valid','unavailable','unknown'));
ALTER TABLE metrics ADD COLUMN disk_status TEXT NOT NULL DEFAULT 'unknown' CHECK(disk_status IN ('valid','unavailable','unknown'));`

const networkValidityMigration = `ALTER TABLE metrics ADD COLUMN network_status TEXT NOT NULL DEFAULT 'unknown' CHECK(network_status IN ('valid','unavailable','unknown'));`

const metricsTsIndexMigration = `CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics (ts);`

func NormalizeNetwork(status string, rx, tx float64) (string, float64, float64) {
	status = MetricStatus(status)
	if math.IsNaN(rx) || math.IsNaN(tx) || math.IsInf(rx, 0) || math.IsInf(tx, 0) || rx < 0 || tx < 0 {
		if status == "valid" {
			status = "unavailable"
		}
		return status, 0, 0
	}
	if status == "unavailable" {
		return status, 0, 0
	}
	return status, rx, tx
}

// MetricStatus treats absent/unknown future wire values as unknown.
func MetricStatus(s string) string {
	if s == "valid" || s == "unavailable" {
		return s
	}
	return "unknown"
}
func MergeMetricStatus(a, b string) string {
	a = MetricStatus(a)
	b = MetricStatus(b)
	if a == "unavailable" || b == "unavailable" {
		return "unavailable"
	}
	if a == "unknown" || b == "unknown" {
		return "unknown"
	}
	return "valid"
}
func NormalizeCPU(status string, value float64) (string, float64) {
	status = MetricStatus(status)
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 100 {
		if status == "valid" {
			status = "unavailable"
		}
		return status, 0
	}
	if status == "unavailable" {
		value = 0
	}
	return status, value
}
func NormalizeUsage(status string, used, total float64) (string, float64, float64) {
	status = MetricStatus(status)
	// float64(MaxInt64) rounds up to 2^63: reject the boundary before conversion.
	if math.IsNaN(used) || math.IsNaN(total) || math.IsInf(used, 0) || math.IsInf(total, 0) || used < 0 || total <= 0 || used > total || total >= 9223372036854775808.0 {
		if status == "valid" {
			status = "unavailable"
		}
		return status, 0, 0
	}
	if status == "unavailable" {
		used = 0
		total = 0
	}
	return status, used, total
}
func normalizeMetric(p *MetricPoint) {
	p.NetworkStatus, p.NetRxRate, p.NetTxRate = NormalizeNetwork(p.NetworkStatus, p.NetRxRate, p.NetTxRate)
	p.CPUStatus, p.CPU = NormalizeCPU(p.CPUStatus, p.CPU)
	p.MemoryStatus, p.MemUsed, p.MemTotal = NormalizeUsage(p.MemoryStatus, p.MemUsed, p.MemTotal)
	p.DiskStatus, p.DiskUsed, p.DiskTotal = NormalizeUsage(p.DiskStatus, p.DiskUsed, p.DiskTotal)
}

type MetricPoint struct {
	NetworkStatus string  `json:"network_status"`
	CPUStatus     string  `json:"cpu_status"`
	MemoryStatus  string  `json:"memory_status"`
	DiskStatus    string  `json:"disk_status"`
	TS            int64   `json:"ts"` // unix seconds (bucket start)
	CPU           float64 `json:"cpu"`
	MemUsed       float64 `json:"mem_used"`
	MemTotal      float64 `json:"mem_total"`
	DiskUsed      float64 `json:"disk_used"`
	DiskTotal     float64 `json:"disk_total"`
	Load1         float64 `json:"load1"`
	Load5         float64 `json:"load5"`
	Load15        float64 `json:"load15"`
	NetRxRate     float64 `json:"net_rx_rate"`
	NetTxRate     float64 `json:"net_tx_rate"`
}

func (s *Store) InsertMetric(ctx context.Context, serverID string, p MetricPoint) error {
	normalizeMetric(&p)
	_, err := s.db.ExecContext(ctx, `INSERT INTO metrics
		(server_id, ts, cpu, mem_used, mem_total, disk_used, disk_total, load1, load5, load15, net_rx_rate, net_tx_rate, cpu_status, memory_status, disk_status, network_status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (server_id, ts) DO UPDATE SET
			cpu = excluded.cpu,
			mem_used = excluded.mem_used,
			mem_total = excluded.mem_total,
			disk_used = excluded.disk_used,
			disk_total = excluded.disk_total,
			load1 = excluded.load1,
			load5 = excluded.load5,
			load15 = excluded.load15,
			net_rx_rate = excluded.net_rx_rate,
			net_tx_rate = excluded.net_tx_rate,
			cpu_status = excluded.cpu_status,
			memory_status = excluded.memory_status,
			disk_status = excluded.disk_status,
			network_status = excluded.network_status`,
		serverID, p.TS, p.CPU, int64(p.MemUsed), int64(p.MemTotal), int64(p.DiskUsed), int64(p.DiskTotal),
		p.Load1, p.Load5, p.Load15, p.NetRxRate, p.NetTxRate, p.CPUStatus, p.MemoryStatus, p.DiskStatus, p.NetworkStatus)
	return err
}

// QueryMetrics returns points since `since`, averaged into buckets of
// `bucket` seconds.
func (s *Store) QueryMetrics(ctx context.Context, serverID string, since time.Time, bucket int64) ([]MetricPoint, error) {
	if bucket < 60 {
		bucket = 60
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT (ts / ?) * ? AS b,
			AVG(cpu), AVG(mem_used), AVG(mem_total), AVG(disk_used), AVG(disk_total),
			AVG(load1), AVG(load5), AVG(load15), AVG(net_rx_rate), AVG(net_tx_rate),
			CASE
				WHEN SUM(CASE WHEN cpu_status = 'unavailable' THEN 1 ELSE 0 END) > 0 THEN 'unavailable'
				WHEN SUM(CASE WHEN cpu_status <> 'valid' THEN 1 ELSE 0 END) > 0 THEN 'unknown'
				ELSE 'valid'
			END,
			CASE
				WHEN SUM(CASE WHEN memory_status = 'unavailable' THEN 1 ELSE 0 END) > 0 THEN 'unavailable'
				WHEN SUM(CASE WHEN memory_status <> 'valid' THEN 1 ELSE 0 END) > 0 THEN 'unknown'
				ELSE 'valid'
			END,
			CASE
				WHEN SUM(CASE WHEN disk_status = 'unavailable' THEN 1 ELSE 0 END) > 0 THEN 'unavailable'
				WHEN SUM(CASE WHEN disk_status <> 'valid' THEN 1 ELSE 0 END) > 0 THEN 'unknown'
				ELSE 'valid'
			END,
			CASE
				WHEN SUM(CASE WHEN network_status = 'unavailable' THEN 1 ELSE 0 END) > 0 THEN 'unavailable'
				WHEN SUM(CASE WHEN network_status <> 'valid' THEN 1 ELSE 0 END) > 0 THEN 'unknown'
				ELSE 'valid'
			END
		FROM metrics WHERE server_id = ? AND ts >= ?
		GROUP BY b ORDER BY b`, bucket, bucket, serverID, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MetricPoint{}
	for rows.Next() {
		var p MetricPoint
		if err := rows.Scan(&p.TS, &p.CPU, &p.MemUsed, &p.MemTotal, &p.DiskUsed, &p.DiskTotal,
			&p.Load1, &p.Load5, &p.Load15, &p.NetRxRate, &p.NetTxRate, &p.CPUStatus, &p.MemoryStatus, &p.DiskStatus, &p.NetworkStatus); err != nil {
			return nil, err
		}
		normalizeMetric(&p)
		out = append(out, p)
	}
	return out, rows.Err()
}

// LatestMetrics returns the most recent stored metric point per server since the given cutoff.
func (s *Store) LatestMetrics(ctx context.Context, since time.Time) (map[string]MetricPoint, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT m.server_id, m.ts, m.cpu, m.mem_used, m.mem_total, m.disk_used, m.disk_total,
			m.load1, m.load5, m.load15, m.net_rx_rate, m.net_tx_rate,
			m.cpu_status, m.memory_status, m.disk_status, m.network_status
		FROM metrics m
		INNER JOIN (
			SELECT server_id, MAX(ts) AS max_ts
			FROM metrics
			WHERE ts >= ?
			GROUP BY server_id
		) latest ON m.server_id = latest.server_id AND m.ts = latest.max_ts`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]MetricPoint{}
	for rows.Next() {
		var serverID string
		var p MetricPoint
		if err := rows.Scan(&serverID, &p.TS, &p.CPU, &p.MemUsed, &p.MemTotal, &p.DiskUsed, &p.DiskTotal,
			&p.Load1, &p.Load5, &p.Load15, &p.NetRxRate, &p.NetTxRate, &p.CPUStatus, &p.MemoryStatus, &p.DiskStatus, &p.NetworkStatus); err != nil {
			return nil, err
		}
		normalizeMetric(&p)
		out[serverID] = p
	}
	return out, rows.Err()
}

func (s *Store) PurgeMetrics(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM metrics WHERE ts < ?`, before.Unix())
	return err
}
