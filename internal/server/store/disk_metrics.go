package store

import (
	"context"
	"time"
)

// DiskMetricPoint represents a 1-minute per-mountpoint disk utilization sample
// aligned with agent.proto DiskPartitionMetrics (field 18).
type DiskMetricPoint struct {
	OrgID          string  `json:"org_id,omitempty"`
	ServerID       string  `json:"server_id"`
	TS             int64   `json:"ts"`
	MountPoint     string  `json:"mount_point"`
	Device         string  `json:"device"`
	FSType         string  `json:"fs_type"`
	UsedBytes      int64   `json:"used_bytes"`
	TotalBytes     int64   `json:"total_bytes"`
	InodesUsed     int64   `json:"inodes_used"`
	InodesTotal    int64   `json:"inodes_total"`
	ReadBytesRate  float64 `json:"read_bytes_rate"`
	WriteBytesRate float64 `json:"write_bytes_rate"`
	ReadIOPS       float64 `json:"read_iops"`
	WriteIOPS      float64 `json:"write_iops"`
}

// InsertDiskMetrics atomically upserts per-mountpoint disk metrics for serverID.
func (s *Store) InsertDiskMetrics(ctx context.Context, serverID string, points []DiskMetricPoint) error {
	if len(points) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, p := range points {
		orgID := p.OrgID
		if orgID == "" {
			orgID = "default"
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO disk_metrics_1m (
				org_id, server_id, ts, mount_point, device, fs_type,
				used_bytes, total_bytes, inodes_used, inodes_total,
				read_bytes_rate, write_bytes_rate, read_iops, write_iops
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (server_id, mount_point, ts) DO UPDATE SET
				device           = EXCLUDED.device,
				fs_type          = EXCLUDED.fs_type,
				used_bytes       = EXCLUDED.used_bytes,
				total_bytes      = EXCLUDED.total_bytes,
				inodes_used      = EXCLUDED.inodes_used,
				inodes_total     = EXCLUDED.inodes_total,
				read_bytes_rate  = EXCLUDED.read_bytes_rate,
				write_bytes_rate = EXCLUDED.write_bytes_rate,
				read_iops        = EXCLUDED.read_iops,
				write_iops       = EXCLUDED.write_iops`,
			orgID, serverID, p.TS, p.MountPoint, p.Device, p.FSType,
			p.UsedBytes, p.TotalBytes, p.InodesUsed, p.InodesTotal,
			p.ReadBytesRate, p.WriteBytesRate, p.ReadIOPS, p.WriteIOPS,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// QueryDiskMetrics returns per-mountpoint disk metrics for serverID since the given time.
func (s *Store) QueryDiskMetrics(ctx context.Context, serverID, mountPoint string, since time.Time) ([]DiskMetricPoint, error) {
	q := `SELECT org_id, server_id, ts, mount_point, device, fs_type, used_bytes, total_bytes, inodes_used, inodes_total, read_bytes_rate, write_bytes_rate, read_iops, write_iops
		FROM disk_metrics_1m WHERE server_id = ? AND ts >= ?`
	args := []any{serverID, since.Unix()}
	if mountPoint != "" {
		q += ` AND mount_point = ?`
		args = append(args, mountPoint)
	}
	q += ` ORDER BY ts ASC, mount_point ASC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DiskMetricPoint, 0)
	for rows.Next() {
		var p DiskMetricPoint
		if err := rows.Scan(&p.OrgID, &p.ServerID, &p.TS, &p.MountPoint, &p.Device, &p.FSType,
			&p.UsedBytes, &p.TotalBytes, &p.InodesUsed, &p.InodesTotal,
			&p.ReadBytesRate, &p.WriteBytesRate, &p.ReadIOPS, &p.WriteIOPS); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// LatestDiskMetrics returns the most recent stored sample for each mountpoint on serverID.
func (s *Store) LatestDiskMetrics(ctx context.Context, serverID string) ([]DiskMetricPoint, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.org_id, d.server_id, d.ts, d.mount_point, d.device, d.fs_type,
		       d.used_bytes, d.total_bytes, d.inodes_used, d.inodes_total,
		       d.read_bytes_rate, d.write_bytes_rate, d.read_iops, d.write_iops
		FROM disk_metrics_1m d
		JOIN (
			SELECT mount_point, MAX(ts) AS max_ts
			FROM disk_metrics_1m
			WHERE server_id = ?
			GROUP BY mount_point
		) latest ON latest.mount_point = d.mount_point AND latest.max_ts = d.ts
		WHERE d.server_id = ?
		ORDER BY d.mount_point ASC`, serverID, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DiskMetricPoint, 0)
	for rows.Next() {
		var p DiskMetricPoint
		if err := rows.Scan(&p.OrgID, &p.ServerID, &p.TS, &p.MountPoint, &p.Device, &p.FSType,
			&p.UsedBytes, &p.TotalBytes, &p.InodesUsed, &p.InodesTotal,
			&p.ReadBytesRate, &p.WriteBytesRate, &p.ReadIOPS, &p.WriteIOPS); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PurgeDiskMetrics removes disk_metrics_1m rows older than before.
func (s *Store) PurgeDiskMetrics(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM disk_metrics_1m WHERE ts < ?`, before.Unix())
	return err
}
