package store

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestMetricsSQLPortabilityAndIndex(t *testing.T) {
	// 1. Static portability check on metrics.go source.
	srcBytes, err := os.ReadFile("metrics.go")
	if err != nil {
		t.Fatalf("read metrics.go: %v", err)
	}
	src := string(srcBytes)
	if strings.Contains(strings.ToUpper(src), "INSERT OR REPLACE") {
		t.Fatalf("metrics.go must not use SQLite-specific INSERT OR REPLACE")
	}
	if !strings.Contains(strings.ToUpper(src), "ON CONFLICT") {
		t.Fatalf("metrics.go must use portable ON CONFLICT DO UPDATE")
	}
	if regexp.MustCompile(`SUM\([^)]*(=|<>)`).MatchString(src) {
		// Ensure every SUM with comparison uses CASE WHEN rather than SQLite boolean sum.
		reSum := regexp.MustCompile(`SUM\([^)]+\)`)
		for _, match := range reSum.FindAllString(src, -1) {
			if (strings.Contains(match, "=") || strings.Contains(match, "<>")) && !strings.Contains(strings.ToUpper(match), "CASE WHEN") {
				t.Fatalf("found non-portable SQLite boolean SUM: %s", match)
			}
		}
	}

	// 2. Verify idx_metrics_ts exists on metrics(ts).
	s := open(t)
	var idxName string
	err = s.db.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='metrics' AND name='idx_metrics_ts'`).Scan(&idxName)
	if err != nil || idxName != "idx_metrics_ts" {
		t.Fatalf("expected idx_metrics_ts index on metrics(ts), got name=%q err=%v", idxName, err)
	}

	// 3. Verify ON CONFLICT upsert, QueryMetrics, LatestMetrics, and PurgeMetrics.
	ctx := context.Background()
	u, _ := s.CreateUser(ctx, "admin", "hash")
	tok, _, _ := s.CreateEnrollToken(ctx, u.ID, time.Hour)
	srv, _, err := s.RegisterServer(ctx, tok, HostInfo{Hostname: "metrics-host"})
	if err != nil {
		t.Fatal(err)
	}

	ts1 := time.Now().UTC().Truncate(time.Minute).Add(-2 * time.Minute).Unix()
	ts2 := ts1 + 60

	if err := s.InsertMetric(ctx, srv.ID, MetricPoint{
		TS: ts1, CPUStatus: "valid", CPU: 15,
		MemoryStatus: "valid", MemUsed: 200, MemTotal: 1000,
		DiskStatus: "valid", DiskUsed: 300, DiskTotal: 1000,
		NetworkStatus: "valid", NetRxRate: 10, NetTxRate: 20,
	}); err != nil {
		t.Fatalf("InsertMetric initial: %v", err)
	}
	// Upsert same (server_id, ts1) via ON CONFLICT DO UPDATE
	if err := s.InsertMetric(ctx, srv.ID, MetricPoint{
		TS: ts1, CPUStatus: "valid", CPU: 55,
		MemoryStatus: "valid", MemUsed: 400, MemTotal: 1000,
		DiskStatus: "valid", DiskUsed: 500, DiskTotal: 1000,
		NetworkStatus: "valid", NetRxRate: 30, NetTxRate: 40,
	}); err != nil {
		t.Fatalf("InsertMetric upsert: %v", err)
	}
	if err := s.InsertMetric(ctx, srv.ID, MetricPoint{
		TS: ts2, CPUStatus: "valid", CPU: 75,
		MemoryStatus: "valid", MemUsed: 600, MemTotal: 1000,
		DiskStatus: "valid", DiskUsed: 700, DiskTotal: 1000,
		NetworkStatus: "valid", NetRxRate: 50, NetTxRate: 60,
	}); err != nil {
		t.Fatalf("InsertMetric ts2: %v", err)
	}

	pts, err := s.QueryMetrics(ctx, srv.ID, time.Unix(ts1, 0), 60)
	if err != nil || len(pts) != 2 {
		t.Fatalf("QueryMetrics: len=%d err=%v", len(pts), err)
	}
	if pts[0].CPU != 55 || pts[1].CPU != 75 || pts[0].CPUStatus != "valid" {
		t.Fatalf("unexpected upserted points: %+v", pts)
	}

	latest, err := s.LatestMetrics(ctx, time.Unix(ts1-60, 0))
	if err != nil {
		t.Fatalf("LatestMetrics: %v", err)
	}
	if got := latest[srv.ID]; got.TS != ts2 || got.CPU != 75 {
		t.Fatalf("unexpected latest metric: %+v", got)
	}

	if err := s.PurgeMetrics(ctx, time.Unix(ts2, 0)); err != nil {
		t.Fatalf("PurgeMetrics: %v", err)
	}
	pts, err = s.QueryMetrics(ctx, srv.ID, time.Unix(ts1, 0), 60)
	if err != nil || len(pts) != 1 || pts[0].TS != ts2 {
		t.Fatalf("expected only ts2 after purge, got %+v err=%v", pts, err)
	}

	_ = filepath.Join("", "")
}
