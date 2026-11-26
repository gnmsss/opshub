package store

import (
	"context"
	"database/sql"
	"math"
	"path/filepath"
	"testing"
	"time"
)

func TestMetricValidityMigrationAndBuckets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`CREATE TABLE schema_version(version INTEGER NOT NULL)`); e != nil {
		t.Fatal(e)
	}
	cut := 0
	for i, m := range migrations {
		if m == metricValidityMigration {
			cut = i
			break
		}
	}
	for i, m := range migrations[:cut] {
		if _, e = db.Exec(m); e != nil {
			t.Fatalf("old migration %d: %v", i, e)
		}
		if _, e = db.Exec(`INSERT INTO schema_version VALUES(?)`, i+1); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec(`INSERT INTO servers(id,name,secret_hash,created_at,mode) VALUES('metrics-test','synthetic','synthetic',1,'agent'); INSERT INTO metrics VALUES('metrics-test',60,0,0,100,0,200,0,0,0,0,0)`); e != nil {
		t.Fatal(e)
	}
	db.Close()
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	ctx := context.Background()
	got, e := s.QueryMetrics(ctx, "metrics-test", time.Unix(0, 0), 60)
	if e != nil || len(got) != 1 {
		t.Fatal(got, e)
	}
	if got[0].CPUStatus != "unknown" || got[0].MemoryStatus != "unknown" || got[0].DiskStatus != "unknown" || got[0].MemTotal != 100 {
		t.Fatal("legacy", got)
	}
	for _, p := range []MetricPoint{
		{TS: 120, CPUStatus: "valid", MemoryStatus: "valid", DiskStatus: "valid", CPU: 0, MemTotal: 100, DiskTotal: 200},
		{TS: 180, CPUStatus: "valid", MemoryStatus: "valid", DiskStatus: "valid", CPU: 20, MemTotal: 100, DiskTotal: 200},
		{TS: 240, CPUStatus: "unavailable", MemoryStatus: "unavailable", DiskStatus: "unavailable"},
		{TS: 300, CPUStatus: "valid", MemoryStatus: "valid", DiskStatus: "valid", CPU: 40, MemTotal: 100, DiskTotal: 200},
		{TS: 360, CPUStatus: "valid", MemoryStatus: "valid", DiskStatus: "valid", CPU: math.NaN(), MemUsed: 200, MemTotal: 100, DiskTotal: math.MaxFloat64},
	} {
		if e = s.InsertMetric(ctx, "metrics-test", p); e != nil {
			t.Fatal(e)
		}
	}
	got, e = s.QueryMetrics(ctx, "metrics-test", time.Unix(120, 0), 120)
	if e != nil || len(got) != 3 {
		t.Fatal(got, e)
	}
	if got[0].CPUStatus != "valid" || got[0].CPU != 10 || got[0].MemoryStatus != "valid" || got[0].MemUsed != 0 {
		t.Fatal("valid bucket", got[0])
	}
	for _, p := range got[1:] {
		if p.CPUStatus != "unavailable" || p.MemoryStatus != "unavailable" || p.DiskStatus != "unavailable" || p.CPU != 0 || p.MemTotal != 0 {
			t.Fatal("unavailable bucket", p)
		}
	}
	got, e = s.QueryMetrics(ctx, "metrics-test", time.Unix(0, 0), 240)
	if e != nil || got[0].CPUStatus != "unknown" {
		t.Fatal("mixed legacy", got, e)
	}
	got, e = s.QueryMetrics(ctx, "metrics-test", time.Unix(1000, 0), 60)
	if e != nil || len(got) != 0 {
		t.Fatal("no invented samples", got, e)
	}
}
func TestMetricNormalization(t *testing.T) {
	for _, v := range []float64{math.NaN(), math.Inf(-1), -1, 101} {
		if s, n := NormalizeCPU("valid", v); s != "unavailable" || n != 0 {
			t.Fatal(s, n)
		}
	}
	if s, n := NormalizeCPU("future", 20); s != "unknown" || n != 20 {
		t.Fatal(s, n)
	}
	for _, pair := range [][2]float64{{0, 0}, {2, 1}, {0, math.Exp2(63)}, {-1, 100}} {
		if s, u, n := NormalizeUsage("valid", pair[0], pair[1]); s != "unavailable" || u != 0 || n != 0 {
			t.Fatal(s, u, n)
		}
	}
	if s, u, n := NormalizeUsage("", 0, 0); s != "unknown" || u != 0 || n != 0 {
		t.Fatal(s, u, n)
	}
}
