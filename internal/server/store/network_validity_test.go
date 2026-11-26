package store

import (
	"context"
	"database/sql"
	"math"
	"path/filepath"
	"testing"
	"time"
)

func TestNetworkValidityLegacyMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`CREATE TABLE schema_version(version INTEGER NOT NULL)`); e != nil {
		t.Fatal(e)
	}
	cut := 0
	for i, m := range migrations {
		if m == networkValidityMigration {
			cut = i
			break
		}
	}
	for i, m := range migrations[:cut] {
		if _, e = db.Exec(m); e != nil {
			t.Fatal(e)
		}
		if _, e = db.Exec(`INSERT INTO schema_version VALUES(?)`, i+1); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec(`INSERT INTO servers(id,name,secret_hash,created_at,mode) VALUES('net-test','synthetic','synthetic',1,'agent'); INSERT INTO metrics VALUES('net-test',60,0,0,100,0,200,0,0,0,123,456,'valid','valid','valid')`); e != nil {
		t.Fatal(e)
	}
	db.Close()
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	ctx := context.Background()
	got, e := s.QueryMetrics(ctx, "net-test", time.Unix(0, 0), 60)
	if e != nil || len(got) != 1 || got[0].NetworkStatus != "unknown" || got[0].NetRxRate != 123 || got[0].CPUStatus != "valid" {
		t.Fatal(got, e)
	}
	for _, p := range []MetricPoint{{TS: 120, NetworkStatus: "valid"}, {TS: 180, NetworkStatus: "valid", NetRxRate: 20, NetTxRate: 40}, {TS: 240, NetworkStatus: "unavailable"}, {TS: 300, NetworkStatus: "valid", NetRxRate: 20}, {TS: 360, NetworkStatus: "valid", NetRxRate: math.Inf(1)}} {
		if e = s.InsertMetric(ctx, "net-test", p); e != nil {
			t.Fatal(e)
		}
	}
	got, e = s.QueryMetrics(ctx, "net-test", time.Unix(120, 0), 120)
	if e != nil || len(got) != 3 {
		t.Fatal(got, e)
	}
	if got[0].NetworkStatus != "valid" || got[0].NetRxRate != 10 || got[0].NetTxRate != 20 {
		t.Fatal(got[0])
	}
	for _, p := range got[1:] {
		if p.NetworkStatus != "unavailable" || p.NetRxRate != 0 || p.NetTxRate != 0 {
			t.Fatal(p)
		}
	}
	got, e = s.QueryMetrics(ctx, "net-test", time.Unix(0, 0), 240)
	if e != nil || got[0].NetworkStatus != "unknown" {
		t.Fatal(got, e)
	}
	got, e = s.QueryMetrics(ctx, "net-test", time.Unix(1000, 0), 60)
	if e != nil || len(got) != 0 {
		t.Fatal(got, e)
	}
}
