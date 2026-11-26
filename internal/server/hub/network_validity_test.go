package hub

import (
	"io"
	"log/slog"
	"math"
	a "opshub/gen/opshub/agent/v1"
	"testing"
	"time"
)

func TestNetworkHeartbeatValidity(t *testing.T) {
	for _, tc := range []struct {
		s      string
		rx, tx float64
		want   string
	}{{"valid", 0, 0, "valid"}, {"valid", 10, 20, "valid"}, {"", 0, 0, "unknown"}, {"future", 5, 10, "unknown"}, {"unavailable", 10, 20, "unavailable"}, {"valid", math.NaN(), 0, "unavailable"}, {"valid", 0, math.Inf(1), "unavailable"}, {"valid", -1, 0, "unavailable"}} {
		h := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		c := &conn{metrics: &Metrics{At: time.Now().Add(-time.Second).UnixMilli(), NetRxBytes: 1, NetTxBytes: 1}}
		m := &a.Metrics{NetworkStatus: tc.s, NetRxRate: tc.rx, NetTxRate: tc.tx, NetRxBytes: 999999, NetTxBytes: 999999}
		h.handle("synthetic", c, &a.ConnectRequest{Payload: &a.ConnectRequest_Heartbeat{Heartbeat: &a.Heartbeat{Metrics: m, Timestamp: time.Now().UnixMilli()}}})
		if c.metrics.NetworkStatus != tc.want {
			t.Fatal(c.metrics)
		}
		if tc.want == "valid" && (c.metrics.NetRxRate != tc.rx || c.metrics.NetTxRate != tc.tx) {
			t.Fatal("must not derive from arrival time", c.metrics)
		}
		if tc.want == "unavailable" && (c.metrics.NetRxRate != 0 || c.metrics.NetTxRate != 0) {
			t.Fatal("invalid placeholder", c.metrics)
		}
		if tc.s == "" && c.metrics.NetRxRate != 0 {
			t.Fatal("legacy aggregate inferred rate")
		}
	}
}
func TestNetworkMinuteValidity(t *testing.T) {
	for _, status := range []string{"valid", "unknown", "unavailable"} {
		var a minuteAgg
		now := time.Unix(1800000000, 0)
		a.add(now, &Metrics{NetworkStatus: "valid", NetRxRate: 0, NetTxRate: 0})
		a.add(now.Add(time.Second), &Metrics{NetworkStatus: status, NetRxRate: 20, NetTxRate: 40})
		p := a.result()
		if p.NetworkStatus != status {
			t.Fatal(p)
		}
		if status == "valid" && (p.NetRxRate != 10 || p.NetTxRate != 20) {
			t.Fatal(p)
		}
		if status == "unavailable" && (p.NetRxRate != 0 || p.NetTxRate != 0) {
			t.Fatal(p)
		}
	}
}

func TestNetworkTimestampBounds(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, tc := range []struct {
		ts int64
		ok bool
	}{{now.Add(-15 * time.Second).UnixMilli(), true}, {now.Add(5 * time.Second).UnixMilli(), true}, {now.Add(-15*time.Second).UnixMilli() - 1, false}, {now.Add(5*time.Second).UnixMilli() + 1, false}, {0, false}, {math.MaxInt64, false}, {math.MinInt64, false}} {
		if networkTimestampUsable(now, tc.ts) != tc.ok {
			t.Fatal(tc)
		}
	}
	for _, ts := range []int64{0, time.Now().Add(-time.Minute).UnixMilli(), time.Now().Add(time.Minute).UnixMilli(), math.MaxInt64, math.MinInt64} {
		h := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		c := &conn{}
		m := &a.Metrics{NetworkStatus: "valid", NetRxRate: 10, NetTxRate: 20}
		h.handle("synthetic", c, &a.ConnectRequest{Payload: &a.ConnectRequest_Heartbeat{Heartbeat: &a.Heartbeat{Metrics: m, Timestamp: ts}}})
		if c.metrics.NetworkStatus != "unavailable" || c.metrics.NetRxRate != 0 || c.metrics.NetTxRate != 0 {
			t.Fatal(c.metrics)
		}
	}
}
