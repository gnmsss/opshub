package hub

import (
	"context"
	"io"
	"log/slog"
	"math"
	a "opshub/gen/opshub/agent/v1"
	"testing"
	"time"
)

func TestHeartbeatMetricValidity(t *testing.T) {
	for _, state := range []string{"valid", "unavailable", "", "future"} {
		h := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		c := &conn{ctx: context.Background()}
		m := &a.Metrics{CpuPercent: 0, MemTotal: 100, DiskTotal: 100, CpuStatus: state, MemoryStatus: state, DiskStatus: state}
		h.handle("test", c, &a.ConnectRequest{Payload: &a.ConnectRequest_Heartbeat{Heartbeat: &a.Heartbeat{Metrics: m}}})
		want := state
		if state == "" || state == "future" {
			want = "unknown"
		}
		if c.metrics.CPUStatus != want || c.metrics.MemoryStatus != want || c.metrics.DiskStatus != want {
			t.Fatalf("status %+v", c.metrics)
		}
	}
	h := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c := &conn{}
	h.handle("test", c, &a.ConnectRequest{Payload: &a.ConnectRequest_Heartbeat{Heartbeat: &a.Heartbeat{Metrics: &a.Metrics{CpuPercent: math.Inf(1), MemUsed: 2, MemTotal: 1, DiskTotal: math.MaxUint64, CpuStatus: "valid", MemoryStatus: "valid", DiskStatus: "valid"}}}})
	if c.metrics.CPUStatus != "unavailable" || c.metrics.MemoryStatus != "unavailable" || c.metrics.DiskStatus != "unavailable" || c.metrics.CPUPercent != 0 || c.metrics.DiskTotal != 0 {
		t.Fatal(c.metrics)
	}
}
func TestMinuteValidity(t *testing.T) {
	for _, state := range []string{"valid", "unknown", "unavailable"} {
		var a minuteAgg
		now := time.Unix(1800000000, 0)
		a.add(now, &Metrics{CPUStatus: "valid", MemoryStatus: "valid", DiskStatus: "valid", CPUPercent: 0, MemTotal: 100, DiskTotal: 200})
		a.add(now.Add(time.Second), &Metrics{CPUStatus: state, MemoryStatus: state, DiskStatus: state, CPUPercent: 20, MemTotal: 100, DiskTotal: 200})
		p := a.result()
		if p.CPUStatus != state || p.MemoryStatus != state || p.DiskStatus != state {
			t.Fatal(p)
		}
		if state == "unavailable" && p.CPU != 0 {
			t.Fatal("failed sample averaged healthy")
		}
		if state == "valid" && p.CPU != 10 {
			t.Fatal(p)
		}
	}
	var a minuteAgg
	if p := a.result(); p.CPUStatus != "unknown" || math.IsNaN(p.CPU) {
		t.Fatal(p)
	}
}

func TestWireUsageExactIntegerBoundary(t *testing.T) {
	for _, v := range [][2]uint64{{(1 << 54) + 1, 1 << 54}, {0, math.MaxUint64}, {1, 0}} {
		if s, u, n := normalizeWireUsage("valid", v[0], v[1]); s != "unavailable" || u != 0 || n != 0 {
			t.Fatal(s, u, n)
		}
	}
	if s, u, n := normalizeWireUsage("valid", 0, 1<<54); s != "valid" || u != 0 || n != 1<<54 {
		t.Fatal(s, u, n)
	}
}
