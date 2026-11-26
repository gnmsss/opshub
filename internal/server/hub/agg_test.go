package hub

import (
	"testing"
	"time"
)

func TestMinuteAggregation(t *testing.T) {
	var a minuteAgg
	t0 := time.Unix(1_800_000_000/60*60, 0) // minute-aligned

	for i, cpu := range []float64{10, 20, 30} {
		if flush, _ := a.add(t0.Add(time.Duration(i*5)*time.Second), &Metrics{CPUPercent: cpu, NetRxRate: 100}); flush {
			t.Fatal("must not flush within the same minute")
		}
	}
	flush, p := a.add(t0.Add(time.Minute), &Metrics{CPUPercent: 90})
	if !flush {
		t.Fatal("expected flush when a new minute starts")
	}
	if p.TS != t0.Unix() || p.CPU != 20 || p.NetRxRate != 100 {
		t.Fatalf("unexpected point: %+v", p)
	}
	if a.n != 1 || a.sum.CPU != 90 {
		t.Fatalf("new minute should start with the latest sample, got n=%d sum=%v", a.n, a.sum.CPU)
	}
}
