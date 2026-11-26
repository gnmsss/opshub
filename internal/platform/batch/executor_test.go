package batch

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestBatchExecutorBoundedConcurrencyAndOrder(t *testing.T) {
	hosts := []string{"h1", "h2", "h3", "h4", "h5", "h6"}
	var active, peak atomic.Int32

	res := Run(context.Background(), hosts, Options{Concurrency: 2, PerHostTTL: time.Second}, func(_ context.Context, hostID string) (string, error) {
		cur := active.Add(1)
		for {
			p := peak.Load()
			if cur <= p || peak.CompareAndSwap(p, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		active.Add(-1)
		if hostID == "h4" {
			return "", errors.New("unreachable")
		}
		return "ok:" + hostID, nil
	})

	if len(res) != len(hosts) {
		t.Fatalf("len=%d want %d", len(res), len(hosts))
	}
	if peak.Load() > 2 {
		t.Fatalf("concurrency peak=%d exceeded limit 2", peak.Load())
	}
	for i, h := range hosts {
		if res[i].HostID != h {
			t.Fatalf("order mismatch at %d: got %q want %q", i, res[i].HostID, h)
		}
		if h == "h4" {
			if res[i].Err == nil || res[i].ErrText != "unreachable" {
				t.Fatalf("expected error on h4, got %+v", res[i])
			}
		} else if res[i].Value != "ok:"+h {
			t.Fatalf("unexpected value at %s: %+v", h, res[i])
		}
	}

	// Verify DurationMs serializes as real milliseconds (not nanoseconds).
	raw, err := json.Marshal(res[0])
	if err != nil {
		t.Fatalf("marshal HostResult: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal HostResult: %v", err)
	}
	ms, ok := obj["duration_ms"].(float64)
	if !ok || ms < 10 || ms > 5000 {
		t.Fatalf("duration_ms=%v want millisecond magnitude (10..5000)", obj["duration_ms"])
	}
}

func TestBatchExecutorDedupeCancelAndCap(t *testing.T) {
	// Deduplication preserves first-seen order and skips blank entries.
	res := Run(context.Background(), []string{"h1", "h2", "h1", "  ", "h2", "h3"}, Options{Concurrency: 9999}, func(_ context.Context, hostID string) (string, error) {
		return hostID, nil
	})
	if len(res) != 3 || res[0].HostID != "h1" || res[1].HostID != "h2" || res[2].HostID != "h3" {
		t.Fatalf("unexpected deduped results: %+v", res)
	}

	// Canceled parent context MUST short-circuit unstarted hosts without invoking fn.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var invoked atomic.Int32
	cRes := Run(ctx, []string{"a", "b", "c"}, Options{Concurrency: 2}, func(_ context.Context, hostID string) (string, error) {
		invoked.Add(1)
		return hostID, nil
	})
	if invoked.Load() != 0 {
		t.Fatalf("expected 0 invocations on canceled ctx, got %d", invoked.Load())
	}
	for _, r := range cRes {
		if !errors.Is(r.Err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %+v", r)
		}
	}
}
