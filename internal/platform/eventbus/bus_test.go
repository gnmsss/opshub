package eventbus

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type sampleEvent struct {
	topic string
	at    time.Time
	value string
}

func (e sampleEvent) Topic() string         { return e.topic }
func (e sampleEvent) OccurredAt() time.Time { return e.at }

func TestBusPublishSubscribeAndShutdown(t *testing.T) {
	bus := New(32, 2, nil)

	var count atomic.Int32
	unsub := SubscribeTyped(bus, "host.offline", func(_ context.Context, ev sampleEvent) {
		if ev.value == "node-1" {
			count.Add(1)
		}
	})
	// Verify panic recovery does not crash workers.
	bus.Subscribe("host.offline", func(_ context.Context, _ Event) {
		panic("boom")
	})

	if err := bus.Publish(context.Background(), sampleEvent{topic: "host.offline", at: time.Now(), value: "node-1"}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if err := bus.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	unsub()

	if count.Load() != 1 {
		t.Fatalf("expected 1 delivered event, got %d", count.Load())
	}
	if err := bus.Publish(context.Background(), sampleEvent{topic: "host.offline", at: time.Now()}); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed after shutdown, got %v", err)
	}
}

func TestBusFullQueueBlocksAndShutdownCancelsHandlers(t *testing.T) {
	bus := New(1, 1, nil)
	started := make(chan struct{})
	handlerCanceled := make(chan struct{})

	bus.Subscribe("slow.topic", func(ctx context.Context, _ Event) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-ctx.Done()
		select {
		case <-handlerCanceled:
		default:
			close(handlerCanceled)
		}
	})

	// 1st event enters the single worker and blocks inside handler.
	if err := bus.Publish(context.Background(), sampleEvent{topic: "slow.topic", at: time.Now()}); err != nil {
		t.Fatalf("publish #1: %v", err)
	}
	<-started

	// 2nd event fills the queue buffer of size 1.
	if err := bus.Publish(context.Background(), sampleEvent{topic: "slow.topic", at: time.Now()}); err != nil {
		t.Fatalf("publish #2: %v", err)
	}

	// 3rd event must block on full queue until caller ctx expires (never drop immediately).
	shortCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := bus.Publish(shortCtx, sampleEvent{topic: "slow.topic", at: time.Now()})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded when queue full, got %v", err)
	}
	if time.Since(start) < 25*time.Millisecond {
		t.Fatalf("Publish returned too quickly instead of blocking on full queue")
	}

	// Shutdown with short timeout cancels the bus-derived handler context.
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer shutCancel()
	if err := bus.Shutdown(shutCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected Shutdown DeadlineExceeded, got %v", err)
	}
	select {
	case <-handlerCanceled:
	case <-time.After(time.Second):
		t.Fatalf("in-flight handler context was not canceled on Shutdown")
	}
}
