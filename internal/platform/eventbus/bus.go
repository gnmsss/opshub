// Package eventbus provides a lightweight, typed, in-process asynchronous
// event bus with graceful shutdown for alerting, audit, and module decoupling.
package eventbus

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrClosed    = errors.New("eventbus: bus closed")
	ErrQueueFull = errors.New("eventbus: queue full")
)

// Event is implemented by domain events published onto the bus.
type Event interface {
	Topic() string
	OccurredAt() time.Time
}

// Handler consumes an event for a subscribed topic.
type Handler func(ctx context.Context, ev Event)

type subscription struct {
	id      uint64
	topic   string
	handler Handler
}

type queuedEvent struct {
	ev Event
}

// Bus dispatches published events asynchronously to subscribers.
type Bus struct {
	log       *slog.Logger
	busCtx    context.Context
	busCancel context.CancelFunc
	queue     chan queuedEvent
	done      chan struct{}
	wg        sync.WaitGroup
	pubWG     sync.WaitGroup
	mu        sync.RWMutex
	subs      map[string][]subscription
	nextID    atomic.Uint64
	closed    atomic.Bool
	closeMu   sync.RWMutex
}

// New creates an async event bus with the given queue capacity and worker count.
func New(queueSize, workers int, log *slog.Logger) *Bus {
	if queueSize <= 0 {
		queueSize = 256
	}
	if workers <= 0 {
		workers = 2
	}
	if log == nil {
		log = slog.Default()
	}
	busCtx, busCancel := context.WithCancel(context.Background())
	b := &Bus{
		log:       log,
		busCtx:    busCtx,
		busCancel: busCancel,
		queue:     make(chan queuedEvent, queueSize),
		done:      make(chan struct{}),
		subs:      make(map[string][]subscription),
	}
	for i := 0; i < workers; i++ {
		b.wg.Add(1)
		go b.worker()
	}
	return b
}

// Subscribe registers a handler for topic and returns an unsubscribe function.
func (b *Bus) Subscribe(topic string, fn Handler) func() {
	if b == nil || topic == "" || fn == nil {
		return func() {}
	}
	id := b.nextID.Add(1)
	b.mu.Lock()
	b.subs[topic] = append(b.subs[topic], subscription{id: id, topic: topic, handler: fn})
	b.mu.Unlock()
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		list := b.subs[topic]
		for i, s := range list {
			if s.id == id {
				b.subs[topic] = append(list[:i], list[i+1:]...)
				break
			}
		}
	}
}

// SubscribeTyped registers a strongly-typed handler for a specific Event type.
func SubscribeTyped[T Event](b *Bus, topic string, fn func(ctx context.Context, ev T)) func() {
	if fn == nil {
		return func() {}
	}
	return b.Subscribe(topic, func(ctx context.Context, ev Event) {
		if typed, ok := ev.(T); ok {
			fn(ctx, typed)
		}
	})
}

// Publish enqueues an event for async delivery. When the queue is full, Publish
// blocks until queue space becomes available, ctx expires, or the bus shuts down.
func (b *Bus) Publish(ctx context.Context, ev Event) error {
	if b == nil || ev == nil || ev.Topic() == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	b.closeMu.RLock()
	if b.closed.Load() {
		b.closeMu.RUnlock()
		return ErrClosed
	}
	b.pubWG.Add(1)
	b.closeMu.RUnlock()
	defer b.pubWG.Done()

	select {
	case b.queue <- queuedEvent{ev: ev}:
		return nil
	case <-b.done:
		return ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Shutdown stops accepting new publishes, waits for queued events to finish
// processing until ctx expires, and cancels the bus-derived handler context so
// in-flight handlers terminate cleanly when shutdown completes or times out.
func (b *Bus) Shutdown(ctx context.Context) error {
	if b == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	b.closeMu.Lock()
	if !b.closed.Swap(true) {
		close(b.done)
		b.closeMu.Unlock()
		b.pubWG.Wait()
		close(b.queue)
	} else {
		b.closeMu.Unlock()
	}

	finished := make(chan struct{})
	go func() {
		b.wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
		b.busCancel()
		return nil
	case <-ctx.Done():
		// Cancel in-flight handlers derived from the bus lifecycle context.
		b.busCancel()
		return ctx.Err()
	}
}

func (b *Bus) worker() {
	defer b.wg.Done()
	for item := range b.queue {
		b.dispatch(b.busCtx, item.ev)
	}
}

func (b *Bus) dispatch(ctx context.Context, ev Event) {
	b.mu.RLock()
	list := append([]subscription(nil), b.subs[ev.Topic()]...)
	wild := append([]subscription(nil), b.subs["*"]...)
	b.mu.RUnlock()

	for _, sub := range append(list, wild...) {
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					b.log.Error("eventbus handler panic", "topic", ev.Topic(), "panic", rec)
				}
			}()
			sub.handler(ctx, ev)
		}()
	}
}
