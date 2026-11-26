package extension

import (
	"context"
	"sync"
)

// MaintenanceDrainer pauses a background write loop and drains any in-flight
// execution before a control-plane upgrade enters its consistent DB snapshot phase.
type MaintenanceDrainer interface {
	PauseAndDrain(ctx context.Context) error
	Resume()
}

// NamedMaintenanceDrainer associates a human-readable identifier with a drainer.
type NamedMaintenanceDrainer struct {
	Name    string
	Drainer MaintenanceDrainer
}

// LoopDrainer is a lightweight, zero-value-ready pause/drain gate for periodic
// background loops. Callers wrap each tick with Enter()/Leave() (or RunTick).
type LoopDrainer struct {
	mu        sync.Mutex
	paused    bool
	inFlight  int
	drainedCh chan struct{}
}

// Enter attempts to begin a background tick. Returns false if paused.
func (d *LoopDrainer) Enter() bool {
	if d == nil {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.paused {
		return false
	}
	d.inFlight++
	return true
}

// Leave marks the end of a background tick started with Enter().
func (d *LoopDrainer) Leave() {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.inFlight > 0 {
		d.inFlight--
	}
	if d.paused && d.inFlight == 0 && d.drainedCh != nil {
		close(d.drainedCh)
		d.drainedCh = nil
	}
	d.mu.Unlock()
}

// RunTick executes fn only if the loop is not paused, tracking in-flight state cleanly.
func (d *LoopDrainer) RunTick(fn func()) bool {
	if !d.Enter() {
		return false
	}
	defer d.Leave()
	fn()
	return true
}

// PauseAndDrain blocks new ticks and waits until all in-flight ticks finish or ctx expires.
func (d *LoopDrainer) PauseAndDrain(ctx context.Context) error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	d.paused = true
	if d.inFlight == 0 {
		d.mu.Unlock()
		return nil
	}
	ch := d.drainedCh
	if ch == nil {
		ch = make(chan struct{})
		d.drainedCh = ch
	}
	d.mu.Unlock()

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		// [R2-P1-1] Reset paused on timeout/cancellation so the loop never stays permanently frozen.
		d.mu.Lock()
		d.paused = false
		d.mu.Unlock()
		return ctx.Err()
	}
}

// Resume lifts the pause gate so subsequent ticks may execute normally.
func (d *LoopDrainer) Resume() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.paused = false
	d.mu.Unlock()
}

// Paused reports whether the loop gate is currently paused.
func (d *LoopDrainer) Paused() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.paused
}
