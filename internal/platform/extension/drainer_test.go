package extension

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// [R2-P1-1] Verifies LoopDrainer.PauseAndDrain clears paused on timeout/cancellation
// so a timed-out upgrade barrier never leaves background schedulers permanently frozen.
func TestLoopDrainerPauseAndDrainTimeoutAutoResumes(t *testing.T) {
	var d LoopDrainer

	// Simulate an in-flight background tick that outlives PauseAndDrain's deadline.
	if !d.Enter() {
		t.Fatal("expected initial Enter() to succeed")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()

	err := d.PauseAndDrain(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if d.Paused() {
		t.Fatalf("LoopDrainer remained paused=true after PauseAndDrain timeout!")
	}

	// Subsequent ticks must be admitted immediately without needing an external Resume.
	if !d.Enter() {
		t.Fatalf("expected Enter() to succeed after PauseAndDrain timeout auto-resume")
	}
	d.Leave()

	// Complete the original slow tick and verify RunTick executes cleanly.
	d.Leave()
	var ran atomic.Bool
	if !d.RunTick(func() { ran.Store(true) }) || !ran.Load() {
		t.Fatalf("expected RunTick to execute normally after slow tick finished")
	}
}

func TestLoopDrainerPauseAndDrainConcurrentRaceFree(t *testing.T) {
	var d LoopDrainer
	stop := make(chan struct{})
	var wg sync.WaitGroup

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					d.RunTick(func() {
						time.Sleep(5 * time.Millisecond)
					})
				}
			}
		}()
	}

	// Trigger a few short timeouts and a clean drain under -race.
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Millisecond)
		_ = d.PauseAndDrain(ctx)
		cancel()
		d.Resume()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := d.PauseAndDrain(ctx); err != nil {
		t.Fatalf("expected clean PauseAndDrain to succeed, got %v", err)
	}
	if !d.Paused() {
		t.Fatalf("expected Paused()==true after successful PauseAndDrain")
	}
	d.Resume()
	close(stop)
	wg.Wait()
}
