package app

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// [R2-P1-1] Verifies CronService.PauseAndDrain resumes its internal LoopDrainer
// when waiting for in-flight cron goroutines (s.wg) hits context timeout/cancellation.
func TestCronServicePauseAndDrainTimeoutResumesDrainer(t *testing.T) {
	svc := NewCronService(nil, nil, nil, nil, nil)

	// Simulate an in-flight scheduled job goroutine tracked by s.wg.
	svc.wg.Add(1)
	doneReleased := false
	defer func() {
		if !doneReleased {
			svc.wg.Done()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()

	err := svc.PauseAndDrain(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded when in-flight cron job outlives barrier, got %v", err)
	}
	if svc.drainer.Paused() {
		t.Fatalf("CronService.drainer remained paused=true after PauseAndDrain timeout!")
	}

	svc.wg.Done()
	doneReleased = true

	var ticked atomic.Bool
	if !svc.drainer.RunTick(func() { ticked.Store(true) }) || !ticked.Load() {
		t.Fatalf("expected CronService.drainer to execute subsequent ticks after timeout recovery")
	}

	// Also verify clean PauseAndDrain (no timeout) stays paused until Resume().
	if err := svc.PauseAndDrain(context.Background()); err != nil {
		t.Fatalf("clean PauseAndDrain: %v", err)
	}
	if !svc.drainer.Paused() {
		t.Fatalf("expected drainer to be paused after clean PauseAndDrain")
	}
	svc.Resume()
	if svc.drainer.Paused() {
		t.Fatalf("expected drainer to be resumed after Resume()")
	}
}
