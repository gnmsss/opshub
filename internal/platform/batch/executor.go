// Package batch provides OpsHub Core's basic multi-host bounded-concurrency
// parallel fan-out abstraction. Additional rolling waves, circuit breakers,
// maintenance window gating, and approval orchestration can be supplied via extension hooks.
package batch

import (
	"context"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultConcurrency is used when Options.Concurrency <= 0.
	DefaultConcurrency = 8
	// MaxConcurrency caps worker goroutines to prevent unbounded fan-out.
	MaxConcurrency = 64
)

// Options configures bounded parallel fan-out execution.
type Options struct {
	Concurrency int
	PerHostTTL  time.Duration
}

// HostResult captures the outcome of running an action against one target host.
type HostResult[T any] struct {
	HostID     string `json:"host_id"`
	Value      T      `json:"value,omitempty"`
	Err        error  `json:"-"`
	ErrText    string `json:"error,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

// Executor runs a per-host operation across a slice of host IDs with bounded concurrency.
type Executor struct {
	defaultConcurrency int
}

// NewExecutor creates a BatchExecutor with a safe default concurrency cap.
func NewExecutor(defaultConcurrency int) *Executor {
	if defaultConcurrency <= 0 {
		defaultConcurrency = DefaultConcurrency
	}
	if defaultConcurrency > MaxConcurrency {
		defaultConcurrency = MaxConcurrency
	}
	return &Executor{defaultConcurrency: defaultConcurrency}
}

func dedupeHosts(hostIDs []string) []string {
	seen := make(map[string]struct{}, len(hostIDs))
	out := make([]string, 0, len(hostIDs))
	for _, id := range hostIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// Run fans out fn across deduplicated hostIDs in parallel up to bounded
// opts.Concurrency workers (capped at MaxConcurrency), preserving input host
// order in the returned slice and short-circuiting unstarted hosts if ctx is
// cancelled.
func Run[T any](ctx context.Context, hostIDs []string, opts Options, fn func(ctx context.Context, hostID string) (T, error)) []HostResult[T] {
	unique := dedupeHosts(hostIDs)
	n := len(unique)
	if n == 0 {
		return []HostResult[T]{}
	}
	conc := opts.Concurrency
	if conc <= 0 {
		conc = DefaultConcurrency
	}
	if conc > MaxConcurrency {
		conc = MaxConcurrency
	}
	if conc > n {
		conc = n
	}

	results := make([]HostResult[T], n)
	jobs := make(chan int, n)
	for i := range unique {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(conc)
	for w := 0; w < conc; w++ {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				hostID := unique[idx]
				if err := ctx.Err(); err != nil {
					results[idx] = HostResult[T]{
						HostID:     hostID,
						Err:        err,
						ErrText:    err.Error(),
						DurationMs: 0,
					}
					continue
				}
				start := time.Now()
				hctx := ctx
				var cancel context.CancelFunc
				if opts.PerHostTTL > 0 {
					hctx, cancel = context.WithTimeout(ctx, opts.PerHostTTL)
				}
				val, err := fn(hctx, hostID)
				if cancel != nil {
					cancel()
				}
				res := HostResult[T]{
					HostID:     hostID,
					Value:      val,
					Err:        err,
					DurationMs: time.Since(start).Milliseconds(),
				}
				if err != nil {
					res.ErrText = err.Error()
				}
				results[idx] = res
			}
		}()
	}
	wg.Wait()
	return results
}

// RunString is a convenience method on *Executor for string-returning host ops.
func (e *Executor) RunString(ctx context.Context, hostIDs []string, opts Options, fn func(ctx context.Context, hostID string) (string, error)) []HostResult[string] {
	if opts.Concurrency <= 0 {
		opts.Concurrency = e.defaultConcurrency
	}
	return Run(ctx, hostIDs, opts, fn)
}
