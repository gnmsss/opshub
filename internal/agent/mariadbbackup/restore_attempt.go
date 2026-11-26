package mariadbbackup

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"
)

type restoreAttemptOutcome uint8

const (
	restoreNotStarted restoreAttemptOutcome = iota
	restoreAttemptAlreadyClaimed
	restoreDispatchProtected // no runner called; slot already exists or cannot be proved reserved
	restorePartialOrUnknown
	restoreStreamConsumedUnverified
)

type restoreRunnerEvent uint8

const (
	restoreRunnerStarted restoreRunnerEvent = iota + 1
	restoreRunnerFinished
)

// The runner is synchronous, receives only the exact compressed archive
// stream, and has no production implementation. No event authorizes import.
// Returning nil (or process exit 0 in a future runner) is not proof of SQL
// execution, which would require independent evidence from the same session.
type restoreProbeRunner func(context.Context, io.Reader, func(restoreRunnerEvent)) error

var errRestoreProbeStopped = errors.New("restore probe input unavailable")

type restoreProbeStream struct {
	mu                                  sync.Mutex
	ctx                                 context.Context
	r                                   *io.SectionReader
	total, size                         int64
	started, terminal, eof, bad, closed bool
}

func (p *restoreProbeStream) event(e restoreRunnerEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	switch {
	case e == restoreRunnerStarted && !p.started && !p.terminal && p.ctx.Err() == nil:
		p.started = true
	case e == restoreRunnerFinished && p.started && p.eof && !p.terminal && p.ctx.Err() == nil:
		p.terminal = true
	default:
		p.bad = true
	}
}

func (p *restoreProbeStream) Read(buf []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0, errRestoreProbeStopped
	}
	if p.ctx.Err() != nil || !p.started || p.terminal || p.bad {
		p.bad = true
		return 0, errRestoreProbeStopped
	}
	n, err := p.r.Read(buf)
	p.total += int64(n)
	if err == io.EOF && p.total == p.size {
		p.eof = true
	} else if err != nil {
		p.bad = true
	}
	return n, err
}

func probeRestoreBoundary(ctx context.Context, r io.ReaderAt, size int64, until time.Time, run restoreProbeRunner) restoreAttemptOutcome {
	if ctx.Err() != nil || r == nil || run == nil || size < 1 || size > maxArchiveBytes || !time.Now().Before(until) {
		return restoreNotStarted
	}
	ctx, stop := context.WithDeadline(ctx, until)
	defer stop()
	if ctx.Err() != nil {
		return restoreNotStarted
	}
	p := &restoreProbeStream{ctx: ctx, r: io.NewSectionReader(r, 0, size), size: size}
	// After entry even a missing STARTED event is not evidence the runner
	// did nothing. Keep any ambiguous attempt distinct from no dispatch.
	err := run(ctx, p, p.event)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if err == nil && ctx.Err() == nil && time.Now().Before(until) && !p.bad && p.started && p.eof && p.terminal && p.total == p.size {
		return restoreStreamConsumedUnverified
	}
	return restorePartialOrUnknown
}
