package mariadbbackup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func TestMariaDBRestoreAttemptSeparatesNoDispatchFromUnknown(t *testing.T) {
	archive := []byte("inert compressed fixture bytes")
	until := time.Now().Add(time.Minute)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	noDispatch := func(context.Context, io.Reader, func(restoreRunnerEvent)) error {
		t.Fatal("rejected or expired input reached runner")
		return nil
	}
	if probeRestoreBoundary(canceled, bytes.NewReader(archive), int64(len(archive)), until, noDispatch) != restoreNotStarted ||
		probeRestoreBoundary(t.Context(), bytes.NewReader(archive), int64(len(archive)), time.Now(), noDispatch) != restoreNotStarted ||
		probeRestoreBoundary(t.Context(), bytes.NewReader(archive), maxArchiveBytes+1, until, noDispatch) != restoreNotStarted {
		t.Fatal("did not reject before runner entry")
	}
	for _, tc := range []struct {
		name string
		run  func(context.Context, io.Reader, func(restoreRunnerEvent)) error
	}{
		{"empty clean exit", func(context.Context, io.Reader, func(restoreRunnerEvent)) error { return nil }},
		{"lost transport before start observation", func(context.Context, io.Reader, func(restoreRunnerEvent)) error {
			return errors.New("synthetic transport lost")
		}},
		{"read before start", func(_ context.Context, r io.Reader, report func(restoreRunnerEvent)) error {
			if n, _ := r.Read(make([]byte, 1)); n != 0 {
				t.Fatal("unstarted runner read archive bytes")
			}
			report(restoreRunnerStarted)
			io.Copy(io.Discard, r)
			report(restoreRunnerFinished)
			return nil
		}},
		{"synthetic post-DDL failure", func(_ context.Context, r io.Reader, report func(restoreRunnerEvent)) error {
			report(restoreRunnerStarted)
			io.ReadFull(r, make([]byte, 2))
			return errors.New("simulated failure after mutation")
		}},
		{"success without EOF", func(_ context.Context, r io.Reader, report func(restoreRunnerEvent)) error {
			report(restoreRunnerStarted)
			io.ReadFull(r, make([]byte, len(archive)))
			report(restoreRunnerFinished)
			return nil
		}},
		{"duplicate finish", func(_ context.Context, r io.Reader, report func(restoreRunnerEvent)) error {
			report(restoreRunnerStarted)
			io.Copy(io.Discard, r)
			report(restoreRunnerFinished)
			report(restoreRunnerFinished)
			return nil
		}},
		{"complete input without terminal signal", func(_ context.Context, r io.Reader, report func(restoreRunnerEvent)) error {
			report(restoreRunnerStarted)
			io.Copy(io.Discard, r)
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := probeRestoreBoundary(t.Context(), bytes.NewReader(archive), int64(len(archive)), until, tc.run); got != restorePartialOrUnknown {
				t.Fatalf("ambiguous attempt yielded %d", got)
			}
		})
	}
	ctx, cancelLate := context.WithCancel(t.Context())
	defer cancelLate()
	if got := probeRestoreBoundary(ctx, bytes.NewReader(archive), int64(len(archive)), until, func(_ context.Context, r io.Reader, report func(restoreRunnerEvent)) error {
		report(restoreRunnerStarted)
		io.Copy(io.Discard, r)
		report(restoreRunnerFinished)
		cancelLate()
		return nil
	}); got != restorePartialOrUnknown {
		t.Fatal("post-dispatch cancellation misclassified")
	}
	var escaped io.Reader
	var escapedReporter func(restoreRunnerEvent)
	outcome := probeRestoreBoundary(t.Context(), bytes.NewReader(archive), int64(len(archive)), until, func(_ context.Context, r io.Reader, report func(restoreRunnerEvent)) error {
		escaped, escapedReporter = r, report
		report(restoreRunnerStarted)
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, archive) {
			t.Fatal("input differed")
		}
		report(restoreRunnerFinished)
		return nil
	})
	if outcome != restoreStreamConsumedUnverified {
		t.Fatal("complete stream must still be unverified database outcome")
	}
	escapedReporter(restoreRunnerStarted)
	if n, err := escaped.Read(make([]byte, 1)); n != 0 || !errors.Is(err, errRestoreProbeStopped) {
		t.Fatal("runner retained readable input")
	}
}
