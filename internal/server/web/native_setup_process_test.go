package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"
	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
)

const nativeChildFlag = "OPSHUB_NATIVE_SETUP_DISPOSABLE_CHILD"
const nativeChildRoot = "OPSHUB_NATIVE_SETUP_DISPOSABLE_ROOT"

type nativeChildState struct {
	PID                                                    int
	Nonce, ServerID, AttemptID, Session, Token, ConfigHash string
	ActorID, AuditID                                       int64
}
type nativeChildReady struct {
	PID              int
	Nonce, AttemptID string
}

func writeNativeSynthetic(path string, data []byte) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	if n, err := f.Write(data); err != nil || n != len(data) {
		f.Close()
		if err != nil {
			return err
		}
		return io.ErrShortWrite
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	return f.Close()
}

type nativeCrashAgent struct {
	*setupAgent
	root, nonce, attempt string
	ctx                  context.Context
}
type nativeCrashWrite struct {
	grpc.ClientStream
	f    *nativeCrashAgent
	path string
	data []byte
}

func (s *nativeCrashWrite) Send(r *agentv1.WriteFileRequest) error {
	if h := r.GetHeader(); h != nil {
		if s.path != "" || h.Path != "/etc/nginx/conf.d/opshub-00-common.conf" {
			return errors.New("unexpected synthetic write")
		}
		s.path = h.Path
	}
	s.data = append(s.data, r.GetData()...)
	return nil
}
func (s *nativeCrashWrite) CloseAndRecv() (*agentv1.WriteFileResponse, error) {
	if s.path != "/etc/nginx/conf.d/opshub-00-common.conf" || string(s.data) != CommonConf {
		return nil, errors.New("unexpected synthetic content")
	}
	row, e := s.f.st.GetNativeSetupAttempt(s.f.ctx, s.f.attempt)
	if e != nil || row.Status != "dispatching" || row.StartedAt <= 0 || row.FinishedAt != 0 {
		return nil, errors.New("dispatch not durable")
	}
	// These are synthetic effects only, never the requested remote filesystem path.
	if e = writeNativeSynthetic(filepath.Join(s.f.root, "common-effect"), s.data); e != nil {
		return nil, e
	}
	if e = writeNativeSynthetic(filepath.Join(s.f.root, "write-count"), []byte("1\n")); e != nil {
		return nil, e
	}
	ready, _ := json.Marshal(nativeChildReady{PID: os.Getpid(), Nonce: s.f.nonce, AttemptID: s.f.attempt})
	if e = writeNativeSynthetic(filepath.Join(s.f.root, "ready"), ready); e != nil {
		return nil, e
	}
	// No successful WriteFile receipt or terminal record is allowed before parent kills us.
	<-s.f.ctx.Done()
	return nil, s.f.ctx.Err()
}
func (f *nativeCrashAgent) WriteFile(context.Context, ...grpc.CallOption) (grpc.ClientStreamingClient[agentv1.WriteFileRequest, agentv1.WriteFileResponse], error) {
	return &nativeCrashWrite{f: f}, nil
}

func TestNativeSetupDisposableChild(t *testing.T) {
	if os.Getenv(nativeChildFlag) != "1" {
		t.Skip("only parent-owned disposable child")
	}
	root := os.Getenv(nativeChildRoot)
	if !filepath.IsAbs(root) || !strings.Contains(filepath.Base(root), "native-crash-") {
		t.Fatal("invalid synthetic root")
	}
	info, e := os.Lstat(root)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("invalid synthetic root")
	}
	nonce, e := os.ReadFile(filepath.Join(root, "nonce"))
	if e != nil || len(nonce) != 64 {
		t.Fatal("missing parent nonce")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, e := store.Open(filepath.Join(root, "ledger.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	u, e := st.CreateUser(ctx, "synthetic-child", "not-a-real-password")
	if e != nil {
		t.Fatal(e)
	}
	session, e := st.CreateSession(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	enroll, _, e := st.CreateEnrollToken(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	srv, _, e := st.RegisterServer(ctx, enroll, store.HostInfo{})
	if e != nil {
		t.Fatal(e)
	}
	env := &store.WebEnv{ServerID: srv.ID, Mode: "native", BaseDir: "/opt/opshub", HTTPPort: 80, HTTPSPort: 443}
	hash := NativeSetupConfigHash(env)
	pa, e := st.StartAuditEntry(ctx, u, "POST /api/servers/{id}/web/native-setup/prepare", srv.ID)
	if e != nil {
		t.Fatal(e)
	}
	row, token, e := st.PrepareNativeSetup(ctx, u.ID, session, pa, srv.ID, hash, 80, 443, env.BaseDir)
	if e != nil {
		t.Fatal(e)
	}
	if e = st.FinishAuditEntry(ctx, pa, 200); e != nil {
		t.Fatal(e)
	}
	ea, e := st.StartAuditEntry(ctx, u, "POST /api/servers/{id}/web/env", srv.ID)
	if e != nil {
		t.Fatal(e)
	}
	row, e = st.ClaimNativeSetup(ctx, u.ID, session, ea, srv.ID, hash, row.ID, token)
	if e != nil {
		t.Fatal(e)
	}
	state, _ := json.Marshal(nativeChildState{PID: os.Getpid(), Nonce: string(nonce), ServerID: srv.ID, AttemptID: row.ID, Session: session, Token: token, ConfigHash: hash, ActorID: u.ID, AuditID: ea})
	if e = writeNativeSynthetic(filepath.Join(root, "synthetic-state"), state); e != nil {
		t.Fatal(e)
	}
	m := NewManager(st, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	f := &nativeCrashAgent{setupAgent: &setupAgent{t: t, st: st, id: srv.ID, conf: "include /etc/nginx/conf.d/*.conf;"}, root: root, nonce: string(nonce), attempt: row.ID, ctx: ctx}
	e = m.setupEnvWithAdmission(ctx, env, f, func(string) {}, func() error { return st.MarkNativeSetupDispatch(ctx, row.ID, u.ID, session, ea) })
	// Reaching this line means the intended parent-owned signal interruption did not happen.
	t.Fatalf("child unexpectedly returned from synthetic setup: %T", e)
}

func TestNativeSetupProcessInterruption(t *testing.T) {
	for round := 0; round < 3; round++ {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			root, e := os.MkdirTemp(t.TempDir(), "native-crash-")
			if e != nil {
				t.Fatal(e)
			}
			nonce := store.RandomToken(32)
			if e = writeNativeSynthetic(filepath.Join(root, "nonce"), []byte(nonce)); e != nil {
				t.Fatal(e)
			}
			executable, e := os.Executable()
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestNativeSetupDisposableChild$", "-test.count=1", "-test.timeout=30s")
			cmd.Env = []string{nativeChildFlag + "=1", nativeChildRoot + "=" + root, "HOME=" + root, "TMPDIR=" + root, "PATH=/usr/bin:/bin"}
			var output bytes.Buffer
			cmd.Stdout = &output
			cmd.Stderr = &output
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			done := make(chan struct{})
			var waitErr error
			go func() { waitErr = cmd.Wait(); close(done) }()
			defer func() {
				cancel()
				select {
				case <-done:
					return
				default:
				}
				_ = cmd.Process.Kill()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Error("owned child reap timeout")
				}
			}()
			var ready nativeChildReady
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
		waiting:
			for {
				select {
				case <-done:
					t.Fatalf("owned child exited before handshake (%T)", waitErr)
				case <-ctx.Done():
					t.Fatal("synthetic handshake timeout")
				case <-ticker.C:
					b, err := os.ReadFile(filepath.Join(root, "ready"))
					if errors.Is(err, os.ErrNotExist) {
						continue
					}
					if err != nil {
						t.Fatal(err)
					}
					if json.Unmarshal(b, &ready) != nil {
						continue
					}
					if ready.PID != cmd.Process.Pid || ready.Nonce != nonce || len(ready.AttemptID) != 32 {
						t.Fatal("wrong child handshake")
					}
					break waiting
				}
			}
			var state nativeChildState
			b, e := os.ReadFile(filepath.Join(root, "synthetic-state"))
			if e != nil || json.Unmarshal(b, &state) != nil {
				t.Fatal("missing synthetic state")
			}
			if state.PID != cmd.Process.Pid || state.Nonce != nonce || state.AttemptID != ready.AttemptID {
				t.Fatal("state handshake mismatch")
			}
			count, e := os.ReadFile(filepath.Join(root, "write-count"))
			if e != nil || string(count) != "1\n" {
				t.Fatal("write not durable")
			}
			// Independently verify the database before terminating only the process we created.
			check, e := store.Open(filepath.Join(root, "ledger.db"))
			if e != nil {
				t.Fatal(e)
			}
			before, e := check.GetNativeSetupAttempt(t.Context(), state.AttemptID)
			check.Close()
			if e != nil || before.Status != "dispatching" || before.FinishedAt != 0 {
				t.Fatal("handshake preceded dispatch commit")
			}
			if e = cmd.Process.Kill(); e != nil {
				t.Fatal("owned child kill failed", e)
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("owned child wait timeout")
			}
			if ctx.Err() != nil {
				t.Fatal("deadline killed child instead of handshake-driven parent")
			}
			var exit *exec.ExitError
			if !errors.As(waitErr, &exit) {
				t.Fatal("child did not exit by signal")
			}
			ws, ok := exit.Sys().(syscall.WaitStatus)
			if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
				t.Fatal("unexpected termination")
			}
			reopened, e := store.Open(filepath.Join(root, "ledger.db"))
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			current, can, reason, e := reopened.StatusNativeSetup(t.Context(), state.ServerID)
			if e != nil || can || reason != "active" || current.Status != "dispatching" || current.ID != state.AttemptID || current.FinishedAt != 0 || !reflect.DeepEqual(before, current) {
				t.Fatal("interruption released or changed target")
			}
			audits, e := reopened.ListAuditEntries(t.Context(), 0, 100)
			if e != nil {
				t.Fatal(e)
			}
			foundAudit := false
			for _, a := range audits {
				if a.ID == state.AuditID {
					foundAudit = true
					if a.Outcome != "pending" || a.FinishedAt != 0 {
						t.Fatal("interrupted audit became complete")
					}
				}
			}
			if !foundAudit {
				t.Fatal("original audit missing")
			}
			u, e := reopened.UserBySession(t.Context(), state.Session)
			if e != nil || u.ID != state.ActorID {
				t.Fatal("synthetic session missing")
			}
			ea, e := reopened.StartAuditEntry(t.Context(), u, "POST /api/servers/{id}/web/env", state.ServerID)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = reopened.ClaimNativeSetup(t.Context(), u.ID, state.Session, ea, state.ServerID, state.ConfigHash, state.AttemptID, state.Token); !errors.Is(e, store.ErrNativeSetupConflict) {
				t.Fatal("same attempt replay not rejected", e)
			}
			pa, e := reopened.StartAuditEntry(t.Context(), u, "POST /api/servers/{id}/web/native-setup/prepare", state.ServerID)
			if e != nil {
				t.Fatal(e)
			}
			if _, _, e = reopened.PrepareNativeSetup(t.Context(), u.ID, state.Session, pa, state.ServerID, state.ConfigHash, 80, 443, "/opt/opshub"); !errors.Is(e, store.ErrNativeSetupConflict) {
				t.Fatal("fresh attempt bypass", e)
			}
			count, e = os.ReadFile(filepath.Join(root, "write-count"))
			if e != nil || string(count) != "1\n" {
				t.Fatal("synthetic effect repeated")
			}
			content, e := os.ReadFile(filepath.Join(root, "common-effect"))
			if e != nil || string(content) != CommonConf {
				t.Fatal("synthetic effect changed")
			}
			after, e := reopened.GetNativeSetupAttempt(t.Context(), state.AttemptID)
			if e != nil || after.Status != "dispatching" || after.FinishedAt != 0 || !reflect.DeepEqual(before, after) {
				t.Fatal("replay changed original record")
			}
		})
	}
}
