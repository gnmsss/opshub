package api

import (
	"context"
	"errors"
	"golang.org/x/crypto/bcrypt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"opshub/internal/server/store"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type faultAudit struct {
	auditSink
	startFail, finishFail bool
}

func (f faultAudit) StartAuditEntry(ctx context.Context, u *store.User, a, b string) (int64, error) {
	if f.startFail {
		return 0, errors.New("injected")
	}
	return f.auditSink.StartAuditEntry(ctx, u, a, b)
}
func (f faultAudit) CompleteAuditEntry(ctx context.Context, id int64, status int, outcome string) error {
	if f.finishFail {
		return errors.New("injected")
	}
	return f.auditSink.CompleteAuditEntry(ctx, id, status, outcome)
}
func auditFixture(t *testing.T) (*API, *store.User) {
	t.Helper()
	s, e := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	u, e := s.CreateUser(t.Context(), "audit", "hash")
	if e != nil {
		t.Fatal(e)
	}
	return New(Config{}, s, nil, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil))), u
}

func TestAuditAdmissionExactSafetyException(t *testing.T) {
	a, u := auditFixture(t)
	a.audit = faultAudit{auditSink: a.store, startFail: true}
	for _, pattern := range []string{"POST /api/enroll-tokens", "POST /api/db/instances/{iid}/users/password", "POST /api/auth/password"} {
		r := httptest.NewRequest("POST", "/", nil)
		r.Pattern = pattern
		w := httptest.NewRecorder()
		calls := 0
		a.auditMutation(w, r, u, func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(204) })
		want := 0
		if pattern == "POST /api/auth/password" {
			want = 1
		}
		if calls != want || (want == 0 && w.Code != 503) {
			t.Fatalf("%s calls=%d code=%d", pattern, calls, w.Code)
		}
	}
	h := a.auditHealth.snapshot()
	if !h.Degraded || h.StartFailures != 3 || h.LastFailureAt <= 0 {
		t.Fatalf("health %+v", h)
	}
	token, err := a.store.CreateSession(t.Context(), u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/db/instances/missing/users/password", strings.NewReader(`{"password":"never-dispatch"}`))
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 503 {
		t.Fatalf("real database password route bypassed admission: %d %s", w.Code, w.Body)
	}
}

func TestAuditPasswordAndLogoutRemainUsable(t *testing.T) {
	a, u := auditFixture(t)
	hash, e := bcrypt.GenerateFromPassword([]byte("old-password"), bcrypt.MinCost)
	if e != nil {
		t.Fatal(e)
	}
	// Create a real authenticated user; never connect a Hub or remote agent.
	u, e = a.store.CreateUser(t.Context(), "password-user", string(hash))
	if e != nil {
		t.Fatal(e)
	}
	token, e := a.store.CreateSession(t.Context(), u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	a.audit = faultAudit{auditSink: a.store, startFail: true}
	h := a.Handler()
	for _, p := range []string{"/api/auth/password", "/api/auth/logout"} {
		r := httptest.NewRequest("POST", p, strings.NewReader(`{"old_password":"old-password","new_password":"new-password"}`))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", p, w.Code, w.Body)
		}
	}
	if _, e = a.store.UserBySession(t.Context(), token); e == nil {
		t.Fatal("logout did not revoke session")
	}
}

type brokenAuditWriter struct{ header http.Header }

func (b *brokenAuditWriter) Header() http.Header       { return b.header }
func (b *brokenAuditWriter) WriteHeader(int)           {}
func (b *brokenAuditWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func (b *brokenAuditWriter) FlushError() error         { return io.ErrClosedPipe }

func TestAuditCompletionFailureAndInterruptions(t *testing.T) {
	for _, mode := range []string{"finish_failure", "cancel_finish_failure", "cancel", "panic", "write_error", "flush_error", "stream_failure"} {
		t.Run(mode, func(t *testing.T) {
			a, u := auditFixture(t)
			if mode == "finish_failure" || mode == "cancel_finish_failure" {
				a.audit = faultAudit{auditSink: a.store, finishFail: true}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r := httptest.NewRequest("POST", "/", nil).WithContext(ctx)
			r.Pattern = "POST /test"
			var w http.ResponseWriter = httptest.NewRecorder()
			if mode == "write_error" || mode == "flush_error" {
				w = &brokenAuditWriter{header: make(http.Header)}
			}
			calls := 0
			panicked := false
			func() {
				defer func() {
					if recover() != nil {
						panicked = true
					}
				}()
				a.auditMutation(w, r, u, func(w http.ResponseWriter, r *http.Request) {
					calls++
					switch mode {
					case "cancel", "cancel_finish_failure":
						cancel()
					case "panic":
						panic("expected")
					case "write_error":
						w.Write([]byte("x"))
					case "flush_error":
						http.NewResponseController(w).Flush()
					case "stream_failure":
						newNDJSON(w).done("offline", errors.New("operation failed"))
					default:
						w.WriteHeader(200)
					}
				})
			}()
			if calls != 1 || panicked != (mode == "panic") {
				t.Fatal("handler repeated or panic swallowed")
			}
			rows, e := a.store.ListAuditEntries(t.Context(), 0, 10)
			if e != nil || len(rows) != 1 {
				t.Fatalf("%+v %v", rows, e)
			}
			want := "interrupted"
			if mode == "finish_failure" || mode == "cancel_finish_failure" {
				want = "pending"
			}
			if mode == "stream_failure" {
				want = "response_recorded"
			}
			if rows[0].Outcome != want {
				t.Fatalf("%s: %+v", mode, rows[0])
			}
			if (mode == "finish_failure" || mode == "cancel_finish_failure") && (!a.auditHealth.snapshot().Degraded || rows[0].FinishedAt != 0) {
				t.Fatal("lost completion uncertainty")
			}
		})
	}
}
