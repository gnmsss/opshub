package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/common/dockerpolicy"
	"opshub/internal/server/docker"
	"opshub/internal/server/store"
)

type composeTerminalControl struct {
	agentv1.AgentControlServiceClient
	bad         bool
	pinReadOnly bool
	runs        int
}

func (f *composeTerminalControl) Exec(_ context.Context, req *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	if strings.Join(req.GetArgv(), " ") == "docker compose version" {
		if f.pinReadOnly {
			return nil, status.Error(codes.FailedPrecondition, dockerpolicy.ReadPinOnly)
		}
		return &composeTerminalStream{final: io.EOF}, nil
	}
	f.runs++
	final := io.EOF
	if f.bad {
		final = status.Error(codes.Unavailable, "synthetic trailer was lost")
	}
	return &composeTerminalStream{final: final}, nil
}

type composeTerminalStream struct {
	grpc.ClientStream
	final error
	sent  bool
}

func (s *composeTerminalStream) Recv() (*agentv1.ExecResponse, error) {
	if s.sent {
		return nil, s.final
	}
	s.sent = true
	return &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: 0}}, nil
}

func TestComposeDurableReceiptsDoNotSettleOnIncompleteTerminalStream(t *testing.T) {
	for _, ticket := range []bool{false, true} {
		name := "legacy"
		if ticket {
			name = "ticket"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			filename := filepath.Join(t.TempDir(), "compose.sqlite")
			open := func() *store.Store {
				st, err := store.Open(filename)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = st.Close() })
				return st
			}
			st := open()
			u, err := st.CreateUser(ctx, "fixture", "synthetic")
			if err != nil {
				t.Fatal(err)
			}
			session, err := st.CreateSession(ctx, u.ID, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			enroll, _, err := st.CreateEnrollToken(ctx, u.ID, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			server, _, err := st.RegisterServer(ctx, enroll, store.HostInfo{Hostname: "synthetic"})
			if err != nil {
				t.Fatal(err)
			}
			control := &composeTerminalControl{bad: true}
			build := func(st *store.Store) http.Handler {
				a := New(Config{ComposeTicketPreview: ticket}, st, nil, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
				mux := http.NewServeMux()
				prepare := func(w http.ResponseWriter, r *http.Request) (func(context.Context) error, bool) {
					run, err := docker.PrepareGuardedCompose(r.Context(), control, &docker.Project{Name: r.PathValue("project"),
						WorkingDir: "/fixture", ConfigFiles: []string{"/fixture/compose.yml"}})
					if err != nil {
						dockerErr(w, err)
						return nil, false
					}
					return func(ctx context.Context) error { return run(ctx, []string{"up", "-d"}, nil) }, true
				}
				a.registerComposeTicketRoutes(mux, prepare)
				mux.Handle(store.ComposeActionAuditPattern, a.authed(func(w http.ResponseWriter, r *http.Request) {
					run, ok := prepare(w, r)
					if !ok {
						return
					}
					a.executeGuardedCompose(w, r, func(*ndjson) error { return run(r.Context()) })
				}))
				return mux
			}
			router := build(st)
			call := func(method, project, suffix, key string) *httptest.ResponseRecorder {
				path := "/api/servers/" + server.ID + "/docker/compose/" + project + "/up" + suffix
				r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader("{}"))
				r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
				r.Header.Set("Content-Type", "application/json")
				if key != "" {
					r.Header.Set(composeTicketHeader, key)
				}
				w := httptest.NewRecorder()
				router.ServeHTTP(w, r)
				return w
			}
			row := func(w *httptest.ResponseRecorder, code int, phase string) string {
				t.Helper()
				var out struct {
					Key   string `json:"ticket"`
					Phase string `json:"phase"`
				}
				if w.Code != code || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Phase != phase {
					t.Fatalf("want status %d/%s, got %d/%s", code, phase, w.Code, out.Phase)
				}
				return out.Key
			}
			control.pinReadOnly = true
			var suffix, deniedTicket string
			if ticket {
				deniedTicket = row(call(http.MethodPost, "blocked", "/tickets", ""), http.StatusCreated, "prepared")
				suffix = "/tickets/attempt"
			}
			if ticket {
				row(call(http.MethodPost, "blocked", suffix, deniedTicket), http.StatusOK, "not_started")
				row(call(http.MethodGet, "blocked", suffix, deniedTicket), http.StatusOK, "not_started")
			} else if w := call(http.MethodPost, "blocked", suffix, deniedTicket); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "固定只读") {
				t.Fatal("legacy direct action did not explain read-only refusal")
			}
			if control.runs != 0 {
				t.Fatal("read-only Docker policy allowed CLI fallback or mutation")
			}
			control.pinReadOnly = false
			var key string
			if ticket {
				key = row(call(http.MethodPost, "project", "/tickets", ""), http.StatusCreated, "prepared")
				row(call(http.MethodPost, "project", "/tickets/attempt", key), http.StatusOK, "unresolved")
			} else if w := call(http.MethodPost, "project", "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ok":false`) {
				t.Fatal("incomplete stream reported success")
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			st = open()
			router = build(st)
			control.bad = false
			if ticket {
				row(call(http.MethodGet, "project", "/tickets/attempt", key), http.StatusOK, "unresolved")
				row(call(http.MethodPost, "project", "/tickets/attempt", key), http.StatusOK, "unresolved")
				next := row(call(http.MethodPost, "project", "/tickets", ""), http.StatusCreated, "prepared")
				row(call(http.MethodPost, "project", "/tickets/attempt", next), http.StatusConflict, "prepared")
			} else if w := call(http.MethodPost, "project", "", ""); w.Code != http.StatusConflict {
				t.Fatal("reopening allowed duplicate after incomplete stream")
			}
			if control.runs != 1 {
				t.Fatal("incomplete receipt dispatched twice")
			}
			if ticket {
				ok := row(call(http.MethodPost, "other", "/tickets", ""), http.StatusCreated, "prepared")
				row(call(http.MethodPost, "other", "/tickets/attempt", ok), http.StatusOK, "completed")
			} else if w := call(http.MethodPost, "other", "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ok":true`) {
				t.Fatal("clean EOF did not complete command")
			}
			if control.runs != 2 {
				t.Fatal("unrelated scope did not dispatch exactly once")
			}
		})
	}
}
