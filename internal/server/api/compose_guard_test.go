package api

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"opshub/internal/server/store"
)

func TestComposeGuardAcrossRequestsAndControllerReopen(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "synthetic.sqlite")
	open := func() *store.Store {
		s, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	s := open()
	user, err := s.CreateUser(ctx, "synthetic_compose_user", "not-a-password")
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.CreateSession(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	target := func() string {
		t.Helper()
		token, _, err := s.CreateEnrollToken(ctx, user.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		host, _, err := s.RegisterServer(ctx, token, store.HostInfo{Hostname: "synthetic"})
		if err != nil {
			t.Fatal(err)
		}
		return host.ID
	}
	a, b := target(), target()
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	left := make(chan *httptest.ResponseRecorder, 1)
	fixture := func(s *store.Store, run func(server, project, action string) error) http.Handler {
		api := New(Config{}, s, nil, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		router := http.NewServeMux()
		router.Handle(store.ComposeActionAuditPattern, api.authed(func(w http.ResponseWriter, r *http.Request) {
			// Real guard, audit and session, with only the already-prepared
			// Compose runner replaced; never touch an Agent/network/tool.
			api.executeGuardedCompose(w, r, func(out *ndjson) error {
				calls.Add(1)
				return run(r.PathValue("id"), r.PathValue("project"), r.PathValue("action"))
			})
		}))
		return router
	}
	first := fixture(s, func(server, project, action string) error {
		if server == a && project == "shared" {
			close(started)
			<-release
			return errors.New("synthetic update lost after first step")
		}
		return nil
	})
	do := func(h http.Handler, id, project, action string, signedIn bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/servers/"+id+"/docker/compose/"+project+"/"+action, nil)
		if signedIn {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	checkStream := func(w *httptest.ResponseRecorder, expected bool) {
		t.Helper()
		if w.Code != http.StatusOK {
			t.Fatalf("NDJSON status %d", w.Code)
		}
		scan := bufio.NewScanner(w.Body)
		type event struct {
			Type string `json:"type"`
			OK   *bool  `json:"ok"`
		}
		var list []event
		for scan.Scan() {
			var e event
			if err := json.Unmarshal(scan.Bytes(), &e); err != nil {
				t.Fatal(err)
			}
			list = append(list, e)
		}
		if scan.Err() != nil || len(list) != 2 || list[0].Type != "done" || list[0].OK == nil ||
			*list[0].OK != expected || list[1].Type != "end" {
			t.Fatalf("unexpected terminal events: %v", list)
		}
	}
	if w := do(first, a, "shared", "update", false); w.Code != http.StatusUnauthorized || calls.Load() != 0 {
		t.Fatal("unauthenticated fixture dispatch")
	}
	go func() { left <- do(first, a, "shared", "update", true) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("first operation did not reach synthetic runner")
	}
	duplicate := do(first, a, "shared", "restart", true)
	otherServer := do(first, b, "shared", "restart", true)
	otherProject := do(first, a, "other", "restart", true)
	close(release)
	checkStream(<-left, false)
	if duplicate.Code != http.StatusConflict || !strings.Contains(duplicate.Body.String(), "不要重试") || calls.Load() != 3 {
		t.Fatal("unresolved operation was retried or unrelated scope was blocked")
	}
	checkStream(otherServer, true)
	checkStream(otherProject, true)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	reopened := fixture(s, func(_, _, _ string) error { return nil })
	if w := do(reopened, a, "shared", "restart", true); w.Code != http.StatusConflict || calls.Load() != 3 {
		t.Fatal("reopening cleared an unresolved operation")
	}
	checkStream(do(reopened, b, "shared", "restart", true), true)
	if calls.Load() != 4 {
		t.Fatal("known successful operation did not allow later explicit request")
	}

	// Force completion-only failure without changing production code or the
	// pending reservation: runner success alone must not report success.
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.ExecContext(ctx, `CREATE TRIGGER synthetic_receipt_failure BEFORE UPDATE ON compose_operation_receipts
	 WHEN NEW.status='completed' AND NEW.project='receiptfail' BEGIN SELECT RAISE(ABORT, 'synthetic'); END`); err != nil {
		t.Fatal(err)
	}
	checkStream(do(reopened, a, "receiptfail", "up", true), false)
	if w := do(reopened, a, "receiptfail", "stop", true); w.Code != http.StatusConflict || calls.Load() != 5 {
		t.Fatal("an unrecorded successful exit allowed redispatch")
	}
	if w := do(reopened, a, "NOT_AN_ALLOWED_PROJECT", "up", true); w.Code != http.StatusServiceUnavailable || calls.Load() != 5 {
		t.Fatal("invalid input dispatched")
	}
	if _, err := raw.ExecContext(ctx, `CREATE TRIGGER synthetic_reservation_failure BEFORE INSERT ON compose_operation_receipts
	 WHEN NEW.project='reservationfail' BEGIN SELECT RAISE(ABORT, 'synthetic'); END`); err != nil {
		t.Fatal(err)
	}
	if w := do(reopened, a, "reservationfail", "up", true); w.Code != http.StatusServiceUnavailable || calls.Load() != 5 {
		t.Fatal("failed reservation did not fail closed")
	}
}

func TestComposeDeployedRouteRejectsInvalidAndUnauthenticatedBeforeControl(t *testing.T) {
	a, user := auditFixture(t)
	session, err := a.store.CreateSession(t.Context(), user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h := a.Handler() // intentionally no Hub: a dispatch would panic
	for _, test := range []struct {
		project, action string
		auth            bool
		code            int
	}{
		{"valid", "restart", false, http.StatusUnauthorized},
		{"INVALID", "restart", true, http.StatusBadRequest},
		{"valid", "unknown", true, http.StatusBadRequest},
	} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
			"/api/servers/0123456789abcdef/docker/compose/"+test.project+"/"+test.action, nil)
		if test.auth {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != test.code {
			t.Fatalf("status %d, expected %d", w.Code, test.code)
		}
	}
}

func TestComposeReceiptReadUsesLiveSessionAndExactOfflineTarget(t *testing.T) {
	a, user := auditFixture(t)
	ctx := t.Context()
	session, err := a.store.CreateSession(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	expired, err := a.store.CreateSession(ctx, user.ID, -time.Second)
	if err != nil {
		t.Fatal(err)
	}
	target := func() string {
		token, _, err := a.store.CreateEnrollToken(ctx, user.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		host, _, err := a.store.RegisterServer(ctx, token, store.HostInfo{Hostname: "fixture_offline"})
		if err != nil {
			t.Fatal(err)
		}
		return host.ID
	}
	first, second, empty := target(), target(), target()
	add := func(target, project string, completed bool) {
		t.Helper()
		id, err := a.store.StartAuditEntry(ctx, user, store.ComposeActionAuditPattern, target+" / "+project+" / down")
		if err != nil {
			t.Fatal(err)
		}
		if err := a.store.ReserveComposeOperation(ctx, target, project, "down", id); err != nil {
			t.Fatal(err)
		}
		if completed {
			if err := a.store.CompleteComposeOperation(ctx, target, project, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	add(first, "gone-after-down", false)
	add(first, "completed-hidden", true)
	add(second, "confidential-project-b", false)
	h := a.Handler() // no Hub, Docker, Agent, or existing containers
	do := func(method, target, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, method, "/api/servers/"+target+"/docker/compose/receipts", nil)
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	for _, auth := range []string{"", expired} {
		w := do(http.MethodGet, first, auth)
		if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "gone-after-down") {
			t.Fatal("expired or absent session exposed a receipt")
		}
	}
	type read struct {
		ServerID string   `json:"server_id"`
		Projects []string `json:"unresolved_projects"`
		More     bool     `json:"truncated"`
	}
	decode := func(w *httptest.ResponseRecorder, id string) read {
		t.Helper()
		var payload read
		var raw map[string]json.RawMessage
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
			json.Unmarshal(w.Body.Bytes(), &payload) != nil || json.Unmarshal(w.Body.Bytes(), &raw) != nil ||
			len(raw) != 3 || payload.Projects == nil || payload.ServerID != id || strings.Contains(w.Body.String(), session) {
			t.Fatalf("bad bounded receipt response: %d", w.Code)
		}
		return payload
	}
	for i := 0; i < 2; i++ { // independent repeats resemble browser reload
		p := decode(do(http.MethodGet, first, session), first)
		if len(p.Projects) != 1 || p.Projects[0] != "gone-after-down" || p.More {
			t.Fatal("missing offline receipt or leaked other paths/projects")
		}
	}
	p := decode(do(http.MethodGet, second, session), second)
	if len(p.Projects) != 1 || p.Projects[0] != "confidential-project-b" || p.More {
		t.Fatal("selected target projection mismatch")
	}
	if got := decode(do(http.MethodGet, empty, session), empty); len(got.Projects) != 0 || got.More {
		t.Fatal("empty recorded state was not distinguished")
	}
	removed := target()
	add(removed, "removed-hidden", false)
	if err := a.store.DeleteServer(ctx, removed); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"ffffffffffffffff", "not-a-server", removed} {
		if w := do(http.MethodGet, target, session); w.Code != http.StatusNotFound ||
			(strings.Contains(w.Body.String(), "gone-after-down") || strings.Contains(w.Body.String(), "removed-hidden")) {
			t.Fatal("unknown target exposed a receipt")
		}
	}
	if w := do(http.MethodPost, first, session); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Fatal("receipt route unexpectedly accepts writes")
	}
	for i := 0; i < 101; i++ {
		add(empty, fmt.Sprintf("project-%03d", i), false)
	}
	p = decode(do(http.MethodGet, empty, session), empty)
	if !p.More || len(p.Projects) != 100 || p.Projects[0] != "project-000" || p.Projects[99] != "project-099" {
		t.Fatal("backend did not bound receipt list")
	}
	if _, _, err := a.store.ReadComposeUnresolvedProjects(ctx, user.ID+1, session, first); !errors.Is(err, store.ErrComposeReceiptSession) {
		t.Fatal("same-read actor/session binding missing")
	}
	if err := a.store.DeleteSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	if w := do(http.MethodGet, first, session); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "gone-after-down") {
		t.Fatal("revoked session exposed receipt")
	}
}
