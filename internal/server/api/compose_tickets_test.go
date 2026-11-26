package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"opshub/internal/server/store"
)

func TestComposeTicketsActualHTTPDurabilityAndReplay(t *testing.T) {
	ctx := t.Context()
	dbName := filepath.Join(t.TempDir(), "synthetic.sqlite")
	open := func() *store.Store {
		s, err := store.Open(dbName)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	ledger := open()
	actor, err := ledger.CreateUser(ctx, "synthetic_actor", "not-a-password")
	if err != nil {
		t.Fatal(err)
	}
	other, err := ledger.CreateUser(ctx, "synthetic_other", "not-a-password")
	if err != nil {
		t.Fatal(err)
	}
	session := func(u *store.User) string {
		t.Helper()
		token, err := ledger.CreateSession(ctx, u.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	login, otherLogin := session(actor), session(other)
	target := func() string {
		t.Helper()
		code, _, err := ledger.CreateEnrollToken(ctx, actor.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		host, _, err := ledger.RegisterServer(ctx, code, store.HostInfo{Hostname: "synthetic"})
		if err != nil {
			t.Fatal(err)
		}
		return host.ID
	}
	server, otherServer := target(), target()
	var prep, dispatch atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	readyToWait, allowClaim := make(chan struct{}), make(chan struct{})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	fixture := func(s *store.Store, enabled bool) http.Handler {
		a := New(Config{ComposeTicketPreview: enabled}, s, nil, nil, nil, nil, log)
		router := http.NewServeMux()
		a.registerComposeTicketRoutes(router, func(_ http.ResponseWriter, r *http.Request) (func(context.Context) error, bool) {
			prep.Add(1)
			project := r.PathValue("project")
			if project == "expires-in-queue" {
				close(readyToWait)
				<-allowClaim
			}
			if project == "known-refusal" {
				return nil, false
			}
			return func(context.Context) error {
				dispatch.Add(1)
				if project == "drop-reply" {
					close(started)
					<-release
					return errors.New("synthetic runner ended without exit receipt")
				}
				return nil
			}, true
		})
		return router
	}
	do := func(h http.Handler, method, server, project, action, key, auth, body string) *httptest.ResponseRecorder {
		path := "/api/servers/" + server + "/docker/compose/" + project + "/" + action + "/tickets"
		if method == http.MethodGet || key != "" {
			path += "/attempt"
		}
		r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
		if key != "" {
			r.Header.Set(composeTicketHeader, key)
		}
		if auth != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: auth})
		}
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	type row struct {
		Ticket string `json:"ticket"`
		store.ComposeTicketStatus
	}
	want := func(w *httptest.ResponseRecorder, code int, phase string) row {
		t.Helper()
		var got row
		if w.Code != code || w.Header().Get("Cache-Control") != "no-store" ||
			json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Phase != phase {
			t.Fatalf("expected %d/%s; got %d/%s", code, phase, w.Code, got.Phase)
		}
		return got
	}
	disabled := New(Config{}, ledger, nil, nil, nil, nil, log).Handler()
	if w := do(disabled, http.MethodPost, server, "scope", "up", "", login, "{}"); w.Code != http.StatusNotFound {
		t.Fatal("ticket API exposed by default")
	}
	h := fixture(ledger, true)
	issue := func(h http.Handler, project, action string) string {
		t.Helper()
		r := want(do(h, http.MethodPost, server, project, action, "", login, "{}"), http.StatusCreated, "prepared")
		if len(r.Ticket) != 32 || r.FirstUseUntil <= time.Now().Unix() || r.RetainedUntil != 0 {
			t.Fatal("prepared response missing scope lifetime or finite key")
		}
		return r.Ticket
	}
	post := func(h http.Handler, project, action, ticket string) *httptest.ResponseRecorder {
		return do(h, http.MethodPost, server, project, action, ticket, login, "{}")
	}
	read := func(h http.Handler, project, action, ticket string) *httptest.ResponseRecorder {
		return do(h, http.MethodGet, server, project, action, ticket, login, "")
	}
	k := issue(h, "preserved", "up")
	if w := do(h, http.MethodPost, server, "preserved", "up", k, login, `{"ignored":true}`); w.Code != http.StatusBadRequest || prep.Load() != 0 {
		t.Fatal("unexpected body reached preflight")
	}
	for _, bad := range []*httptest.ResponseRecorder{
		do(h, http.MethodPost, otherServer, "preserved", "up", k, login, "{}"),
		do(h, http.MethodPost, server, "other-project", "up", k, login, "{}"),
		do(h, http.MethodPost, server, "preserved", "restart", k, login, "{}"),
		do(h, http.MethodPost, server, "preserved", "up", k, otherLogin, "{}"),
	} {
		if bad.Code != http.StatusNotFound || prep.Load() != 0 {
			t.Fatal("wrong scope or actor reached preflight")
		}
	}
	want(post(h, "preserved", "up", k), http.StatusOK, "completed") // discard to model lost client reply
	// The actual registered production router has no Hub in this fixture.
	// A consumed-key POST through it must not attempt even target preflight.
	actual := New(Config{ComposeTicketPreview: true}, ledger, nil, nil, nil, nil, log).Handler()
	want(post(actual, "preserved", "up", k), http.StatusOK, "completed")
	want(read(actual, "preserved", "up", k), http.StatusOK, "completed")
	want(post(h, "preserved", "up", k), http.StatusOK, "completed")
	if prep.Load() != 1 || dispatch.Load() != 1 {
		t.Fatal("completed ticket reran preflight or dispatch")
	}
	newer := issue(h, "preserved", "restart")
	want(post(h, "preserved", "restart", newer), http.StatusOK, "completed")
	want(read(h, "preserved", "up", k), http.StatusOK, "completed")
	want(post(h, "preserved", "up", k), http.StatusOK, "completed")
	if prep.Load() != 2 || dispatch.Load() != 2 {
		t.Fatal("newer operation replaced exact ticket result")
	}
	refuse := issue(h, "known-refusal", "up")
	want(post(h, "known-refusal", "up", refuse), http.StatusOK, "not_started")
	want(post(h, "known-refusal", "up", refuse), http.StatusOK, "not_started")
	if prep.Load() != 3 || dispatch.Load() != 2 {
		t.Fatal("known no-dispatch replay ran")
	}
	pending := issue(h, "drop-reply", "up")
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- post(h, "drop-reply", "up", pending) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("synthetic initial dispatch missing")
	}
	replay := post(h, "drop-reply", "up", pending)
	close(release)
	want(<-done, http.StatusOK, "unresolved")
	want(replay, http.StatusOK, "unresolved")
	if prep.Load() != 4 || dispatch.Load() != 3 {
		t.Fatal("in-flight replay ran")
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	ledger = open()
	h = fixture(ledger, true)
	want(read(h, "drop-reply", "up", pending), http.StatusOK, "unresolved")
	want(post(h, "drop-reply", "up", pending), http.StatusOK, "unresolved")
	want(read(h, "preserved", "up", k), http.StatusOK, "completed")
	if prep.Load() != 4 || dispatch.Load() != 3 {
		t.Fatal("restart replay ran")
	}
	legacyAudit, err := ledger.StartAuditEntry(ctx, actor, store.ComposeActionAuditPattern, server+" / drop-reply / restart")
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.ReserveComposeOperation(ctx, server, "drop-reply", "restart", legacyAudit); !errors.Is(err, store.ErrComposeOperationUnresolved) {
		t.Fatal("ticket did not share existing Compose project fence")
	}
	raw, err := sql.Open("sqlite", dbName)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	expired := issue(h, "never-run", "up")
	past := time.Now().Add(-time.Second).Unix()
	if _, err := raw.ExecContext(ctx, `UPDATE compose_tickets_v1 SET retained_until=? WHERE k=?`, past, store.HashToken(k)); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, `UPDATE compose_tickets_v1 SET first_use_until=? WHERE k=?`, past, store.HashToken(expired)); err != nil {
		t.Fatal(err)
	}
	for _, w := range []*httptest.ResponseRecorder{read(h, "preserved", "up", k), post(h, "preserved", "up", k), post(h, "never-run", "up", expired)} {
		if w.Code != http.StatusNotFound {
			t.Fatal("expired key was usable")
		}
	}
	_ = issue(h, "prune", "up")
	if w := post(h, "preserved", "up", k); w.Code != http.StatusNotFound || prep.Load() != 4 || dispatch.Load() != 3 {
		t.Fatal("pruned key was accepted as a new attempt")
	}
	// Hold the SQLite writer only after the request's initial read succeeds.
	// The claim must recheck expiry when it actually obtains the writer.
	queued := issue(h, "expires-in-queue", "up")
	queuedResult := make(chan *httptest.ResponseRecorder, 1)
	go func() { queuedResult <- post(h, "expires-in-queue", "up", queued) }()
	select {
	case <-readyToWait:
	case <-time.After(3 * time.Second):
		close(allowClaim)
		t.Fatal("queued request failed initial read")
	}
	deadline := time.Now().Unix() + 1
	if _, err := raw.ExecContext(ctx, `UPDATE compose_tickets_v1 SET first_use_until=? WHERE k=?`, deadline, store.HashToken(queued)); err != nil {
		close(allowClaim)
		t.Fatal(err)
	}
	holder, err := raw.BeginTx(ctx, nil)
	if err != nil {
		close(allowClaim)
		t.Fatal(err)
	}
	if _, err := holder.ExecContext(ctx, `UPDATE compose_tickets_v1 SET first_use_until=first_use_until WHERE k=?`, store.HashToken(queued)); err != nil {
		close(allowClaim)
		_ = holder.Rollback()
		t.Fatal(err)
	}
	close(allowClaim)
	time.Sleep(time.Until(time.Unix(deadline, 0).Add(20 * time.Millisecond)))
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	if w := <-queuedResult; w.Code != http.StatusNotFound || dispatch.Load() != 3 {
		t.Fatal("claim accepted a ticket that expired while waiting for its writer")
	}
	if err := ledger.DeleteSession(ctx, login); err != nil {
		t.Fatal(err)
	}
	if w := read(h, "drop-reply", "up", pending); w.Code != http.StatusUnauthorized {
		t.Fatal("invalid session read succeeded")
	}
}

func TestComposeTicketCapabilityAndExpectedActor(t *testing.T) {
	a, user := auditFixture(t)
	ctx := t.Context()
	session, err := a.store.CreateSession(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	req := func(h http.Handler, method, url, expected string, signed bool) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, method, url, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		if expected != "" {
			r.Header.Set(composeTicketActorHeader, expected)
		}
		if signed {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	const capability = "/api/docker/compose/ticket-capability"
	for _, enabled := range []bool{false, true} {
		a.cfg.ComposeTicketPreview = enabled
		h := a.Handler()
		if w := req(h, http.MethodGet, capability, "", false); w.Code != http.StatusUnauthorized {
			t.Fatal("anonymous capability")
		}
		w := req(h, http.MethodGet, capability, "", true)
		var v struct {
			Enabled bool   `json:"enabled"`
			Actor   string `json:"actor_id"`
		}
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
			json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Enabled != enabled || v.Actor != strconv.FormatInt(user.ID, 10) {
			t.Fatal("capability did not represent current actor and explicit mode")
		}
	}
	token, _, err := a.store.CreateEnrollToken(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	host, _, err := a.store.RegisterServer(ctx, token, store.HostInfo{Hostname: "synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	issue := "/api/servers/" + host.ID + "/docker/compose/fixture/up/tickets"
	h := a.Handler()
	w := req(h, http.MethodPost, issue, strconv.FormatInt(user.ID+1, 10), true)
	if w.Code != http.StatusBadRequest {
		t.Fatal("changed active actor issued a ticket")
	}
	w = req(h, http.MethodPost, issue, strconv.FormatInt(user.ID, 10), true)
	if w.Code != http.StatusCreated {
		t.Fatal("matching current actor could not prepare safe no-dispatch ticket")
	}
	legacy := "/api/servers/" + host.ID + "/docker/compose/fixture/up"
	for _, sample := range []struct {
		enabled bool
		actor   int64
	}{{true, user.ID}, {false, user.ID + 1}} {
		a.cfg.ComposeTicketPreview = sample.enabled
		h := a.Handler() // nil Hub; stale UI dispatch would panic.
		if got := req(h, http.MethodPost, legacy, strconv.FormatInt(sample.actor, 10), true); got.Code != http.StatusConflict {
			t.Fatal("legacy UI changed capabilities or actor after initial check")
		}
	}
}
