package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/store"
)

func TestComposeTicketDispatchRequiresOriginalSession(t *testing.T) {
	ctx := t.Context()
	a, actor := auditFixture(t)
	a.cfg.ComposeTicketPreview = true
	newSession := func() string {
		t.Helper()
		token, err := a.store.CreateSession(ctx, actor.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	issuer, replacement := newSession(), newSession()
	enroll, _, err := a.store.CreateEnrollToken(ctx, actor.ID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	server, agentSecret, err := a.store.RegisterServer(ctx, enroll, store.HostInfo{Hostname: "synthetic no engine"})
	if err != nil {
		t.Fatal(err)
	}
	prepares, dispatches := 0, 0
	revokeInPrepare, revokeInRun := "", ""
	base := "/api/servers/" + server.ID + "/docker/compose/"
	router := http.NewServeMux()
	a.registerComposeTicketRoutes(router, func(_ http.ResponseWriter, r *http.Request) (func(context.Context) error, bool) {
		prepares++
		if revokeInPrepare != "" {
			if err := a.store.DeleteSession(ctx, revokeInPrepare); err != nil {
				t.Fatal(err)
			}
		}
		return func(context.Context) error {
			dispatches++
			if revokeInRun != "" {
				if err := a.store.DeleteSession(ctx, revokeInRun); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		}, true
	})
	call := func(method, project, session, key string) *httptest.ResponseRecorder {
		t.Helper()
		body, uri := "", base+project+"/up/tickets"
		if key != "" {
			uri += "/attempt"
		}
		if method == http.MethodPost {
			body = "{}"
		}
		r := httptest.NewRequestWithContext(ctx, method, uri, strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
		if key != "" {
			r.Header.Set(composeTicketHeader, key)
		}
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		for _, secret := range []string{issuer, replacement, session, agentSecret} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatal("request credentials appeared in a response")
			}
		}
		return w
	}
	issue := func(project, session string) string {
		t.Helper()
		w := call(http.MethodPost, project, session, "")
		var p struct {
			Key string `json:"ticket"`
		}
		if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &p) != nil || len(p.Key) != 32 {
			t.Fatal("issue did not produce 201 with a usable ticket")
		}
		return p.Key
	}
	check := func(w *httptest.ResponseRecorder, status int, phase string) {
		t.Helper()
		if w.Code != status {
			t.Fatalf("unexpected response status %d (want %d)", w.Code, status)
		}
		if phase != "" {
			var receipt store.ComposeTicketStatus
			if json.Unmarshal(w.Body.Bytes(), &receipt) != nil || receipt.Phase != phase {
				t.Fatal("missing exact receipt phase")
			}
		}
	}
	one := issue("first", issuer)
	check(call(http.MethodGet, "first", replacement, one), http.StatusOK, "prepared")
	check(call(http.MethodPost, "first", replacement, one), http.StatusNotFound, "")
	if prepares != 0 || dispatches != 0 {
		t.Fatal("another live session reached preparation or dispatch")
	}
	check(call(http.MethodPost, "first", issuer, one), http.StatusOK, "completed")
	check(call(http.MethodPost, "first", issuer, one), http.StatusOK, "completed")
	if prepares != 1 || dispatches != 1 {
		t.Fatal("original session did not reach exactly one synthetic runner")
	}
	two := issue("revoked", issuer)
	if err := a.store.DeleteSession(ctx, issuer); err != nil {
		t.Fatal(err)
	}
	check(call(http.MethodGet, "first", replacement, one), http.StatusOK, "completed")
	check(call(http.MethodPost, "revoked", issuer, two), http.StatusUnauthorized, "")
	check(call(http.MethodPost, "revoked", replacement, two), http.StatusNotFound, "")
	check(call(http.MethodGet, "revoked", replacement, two), http.StatusOK, "prepared")
	if prepares != 1 || dispatches != 1 {
		t.Fatal("logout allowed an old prepared ticket to dispatch")
	}
	three := issue("revocation-during-prepare", replacement)
	revokeInPrepare = replacement
	check(call(http.MethodPost, "revocation-during-prepare", replacement, three), http.StatusNotFound, "")
	if prepares != 2 || dispatches != 1 {
		t.Fatal("ticket revoked before claim reached the dispatcher")
	}
	check(call(http.MethodGet, "revocation-during-prepare", newSession(), three), http.StatusOK, "prepared")

	revokeInPrepare = ""
	runner := newSession()
	four := issue("revocation-after-claim", runner)
	revokeInRun = runner
	check(call(http.MethodPost, "revocation-after-claim", runner, four), http.StatusNotFound, "")
	recovery := newSession()
	check(call(http.MethodGet, "revocation-after-claim", recovery, four), http.StatusOK, "completed")
	check(call(http.MethodPost, "revocation-after-claim", recovery, four), http.StatusNotFound, "")
	if prepares != 3 || dispatches != 2 {
		t.Fatal("logout after admission hid committed evidence or allowed repeat dispatch")
	}
}
