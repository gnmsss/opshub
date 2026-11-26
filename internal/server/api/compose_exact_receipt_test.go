package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/store"
)

func TestComposeExactReceiptChecksOriginalActorAndDurableOperation(t *testing.T) {
	a, first := auditFixture(t)
	ctx := t.Context()
	other, err := a.store.CreateUser(ctx, "synthetic_other", "not-a-password")
	if err != nil {
		t.Fatal(err)
	}
	session := func(u *store.User) string {
		t.Helper()
		token, err := a.store.CreateSession(ctx, u.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	firstSession, otherSession := session(first), session(other)
	target := func() string {
		t.Helper()
		code, _, err := a.store.CreateEnrollToken(ctx, first.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		host, _, err := a.store.RegisterServer(ctx, code, store.HostInfo{Hostname: "offline"})
		if err != nil {
			t.Fatal(err)
		}
		return host.ID
	}
	x, y := target(), target()
	add := func(u *store.User, server, project, action, state string) int64 {
		t.Helper()
		id, err := a.store.StartAuditEntry(ctx, u, store.ComposeActionAuditPattern, server+" / "+project+" / "+action)
		if err != nil {
			t.Fatal(err)
		}
		if state != "audit-only" {
			if err := a.store.ReserveComposeOperation(ctx, server, project, action, id); err != nil {
				t.Fatal(err)
			}
		}
		if state == "completed" {
			if err := a.store.CompleteComposeOperation(ctx, server, project, id); err != nil {
				t.Fatal(err)
			}
			// Browser missed its response, independently of command evidence.
			if err := a.store.CompleteAuditEntry(ctx, id, 200, "interrupted"); err != nil {
				t.Fatal(err)
			}
		} else if err := a.store.FinishAuditEntry(ctx, id, 200); err != nil {
			t.Fatal(err)
		}
		return id
	}
	complete := add(first, x, "completed-site", "update", "completed")
	unresolved := add(first, x, "gone-site", "down", "unresolved")
	old := add(first, x, "legacy-site", "restart", "audit-only")
	foreign := add(other, x, "hidden-operator-site", "up", "completed")
	separate := add(first, y, "hidden-target-site", "up", "completed")
	h := a.Handler() // No Agent or Hub is used for exact evidence.
	do := func(server, audit, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet,
			"/api/servers/"+server+"/docker/compose/receipts/"+audit, nil)
		if token != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	assertResult := func(server string, audit int64, project, action, status string) {
		t.Helper()
		id := fmt.Sprint(audit)
		w := do(server, id, firstSession)
		want := map[string]string{"server_id": server, "audit_id": id, "project": project, "action": action, "status": status}
		got := map[string]string{}
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
			json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got) != len(want) {
			t.Fatalf("exact receipt not available: HTTP %d", w.Code)
		}
		for k, v := range want {
			if got[k] != v {
				t.Fatal("exact scope or confirmed result mismatch")
			}
		}
	}
	assertResult(x, complete, "completed-site", "update", "completed")
	assertResult(x, unresolved, "gone-site", "down", "unresolved")
	assertResult(x, complete, "completed-site", "update", "completed") // repeated GET, no mutation
	expectMissing := func(server, audit, token string) string {
		t.Helper()
		w := do(server, audit, token)
		if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "site") {
			t.Fatalf("unavailable receipt exposed evidence: HTTP %d", w.Code)
		}
		return w.Body.String()
	}
	wantMissing := expectMissing(x, fmt.Sprint(old), firstSession)
	for _, got := range []string{
		expectMissing(x, fmt.Sprint(foreign), firstSession),
		expectMissing(x, fmt.Sprint(complete), otherSession),
		expectMissing(x, fmt.Sprint(separate), firstSession),
		expectMissing("ffffffffffffffff", fmt.Sprint(complete), firstSession),
		expectMissing(x, "01", firstSession),
	} {
		if got != wantMissing {
			t.Fatal("wrong actor/target/old receipt are distinguishable")
		}
	}
	newer := add(first, x, "completed-site", "restart", "completed")
	expectMissing(x, fmt.Sprint(complete), firstSession)
	assertResult(x, newer, "completed-site", "restart", "completed")
	assertResult(y, separate, "hidden-target-site", "up", "completed")
	for _, tok := range []string{firstSession, ""} {
		if tok != "" {
			if err := a.store.DeleteSession(ctx, tok); err != nil {
				t.Fatal(err)
			}
		}
		if w := do(x, fmt.Sprint(newer), tok); w.Code != http.StatusUnauthorized {
			t.Fatal("revoked or missing session reads exact receipt")
		}
	}
}
