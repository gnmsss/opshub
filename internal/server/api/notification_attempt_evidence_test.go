package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"opshub/internal/server/notifications"
	"opshub/internal/server/store"
)

func assertNotificationTestAttemptReads(t *testing.T, h http.Handler, session, id, provider, dispatch, outcome string, hidden ...string) {
	t.Helper()
	want := notificationTestAttemptEvidence{dispatch, outcome, "not_recorded"}
	type record struct {
		ID       string
		Provider string
		Evidence json.RawMessage `json:"attempt_evidence"`
	}
	check := func(got record) {
		t.Helper()
		var ev notificationTestAttemptEvidence
		var exact map[string]json.RawMessage
		if got.ID != id || got.Provider != provider || json.Unmarshal(got.Evidence, &ev) != nil ||
			json.Unmarshal(got.Evidence, &exact) != nil || len(exact) != 3 || ev != want {
			t.Fatalf("unexpected scoped evidence: %+v want %+v", ev, want)
		}
	}
	for _, p := range []string{"/api/notification-tests/" + id, "/api/notification-tests"} {
		w := notificationTestRequest(h, http.MethodGet, p, "", session, "")
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("GET evidence status=%d", w.Code)
		}
		for _, secret := range append(hidden, session, `"dispatch_audit_id"`, `"session_hash"`, `"token_hash"`, `"policy_hash"`, `"biz_id"`, `"serial_no"`) {
			if secret != "" && strings.Contains(w.Body.String(), secret) {
				t.Fatal("GET exposed private attempt evidence")
			}
		}
		if strings.HasSuffix(p, id) {
			var data struct{ Record record }
			if json.Unmarshal(w.Body.Bytes(), &data) != nil {
				t.Fatal("invalid detail")
			}
			check(data.Record)
		} else {
			var data struct{ Records []record }
			if json.Unmarshal(w.Body.Bytes(), &data) != nil || len(data.Records) != 1 {
				t.Fatal("invalid list")
			}
			check(data.Records[0])
		}
	}
}

func TestNotificationTestAttemptEvidenceReadACL(t *testing.T) {
	a, session := notificationTestFixture(t)
	var attempts, constructions atomic.Int32
	a.notificationTest.sender = func(_ json.RawMessage) (notifications.Sender, error) {
		constructions.Add(1)
		return notificationTestFakeSender(func(context.Context, notifications.Message) (notifications.Result, error) {
			attempts.Add(1)
			return notifications.Result{State: notifications.Rejected}, nil
		}), nil
	}
	h := a.Handler()
	id, token := notificationTestPreview(t, h, session)
	if w := notificationTestExecute(h, session, id, token); w.Code != 200 || strings.Contains(w.Body.String(), "attempt_evidence") {
		t.Fatal("existing execute DTO changed")
	}
	beforeReads := constructions.Load()
	assertNotificationTestAttemptReads(t, h, session, id, "wecom", "local_claim_recorded", "rejected", token)
	// Same actor's prior revision remains readable through the pre-existing
	// history ACL, even after the write policy changes or is disabled.
	a.cfg.NotificationTests.ChannelRevision++
	a.cfg.NotificationTests.Enabled = false
	assertNotificationTestAttemptReads(t, h, session, id, "wecom", "local_claim_recorded", "rejected", token)
	owner := a.cfg.NotificationTests.UserID
	other, err := a.store.CreateUser(t.Context(), "other-attempt-reader", "synthetic-hash")
	if err != nil {
		t.Fatal(err)
	}
	otherSession, err := a.store.CreateSession(t.Context(), other.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/api/notification-tests/" + id, "/api/notification-tests"} {
		for _, tc := range []struct {
			session string
			status  int
		}{{"", 401}, {otherSession, 403}} {
			w := notificationTestRequest(h, http.MethodGet, p, "", tc.session, "")
			if w.Code != tc.status || strings.Contains(w.Body.String(), "attempt_evidence") || strings.Contains(w.Body.String(), id) {
				t.Fatalf("unscoped GET status=%d want %d", w.Code, tc.status)
			}
		}
	}
	a.cfg.NotificationTests.UserID = other.ID
	if w := notificationTestRequest(h, http.MethodGet, "/api/notification-tests/"+id, "", otherSession, ""); w.Code != 404 || strings.Contains(w.Body.String(), "attempt_evidence") {
		t.Fatal("policy actor saw another actor's evidence")
	}
	if w := notificationTestRequest(h, http.MethodGet, "/api/notification-tests", "", otherSession, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"records":[]`) {
		t.Fatal("policy actor list saw outside its own records")
	}
	a.cfg.NotificationTests.UserID = owner
	if err = a.store.DeleteSession(t.Context(), session); err != nil {
		t.Fatal(err)
	}
	if w := notificationTestRequest(h, http.MethodGet, "/api/notification-tests/"+id, "", session, ""); w.Code != 401 || strings.Contains(w.Body.String(), "attempt_evidence") {
		t.Fatal("revoked session read attempt evidence")
	}
	if attempts.Load() != 1 || constructions.Load() != beforeReads {
		t.Fatal("read path changed execution count")
	}
}

func TestNotificationTestAttemptEvidenceConservativeProjection(t *testing.T) {
	for _, tc := range []struct {
		status, reason           string
		started, finished, audit int64
		dispatch, outcome        string
	}{
		{"prepared", "awaiting_confirmation", 0, 0, 0, "not_recorded", "not_recorded"},
		{"not_attempted", "process_interrupted", 0, 1, 0, "not_recorded", "not_recorded"},
		{"not_attempted", "preflight_rejected", 1, 2, 99, "local_claim_recorded", "not_recorded"},
		{"unknown", "process_interrupted", 1, 2, 99, "local_claim_recorded", "unknown"},
		{"accepted", "provider_accepted", 1, 2, 0, "not_recorded", "not_recorded"},
		{"accepted", "outcome_unknown", 1, 2, 99, "local_claim_recorded", "not_recorded"},
		{"accepted", "provider_accepted", 1, 0, 99, "local_claim_recorded", "not_recorded"},
		{"accepted", "provider_accepted", 2, 1, 99, "local_claim_recorded", "not_recorded"},
		{"accepted", "provider_accepted", 1, 2, 99, "local_claim_recorded", "accepted"},
		{"delivered", "provider_accepted", 1, 2, 99, "local_claim_recorded", "not_recorded"},
	} {
		row := &store.NotificationTestDelivery{Status: tc.status, Reason: tc.reason, CreatedAt: 1, StartedAt: tc.started, FinishedAt: tc.finished, DispatchAuditID: tc.audit}
		got := projectNotificationTestRead(row).AttemptEvidence
		if got != (notificationTestAttemptEvidence{tc.dispatch, tc.outcome, "not_recorded"}) {
			t.Fatalf("unexpected projection for %s/%s: %+v", tc.status, tc.reason, got)
		}
	}
}
