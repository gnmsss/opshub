package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
	"strings"
	"testing"
	"time"
)

func nativeAttemptAPIFixture(t *testing.T) (*API, string, string) {
	a, u := auditFixture(t)
	session, e := a.store.CreateSession(t.Context(), u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	enroll, _, e := a.store.CreateEnrollToken(t.Context(), u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	srv, _, e := a.store.RegisterServer(t.Context(), enroll, store.HostInfo{})
	if e != nil {
		t.Fatal(e)
	}
	a.hub = hub.New(a.store, a.log)
	a.web = web.NewManager(a.store, a.hub, nil, a.log)
	return a, session, srv.ID
}
func nativeAttemptRequest(a *API, session, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	return w
}

const nativeConfigBody = `{"mode":"native","base_dir":"/opt/opshub","http_port":80,"https_port":443}`

func nativePrepare(t *testing.T, a *API, session, id string) map[string]any {
	t.Helper()
	w := nativeAttemptRequest(a, session, "POST", "/api/servers/"+id+"/web/native-setup/prepare", nativeConfigBody)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var p map[string]any
	if json.Unmarshal(w.Body.Bytes(), &p) != nil {
		t.Fatal("bad prepare")
	}
	return p
}
func nativeExecuteBody(p map[string]any) string {
	b, _ := json.Marshal(map[string]any{"mode": "native", "base_dir": "/opt/opshub", "http_port": 80, "https_port": 443, "attempt_id": p["attempt_id"], "token": p["token"], "confirmation": "confirm-native-setup-v1"})
	return string(b)
}
func TestNativeAttemptAPIReplayAndFresh(t *testing.T) {
	a, session, id := nativeAttemptAPIFixture(t)
	path := "/api/servers/" + id + "/web/env"
	manager := a.web
	a.web = nil // Any accidental Manager/RPC path would panic, not silently pass.
	for _, body := range []string{nativeConfigBody, `{"mode":"native","base_dir":"/opt/opshub","http_port":80,"https_port":443,"confirmation":"confirm-native-setup-v1"}`} {
		if w := nativeAttemptRequest(a, session, "POST", path, body); w.Code != 400 {
			t.Fatal("old route bypass", w.Code)
		}
	}
	a.web = manager
	p := nativePrepare(t, a, session, id)
	body := nativeExecuteBody(p)
	w := nativeAttemptRequest(a, session, "POST", path, body)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"not_started"`) || strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = nativeAttemptRequest(a, session, "POST", path, body); w.Code != 409 {
		t.Fatal("replay", w.Code)
	}
	next := nativePrepare(t, a, session, id)
	if next["previous_id"] != p["attempt_id"] || next["previous_status"] != "not_started" {
		t.Fatal("fresh evidence")
	}
	if w = nativeAttemptRequest(a, session, "POST", path, body); w.Code != 409 {
		t.Fatal("old confirmation after fresh")
	}
}
func TestNativeAttemptAPIAuditFailures(t *testing.T) {
	for _, phase := range []string{"start", "prepare_finish", "execute_finish"} {
		t.Run(phase, func(t *testing.T) {
			a, session, id := nativeAttemptAPIFixture(t)
			if phase == "start" {
				a.audit = faultAudit{auditSink: a.store, startFail: true}
				w := nativeAttemptRequest(a, session, "POST", "/api/servers/"+id+"/web/native-setup/prepare", nativeConfigBody)
				if w.Code != 503 {
					t.Fatal(w.Code)
				}
				if _, e := a.store.GetLatestNativeSetup(t.Context(), id); e != store.ErrNotFound {
					t.Fatal(e)
				}
				return
			}
			if phase == "prepare_finish" {
				a.audit = faultAudit{auditSink: a.store, finishFail: true}
			}
			p := nativePrepare(t, a, session, id)
			if phase == "execute_finish" {
				a.audit = faultAudit{auditSink: a.store, finishFail: true}
			} else {
				a.audit = a.store
			}
			w := nativeAttemptRequest(a, session, "POST", "/api/servers/"+id+"/web/env", nativeExecuteBody(p))
			if phase == "prepare_finish" {
				if w.Code != 409 && w.Code != 403 {
					t.Fatal("unconfirmed preparation accepted", w.Code)
				}
				return
			}
			if w.Code != 200 {
				t.Fatal(w.Code)
			}
			w = nativeAttemptRequest(a, session, "GET", "/api/servers/"+id+"/web/native-setup", "")
			if !strings.Contains(w.Body.String(), `"can_prepare":false`) || !strings.Contains(w.Body.String(), `"reason":"audit_unconfirmed"`) {
				t.Fatal(w.Body.String())
			}
		})
	}
}
