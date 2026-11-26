package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func notificationFixtures() map[string]any {
	return map[string]any{
		"smtp":        map[string]any{"host": "mail.example.test", "port": 465, "tls_mode": "implicit", "username": "synthetic-user", "password": "synthetic-secret", "from": "sender@example.test", "to": []string{"recipient@example.test"}},
		"aliyun_sms":  map[string]any{"access_key_id": "synthetic-id", "access_key_secret": "synthetic-secret", "sign_name": "测试", "template_code": "SMS_test", "phone_numbers": []string{"13800138000"}, "template_params": map[string]string{"status": "synthetic"}},
		"tencent_sms": map[string]any{"secret_id": "synthetic-id", "secret_key": "synthetic-secret", "sdk_app_id": "1400000000", "sign_name": "测试", "template_id": "123", "region": "ap-guangzhou", "phone_numbers": []string{"13800138000"}, "template_params": []string{"synthetic"}},
		"wecom":       map[string]any{"webhook_key": "synthetic-key"},
		"feishu":      map[string]any{"webhook_token": "synthetic-key", "signing_secret": "synthetic-secret"},
		"dingtalk":    map[string]any{"access_token": "synthetic-key", "signing_secret": "synthetic-secret"},
		"telegram":    map[string]any{"bot_token": "12345:synthetic-key", "chat_id": "-12345"},
	}
}

func TestNotificationDraftLifecycleNeverEnablesOrSends(t *testing.T) {
	a, u := auditFixture(t)
	a.box, _ = secret.New(bytes.Repeat([]byte{9}, 32))
	token, e := a.store.CreateSession(t.Context(), u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	h := a.Handler()
	req := func(method, path string, body any, want int) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d wanted%d %s", method, path, w.Code, want, w.Body)
		}
		return w
	}
	versionConflict := func(w *httptest.ResponseRecorder, id, method string, expected int64) {
		t.Helper()
		var receipt map[string]json.RawMessage
		want := map[string]any{
			"draft_outcome": "not_applied_version_conflict_v1", "error": "通知草稿已变化，请重新读取",
			"channel_id": id, "expected_revision": expected, "method": method,
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json; charset=utf-8" ||
			json.Unmarshal(w.Body.Bytes(), &receipt) != nil || len(receipt) != len(want) {
			t.Fatal("missing exact version-conflict receipt")
		}
		for k, v := range want {
			encoded, _ := json.Marshal(v)
			if !bytes.Equal(receipt[k], encoded) {
				t.Fatalf("incorrect version-conflict receipt field %s", k)
			}
		}
	}
	registry := req("GET", "/api/notification-providers", nil, 200)
	if strings.Count(registry.Body.String(), `"status":"planned"`) != 7 || strings.Contains(registry.Body.String(), `"implemented":true`) {
		t.Fatal("registry falsely ready")
	}
	for provider, config := range notificationFixtures() {
		q := map[string]any{"name": "草稿", "provider": provider, "schema_version": 1, "config": config, "ack": "save-notification-draft-v1"}
		a.audit = faultAudit{auditSink: a.store, startFail: true}
		if w := req("POST", "/api/notification-channels", q, 503); strings.Contains(w.Body.String(), "draft_outcome") {
			t.Fatal("generic audit error advertised a version conflict")
		}
		a.audit = a.store
		q["enabled"] = true
		if w := req("POST", "/api/notification-channels", q, 400); strings.Contains(w.Body.String(), "draft_outcome") {
			t.Fatal("generic request error advertised a version conflict")
		}
		delete(q, "enabled")
		w := req("POST", "/api/notification-channels", q, 200)
		for _, s := range []string{"synthetic-key", "synthetic-secret", "recipient@example.test", "13800138000", "encrypted_config"} {
			if strings.Contains(w.Body.String(), s) {
				t.Fatal("secret or recipient leaked")
			}
		}
		var result struct {
			Channel notificationChannelView `json:"channel"`
		}
		if e = json.Unmarshal(w.Body.Bytes(), &result); e != nil {
			t.Fatal(e)
		}
		id := result.Channel.ID
		if result.Channel.Enabled || !result.Channel.Configured || result.Channel.Revision != 1 {
			t.Fatal("invalid draft state")
		}
		old, e := a.store.GetNotificationChannel(t.Context(), id)
		if e != nil {
			t.Fatal(e)
		}
		req("GET", "/api/notification-channels/"+id, nil, 200)
		update := map[string]any{"name": "已改名", "expected_revision": 1, "config_action": "keep", "ack": "update-notification-draft-v1"}
		req("PUT", "/api/notification-channels/"+id, update, 200)
		revisionTwo, e := a.store.GetNotificationChannel(t.Context(), id)
		if e != nil {
			t.Fatal(e)
		}
		update["name"] = "过期修改不应生效"
		versionConflict(req("PUT", "/api/notification-channels/"+id, update, 409), id, "PUT", 1)
		current, e := a.store.GetNotificationChannel(t.Context(), id)
		if e != nil {
			t.Fatal(e)
		}
		if current.Enabled || current.Revision != 2 || old.EncryptedConfig == current.EncryptedConfig || *current != *revisionTwo {
			t.Fatal("keep did not reseal disabled draft")
		}
		if _, e = a.box.DecryptBound(notificationBinding(old), current.EncryptedConfig); e == nil {
			t.Fatal("old revision decrypted new ciphertext")
		}
		// The operator warning applies even to an edit that keeps all
		// configuration. The old deployed scope must not match the new revision.
		pinned := store.NotificationTestPolicy{ChannelID: id, ChannelRevision: old.Revision, Provider: provider}
		if !notificationTestChannelMatches(old, pinned) || notificationTestChannelMatches(current, pinned) {
			t.Fatal("rename did not invalidate the old revision's exact test scope")
		}
		plain, e := a.box.DecryptBound(notificationBinding(current), current.EncryptedConfig)
		if e != nil || !json.Valid(plain) {
			t.Fatal("new ciphertext invalid")
		}
		clear(plain)
		for _, action := range []string{"send", "test", "enable"} {
			req("POST", "/api/notification-channels/"+id+"/"+action, map[string]bool{"enabled": true}, 404)
		}
		update["expected_revision"] = 2
		update["config_action"] = "replace"
		update["config"] = config
		req("PUT", "/api/notification-channels/"+id, update, 200)
		revisionThree, e := a.store.GetNotificationChannel(t.Context(), id)
		if e != nil {
			t.Fatal(e)
		}
		versionConflict(req("DELETE", "/api/notification-channels/"+id, map[string]any{"expected_revision": 2, "ack": "delete-notification-draft-v1"}, 409),
			id, "DELETE", 2)
		stillCurrent, e := a.store.GetNotificationChannel(t.Context(), id)
		if e != nil || *stillCurrent != *revisionThree {
			t.Fatal("stale delete changed the draft")
		}
		req("DELETE", "/api/notification-channels/"+id, map[string]any{"expected_revision": 3, "ack": "delete-notification-draft-v1"}, 200)
	}
	w := req("GET", "/api/notification-channels", nil, 200)
	if !strings.Contains(w.Body.String(), `"channels":[]`) {
		t.Fatal("unexpected remaining drafts")
	}
	audit := req("GET", "/api/audit-logs", nil, 200)
	for _, s := range []string{"synthetic-secret", "synthetic-key", "recipient@example.test", "13800138000"} {
		if strings.Contains(audit.Body.String(), s) {
			t.Fatal("audit leaked draft contents")
		}
	}
}

type revokingAudit struct {
	auditSink
	st    *store.Store
	token string
}

func (s revokingAudit) StartAuditEntry(ctx context.Context, u *store.User, a, b string) (int64, error) {
	id, e := s.auditSink.StartAuditEntry(ctx, u, a, b)
	if e != nil {
		return id, e
	}
	return id, s.st.DeleteSession(ctx, s.token)
}
func TestNotificationDraftRechecksSessionInsideTransaction(t *testing.T) {
	a, u := auditFixture(t)
	a.box, _ = secret.New(bytes.Repeat([]byte{8}, 32))
	token, e := a.store.CreateSession(t.Context(), u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	a.audit = revokingAudit{a.store, a.store, token}
	body, _ := json.Marshal(map[string]any{"name": "不应保存", "provider": "wecom", "schema_version": 1, "config": notificationFixtures()["wecom"], "ack": "save-notification-draft-v1"})
	r := httptest.NewRequest("POST", "/api/notification-channels", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("revoked session accepted: %d", w.Code)
	}
	rows, e := a.store.ListNotificationChannels(t.Context())
	if e != nil || len(rows) != 0 {
		t.Fatal("revoked session saved a draft")
	}
}
