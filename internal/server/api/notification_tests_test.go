package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"opshub/internal/server/notifications"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

type notificationTestFakeSender func(context.Context, notifications.Message) (notifications.Result, error)

func (f notificationTestFakeSender) Send(ctx context.Context, m notifications.Message) (notifications.Result, error) {
	return f(ctx, m)
}

func notificationTestFixture(t *testing.T) (*API, string) {
	t.Helper()
	return notificationTestFixtureAt(t, filepath.Join(t.TempDir(), "notification-tests.db"))
}
func notificationTestFixtureAt(t *testing.T, path string) (*API, string) {
	return notificationTestProviderFixture(t, path, "wecom", `{"webhook_key":"synthetic-notification-secret"}`)
}
func notificationTestProviderFixture(t *testing.T, path, provider, raw string) (*API, string) {
	t.Helper()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	u, err := st.CreateUser(t.Context(), "notification-fixture", "hash")
	if err != nil {
		t.Fatal(err)
	}
	a := New(Config{}, st, nil, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	a.box, err = secret.New(bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	session, err := a.store.CreateSession(t.Context(), u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c := store.NotificationChannel{ID: "0123456789abcdef", Name: "测试草稿", Provider: provider, SchemaVersion: 1, Revision: 1}
	c.EncryptedConfig, err = a.box.EncryptBound(notificationBinding(&c), []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	c.Revision = 0
	if _, err = a.store.CreateNotificationChannel(t.Context(), u.ID, session, c); err != nil {
		t.Fatal(err)
	}
	a.cfg.PublicURL = "https://panel.example.test"
	a.cfg.NotificationTests = store.NotificationTestPolicy{Enabled: true, UserID: u.ID, ChannelID: c.ID, ChannelRevision: 1, TargetLabel: "部署测试群", TargetHint: "仅合成目标 A"}
	if provider != "wecom" {
		a.cfg.NotificationTests.Provider = provider
	}

	if provider == "smtp" {
		a.cfg.NotificationTests.SMTPAllowedHost = "mail.example.test"
	}
	// Every fixture replaces the production constructor even when the test
	// expects zero calls. An accidental dispatch can never touch the network.
	a.notificationTest.sender = func(json.RawMessage) (notifications.Sender, error) {
		return nil, errors.New("unexpected fake sender construction")
	}
	return a, session
}

func notificationTestRequest(h http.Handler, method, path, body, session, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if session != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

const notificationPreviewBody = `{"channel_id":"0123456789abcdef","expected_revision":1,"ack":"preview-wecom-test-v1"}`
const notificationTestGoodOrigin = "https://panel.example.test"

func notificationTestPreview(t *testing.T, h http.Handler, session string) (string, string) {
	t.Helper()
	w := notificationTestRequest(h, "POST", "/api/notification-tests/preview", notificationPreviewBody, session, notificationTestGoodOrigin)
	var data struct {
		Record struct {
			ID     string
			Status string
		}
		Token   string `json:"confirmation_token"`
		Expires int64  `json:"expires_at"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil || data.Record.Status != "prepared" || !notificationTestID.MatchString(data.Record.ID) || !notificationTestToken.MatchString(data.Token) || data.Expires <= 0 {
		t.Fatalf("preview %d %s", w.Code, w.Body)
	}
	return data.Record.ID, data.Token
}
func notificationTestExecute(h http.Handler, session, id, token string) *httptest.ResponseRecorder {
	return notificationTestRequest(h, "POST", "/api/notification-tests/"+id+"/execute", `{"confirmation_token":"`+token+`","ack":"send-wecom-test-v1"}`, session, notificationTestGoodOrigin)
}

func TestNotificationTestActualHandlerSingleSend(t *testing.T) {
	a, session := notificationTestFixture(t)
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	a.notificationTest.sender = func(raw json.RawMessage) (notifications.Sender, error) {
		if string(raw) != `{"webhook_key":"synthetic-notification-secret"}` {
			return nil, errors.New("wrong fixture")
		}
		return notificationTestFakeSender(func(ctx context.Context, m notifications.Message) (notifications.Result, error) {
			calls.Add(1)
			var b map[string]string
			if m.Provider != "wecom" || json.Unmarshal(m.Payload, &b) != nil || len(b) != 1 || b["text"] != notificationTestText {
				return notifications.Result{State: notifications.Unknown}, errors.New("wrong payload")
			}
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return notifications.Result{State: notifications.Unknown}, ctx.Err()
			}
			return notifications.Result{State: notifications.Accepted}, nil
		}), nil
	}
	h := a.Handler()
	id, token := notificationTestPreview(t, h, session)
	assertNotificationTestAttemptReads(t, h, session, id, "wecom", "not_recorded", "not_recorded", token, "synthetic-notification-secret")
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- notificationTestExecute(h, session, id, token) }()
	select {
	case <-entered:
	case w := <-done:
		t.Fatalf("did not dispatch: %d %s", w.Code, w.Body)
	case <-time.After(3 * time.Second):
		t.Fatal("dispatch stalled")
	}
	w := notificationTestExecute(h, session, id, token)
	assertNotificationTestAttemptReads(t, h, session, id, "wecom", "local_claim_recorded", "not_recorded", token)
	close(release)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"sending"`) {
		t.Fatalf("duplicate during claim: %d %s", w.Code, w.Body)
	}
	w = <-done
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"accepted"`) {
		t.Fatalf("receipt: %d %s", w.Code, w.Body)
	}
	for _, p := range []string{"/api/notification-tests/" + id, "/api/notification-tests"} {
		w = notificationTestRequest(h, "GET", p, "", session, "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"accepted"`) || strings.Contains(w.Body.String(), token) || strings.Contains(w.Body.String(), "synthetic-notification-secret") {
			t.Fatalf("unsafe history %d %s", w.Code, w.Body)
		}
	}
	assertNotificationTestAttemptReads(t, h, session, id, "wecom", "local_claim_recorded", "accepted", token, "synthetic-notification-secret")
	w = notificationTestExecute(h, session, id, token)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"accepted"`) || calls.Load() != 1 {
		t.Fatalf("replay: %d calls=%d %s", w.Code, calls.Load(), w.Body)
	}
}

func TestNotificationTestGuardsAndRevocation(t *testing.T) {
	a, session := notificationTestFixture(t)
	var calls atomic.Int32
	a.notificationTest.sender = func(json.RawMessage) (notifications.Sender, error) {
		calls.Add(1)
		return nil, errors.New("must not construct")
	}
	h := a.Handler()
	other, err := a.store.CreateUser(t.Context(), "admin", "hash")
	if err != nil {
		t.Fatal(err)
	}
	otherSession, err := a.store.CreateSession(t.Context(), other.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	preview := func(body, cookie, origin string) *httptest.ResponseRecorder {
		return notificationTestRequest(h, "POST", "/api/notification-tests/preview", body, cookie, origin)
	}
	for _, x := range []struct {
		body, session, origin string
		want                  int
	}{
		{notificationPreviewBody, otherSession, notificationTestGoodOrigin, 403}, {notificationPreviewBody, session, "", 403},
		{notificationPreviewBody, session, "https://foreign.example.test", 403},
		{strings.Replace(notificationPreviewBody, `"ack":`, `"ack":"bad","ack":`, 1), session, notificationTestGoodOrigin, 400},
		{strings.Replace(notificationPreviewBody, `"ack":`, `"text":"arbitrary","ack":`, 1), session, notificationTestGoodOrigin, 400},
	} {
		if w := preview(x.body, x.session, x.origin); w.Code != x.want {
			t.Fatalf("guard %d want %d %s", w.Code, x.want, w.Body)
		}
	}
	w := notificationTestRequest(h, "GET", "/api/notification-tests/capability", "", otherSession, "")
	if w.Code != 200 || strings.Contains(w.Body.String(), a.cfg.NotificationTests.ChannelID) || !strings.Contains(w.Body.String(), `"authorized":false`) {
		t.Fatal(w.Code, w.Body)
	}
	a.audit = faultAudit{auditSink: a.store, startFail: true}
	if w := preview(notificationPreviewBody, session, notificationTestGoodOrigin); w.Code != 503 {
		t.Fatal(w.Code, w.Body)
	}
	a.audit = a.store
	id, token := notificationTestPreview(t, h, session)
	a.audit = faultAudit{auditSink: a.store, startFail: true}
	if w := notificationTestExecute(h, session, id, token); w.Code != 503 {
		t.Fatal(w.Code, w.Body)
	}
	a.audit = revokingAudit{a.store, a.store, session}
	if w := notificationTestExecute(h, session, id, token); w.Code != 403 {
		t.Fatal(w.Code, w.Body)
	}
	if calls.Load() != 0 {
		t.Fatal("unauthorized sender constructed")
	}
}

func TestNotificationTestDefaultOffAndUnknown(t *testing.T) {
	t.Run("off", func(t *testing.T) {
		a, session := notificationTestFixture(t)
		a.cfg.NotificationTests.Enabled = false
		w := notificationTestRequest(a.Handler(), "POST", "/api/notification-tests/preview", notificationPreviewBody, session, notificationTestGoodOrigin)
		if w.Code != 503 {
			t.Fatal(w.Code, w.Body)
		}
	})
	t.Run("ambiguous", func(t *testing.T) {
		a, session := notificationTestFixture(t)
		a.notificationTest.sender = func(json.RawMessage) (notifications.Sender, error) {
			return notificationTestFakeSender(func(context.Context, notifications.Message) (notifications.Result, error) {
				return notifications.Result{State: notifications.Unknown}, errors.New("provider echoed credential")
			}), nil
		}
		h := a.Handler()
		id, token := notificationTestPreview(t, h, session)
		w := notificationTestExecute(h, session, id, token)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"unknown"`) || strings.Contains(w.Body.String(), "echoed") {
			t.Fatal(w.Code, w.Body)
		}
		assertNotificationTestAttemptReads(t, h, session, id, "wecom", "local_claim_recorded", "unknown", token, "provider echoed credential")
		w = notificationTestRequest(h, "POST", "/api/notification-tests/preview", notificationPreviewBody, session, notificationTestGoodOrigin)
		if w.Code != 503 {
			t.Fatal(w.Code, w.Body)
		}
	})
}

func TestNotificationTestChangedChannelAndRestart(t *testing.T) {
	t.Run("mutation", func(t *testing.T) {
		a, session := notificationTestFixture(t)
		h := a.Handler()
		id, token := notificationTestPreview(t, h, session)
		p := a.cfg.NotificationTests
		if err := a.store.DeleteNotificationChannel(t.Context(), p.ChannelID, p.ChannelRevision, p.UserID, session); err != nil {
			t.Fatal(err)
		}
		w := notificationTestExecute(h, session, id, token)
		if w.Code == 200 || w.Code >= 500 {
			t.Fatalf("stale channel should reject: %d %s", w.Code, w.Body)
		}
	})
	t.Run("startup", func(t *testing.T) {
		a, session := notificationTestFixture(t)
		h := a.Handler()
		id, token := notificationTestPreview(t, h, session)
		p := a.cfg.NotificationTests
		actor, err := a.store.UserBySession(t.Context(), session)
		if err != nil {
			t.Fatal(err)
		}
		auditID, err := a.store.StartAuditEntry(t.Context(), actor, "POST /api/notification-tests/{id}/execute", id)
		if err != nil {
			t.Fatal(err)
		}
		if _, claimed, err := a.store.ClaimNotificationTest(t.Context(), p, p.UserID, session, id, token, auditID); err != nil || !claimed {
			t.Fatal(claimed, err)
		}
		next := New(a.cfg, a.store, nil, nil, nil, a.box, a.log)
		next.notificationTest.sender = a.notificationTest.sender
		h = next.Handler()
		w := notificationTestRequest(h, "GET", "/api/notification-tests/"+id, "", session, "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"unknown"`) {
			t.Fatal(w.Code, w.Body)
		}
		w = notificationTestExecute(h, session, id, token)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"unknown"`) {
			t.Fatal(w.Code, w.Body)
		}
	})
}

func TestNotificationTestReceiptWriteFailureKeepsSendingBarrier(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipt.db")
	a, session := notificationTestFixtureAt(t, path)
	var calls atomic.Int32
	a.notificationTest.sender = func(json.RawMessage) (notifications.Sender, error) {
		return notificationTestFakeSender(func(context.Context, notifications.Message) (notifications.Result, error) {
			calls.Add(1)
			return notifications.Result{State: notifications.Accepted}, nil
		}), nil
	}
	h := a.Handler()
	id, token := notificationTestPreview(t, h, session)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.ExecContext(t.Context(), `CREATE TRIGGER fake_receipt_loss BEFORE UPDATE OF status ON notification_test_deliveries WHEN NEW.status='accepted' BEGIN SELECT RAISE(ABORT,'synthetic'); END`); err != nil {
		t.Fatal(err)
	}
	w := notificationTestExecute(h, session, id, token)
	if w.Code != 503 || strings.Contains(w.Body.String(), "accepted") || calls.Load() != 1 {
		t.Fatal(w.Code, w.Body, calls.Load())
	}
	w = notificationTestRequest(h, "GET", "/api/notification-tests/"+id, "", session, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"sending"`) {
		t.Fatal(w.Code, w.Body)
	}
	w = notificationTestExecute(h, session, id, token)
	if w.Code != 503 || calls.Load() != 1 {
		t.Fatal(w.Code, w.Body, calls.Load())
	}
	next := New(a.cfg, a.store, nil, nil, nil, a.box, a.log)
	next.notificationTest.sender = a.notificationTest.sender
	h = next.Handler()
	w = notificationTestRequest(h, "GET", "/api/notification-tests/"+id, "", session, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"unknown"`) {
		t.Fatal(w.Code, w.Body)
	}
	w = notificationTestExecute(h, session, id, token)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"unknown"`) || calls.Load() != 1 {
		t.Fatal(w.Code, w.Body, calls.Load())
	}

}

func TestNotificationTestRechecksAfterFactory(t *testing.T) {
	for _, name := range []string{"session", "channel"} {
		t.Run(name, func(t *testing.T) {
			a, session := notificationTestFixture(t)
			p := a.cfg.NotificationTests
			reader, err := a.store.CreateSession(t.Context(), p.UserID, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			a.notificationTest.sender = func(json.RawMessage) (notifications.Sender, error) {
				var e error
				if name == "session" {
					e = a.store.DeleteSession(t.Context(), session)
				} else {
					e = a.store.DeleteNotificationChannel(t.Context(), p.ChannelID, p.ChannelRevision, p.UserID, session)
				}
				if e != nil {
					t.Fatal(e)
				}
				return notificationTestFakeSender(func(context.Context, notifications.Message) (notifications.Result, error) {
					calls.Add(1)
					return notifications.Result{State: notifications.Accepted}, nil
				}), nil
			}
			h := a.Handler()
			id, token := notificationTestPreview(t, h, session)
			w := notificationTestExecute(h, session, id, token)
			if name == "channel" && w.Code != 200 {
				t.Fatal(w.Code, w.Body)
			}
			w = notificationTestRequest(h, "GET", "/api/notification-tests/"+id, "", reader, "")
			if calls.Load() != 0 || w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"not_attempted"`) {
				t.Fatal(calls.Load(), w.Code, w.Body)
			}
		})
	}
}

func TestNotificationTestFeishuProviderIsolation(t *testing.T) {
	checkNotificationTestChatProvider(t, "feishu", `{"webhook_token":"synthetic-feishu-token","signing_secret":"synthetic-signing-secret"}`, "synthetic-feishu-token")
}

func checkNotificationTestChatProvider(t *testing.T, provider, raw, secretToken string) {
	t.Helper()
	providerJSON := `"provider":"` + provider + `"`
	for _, state := range []string{notifications.Accepted, notifications.Unknown} {
		t.Run(state, func(t *testing.T) {
			a, session := notificationTestProviderFixture(t, filepath.Join(t.TempDir(), "chat.db"), provider, raw)
			var calls atomic.Int32
			a.notificationTest.sender = func(rawBytes json.RawMessage) (notifications.Sender, error) {
				if string(rawBytes) != raw {
					t.Fatal("wrong provider configuration")
				}
				return notificationTestFakeSender(func(_ context.Context, m notifications.Message) (notifications.Result, error) {
					calls.Add(1)
					var data map[string]string
					expectedFields := 1
					if provider == "smtp" {
						expectedFields = 2
					}
					if m.Provider != provider || json.Unmarshal(m.Payload, &data) != nil || len(data) != expectedFields || data["text"] != notificationTestText || (provider == "smtp" && data["subject"] != store.NotificationTestSubject) {
						t.Fatal("wrong provider or payload")
					}
					return notifications.Result{State: state}, nil
				}), nil
			}
			h := a.Handler()
			capability := notificationTestRequest(h, "GET", "/api/notification-tests/capability", "", session, "")
			if capability.Code != 200 || !strings.Contains(capability.Body.String(), `"available":true`) || !strings.Contains(capability.Body.String(), providerJSON) {
				t.Fatal(capability.Code, capability.Body)
			}
			expectedSubject := ""
			if provider == "smtp" {
				expectedSubject = store.NotificationTestSubject
			}
			var view struct{ Capability notificationTestCapability }
			expectedHint := ""
			if provider == "smtp" {
				expectedHint = "r***@e***"
			}
			if json.Unmarshal(capability.Body.Bytes(), &view) != nil || view.Capability.FixedSubject != expectedSubject || view.Capability.SMTPRecipientHint != expectedHint {
				t.Fatal("wrong fixed subject")
			}
			preview := func(body string) *httptest.ResponseRecorder {
				return notificationTestRequest(h, "POST", "/api/notification-tests/preview", body, session, notificationTestGoodOrigin)
			}
			if w := preview(notificationPreviewBody); w.Code != 400 {
				t.Fatal(w.Code, w.Body)
			}
			w := preview(strings.Replace(notificationPreviewBody, "wecom", provider, 1))
			var data struct {
				Record store.NotificationTestDelivery
				Token  string `json:"confirmation_token"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil || data.Record.Provider != provider || data.Record.SMTPRecipientHint != expectedHint || data.Record.Status != "prepared" {
				t.Fatal(w.Code, w.Body)
			}
			if w := notificationTestExecute(h, session, data.Record.ID, data.Token); w.Code != 400 || calls.Load() != 0 {
				t.Fatal(w.Code, w.Body, calls.Load())
			}
			execute := func() *httptest.ResponseRecorder {
				return notificationTestRequest(h, "POST", "/api/notification-tests/"+data.Record.ID+"/execute", `{"confirmation_token":"`+data.Token+`","ack":"send-`+provider+`-test-v1"}`, session, notificationTestGoodOrigin)
			}
			for range 2 {
				w = execute()
				if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"`+state+`"`) || !strings.Contains(w.Body.String(), providerJSON) || strings.Contains(w.Body.String(), secretToken) || calls.Load() != 1 {
					t.Fatal(w.Code, w.Body, calls.Load())
				}
			}
			assertNotificationTestAttemptReads(t, h, session, data.Record.ID, provider, "local_claim_recorded", state, data.Token, secretToken, "recipient@example.test", "4503599627370495")
			if calls.Load() != 1 {
				t.Fatal("read path must not dispatch")
			}
			if provider == "smtp" && state == notifications.Unknown {
				w = notificationTestRequest(h, "GET", "/api/notification-tests/capability", "", session, "")
				if w.Code != 200 || !strings.Contains(w.Body.String(), `"available":false`) || !strings.Contains(w.Body.String(), `"smtp_recipient_hint":""`) {
					t.Fatal(w.Code, w.Body)
				}
			}
		})
	}
}

func TestNotificationTestFeishuInvalidChannelPreflight(t *testing.T) {
	checkNotificationTestChatInvalidChannel(t, "feishu", `{"webhook_token":"synthetic","signing_secret":""}`)
}

func checkNotificationTestChatInvalidChannel(t *testing.T, expectedProvider, invalidConfig string) {
	t.Helper()
	for _, kind := range []string{"wrong-provider", "invalid-config", "wrong-seal"} {
		t.Run(kind, func(t *testing.T) {
			provider, raw := expectedProvider, invalidConfig
			if kind == "wrong-provider" {
				provider = "wecom"
				raw = `{"webhook_key":"synthetic-key"}`
			}
			a, session := notificationTestProviderFixture(t, filepath.Join(t.TempDir(), "invalid.db"), provider, raw)
			a.cfg.NotificationTests.Provider = expectedProvider
			if kind == "wrong-seal" {
				var err error
				a.box, err = secret.New(bytes.Repeat([]byte{9}, 32))
				if err != nil {
					t.Fatal(err)
				}
			}
			var calls atomic.Int32
			a.notificationTest.sender = func(json.RawMessage) (notifications.Sender, error) {
				calls.Add(1)
				return nil, errors.New("unexpected factory")
			}
			h := a.Handler()
			w := notificationTestRequest(h, "GET", "/api/notification-tests/capability", "", session, "")
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"available":false`) {
				t.Fatal(w.Code, w.Body)
			}
			w = notificationTestRequest(h, "POST", "/api/notification-tests/preview", strings.Replace(notificationPreviewBody, "wecom", expectedProvider, 1), session, notificationTestGoodOrigin)
			if w.Code != 503 || calls.Load() != 0 {
				t.Fatal(w.Code, w.Body, calls.Load())
			}
			w = notificationTestRequest(h, "GET", "/api/notification-tests", "", session, "")
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"records":[]`) {
				t.Fatal(w.Code, w.Body)
			}
		})
	}
}

func TestNotificationTestDingTalkProviderIsolation(t *testing.T) {
	checkNotificationTestChatProvider(t, "dingtalk", `{"access_token":"synthetic-dingtalk-token","signing_secret":"synthetic-signing-secret"}`, "synthetic-dingtalk-token")
}

func TestNotificationTestDingTalkInvalidChannelPreflight(t *testing.T) {
	checkNotificationTestChatInvalidChannel(t, "dingtalk", `{"access_token":"synthetic","signing_secret":""}`)
}

func TestNotificationTestTelegramProviderIsolation(t *testing.T) {
	for _, chatID := range []string{"4503599627370495", "-4503599627370495"} {
		t.Run(chatID, func(t *testing.T) {
			checkNotificationTestChatProvider(t, "telegram", `{"bot_token":"123:synthetic-telegram-token","chat_id":"`+chatID+`"}`, "synthetic-telegram-token")
		})
	}
}

func TestNotificationTestTelegramInvalidChannelPreflight(t *testing.T) {
	for _, chatID := range []string{"0", "4503599627370496", "-4503599627370496", "@synthetic_channel"} {
		t.Run(chatID, func(t *testing.T) {
			checkNotificationTestChatInvalidChannel(t, "telegram", `{"bot_token":"123:synthetic-telegram-token","chat_id":"`+chatID+`"}`)
		})
	}
}

const smtpTestConfig = `{"host":"mail.example.test","port":465,"tls_mode":"implicit","username":"synthetic-user","password":"synthetic-smtp-secret","from":"sender@example.test","to":["recipient@example.test"]}`

func TestNotificationTestSMTPProviderIsolation(t *testing.T) {
	checkNotificationTestChatProvider(t, "smtp", smtpTestConfig, "synthetic-smtp-secret")
}

func TestNotificationTestSMTPInvalidPreflight(t *testing.T) {
	for _, x := range []struct {
		name, raw, host string
		status          int
	}{
		{"foreign host", smtpTestConfig, "different.example.test", 503},
		{"missing allowlist", smtpTestConfig, "", 403},
		{"multiple recipients", strings.Replace(smtpTestConfig, `"recipient@example.test"`, `"recipient@example.test","second@example.test"`, 1), "mail.example.test", 503},
		{"wrong port", strings.Replace(smtpTestConfig, "465", "587", 1), "mail.example.test", 503},
		{"wrong TLS", strings.Replace(smtpTestConfig, "implicit", "starttls", 1), "mail.example.test", 503},
	} {
		t.Run(x.name, func(t *testing.T) {
			a, session := notificationTestProviderFixture(t, filepath.Join(t.TempDir(), "smtp.db"), "smtp", x.raw)
			a.cfg.NotificationTests.SMTPAllowedHost = x.host
			var calls atomic.Int32
			a.notificationTest.sender = func(json.RawMessage) (notifications.Sender, error) {
				calls.Add(1)
				return nil, errors.New("unexpected factory")
			}
			h := a.Handler()
			w := notificationTestRequest(h, "GET", "/api/notification-tests/capability", "", session, "")
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"available":false`) {
				t.Fatal(w.Code, w.Body)
			}
			w = notificationTestRequest(h, "POST", "/api/notification-tests/preview", strings.Replace(notificationPreviewBody, "wecom", "smtp", 1), session, notificationTestGoodOrigin)
			if w.Code != x.status || calls.Load() != 0 {
				t.Fatal(w.Code, w.Body, calls.Load())
			}
			if x.status == 503 {
				w = notificationTestRequest(h, "GET", "/api/notification-tests", "", session, "")
				if w.Code != 200 || !strings.Contains(w.Body.String(), `"records":[]`) {
					t.Fatal(w.Code, w.Body)
				}
			}
		})
	}
}

func TestNotificationTestSMTPRecipientChangeRejectsConfirmation(t *testing.T) {
	a, session := notificationTestProviderFixture(t, filepath.Join(t.TempDir(), "smtp-cas.db"), "smtp", smtpTestConfig)
	h := a.Handler()
	w := notificationTestRequest(h, "POST", "/api/notification-tests/preview", strings.Replace(notificationPreviewBody, "wecom", "smtp", 1), session, notificationTestGoodOrigin)
	var data struct {
		Record store.NotificationTestDelivery
		Token  string `json:"confirmation_token"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil || data.Record.SMTPRecipientHint != "r***@e***" || strings.Contains(w.Body.String(), "recipient@example.test") {
		t.Fatal(w.Code, w.Body)
	}
	body := `{"name":"Changed","expected_revision":1,"config_action":"replace","config":` + strings.Replace(smtpTestConfig, "recipient@example.test", "new@example.test", 1) + `,"ack":"update-notification-draft-v1"}`
	w = notificationTestRequest(h, "PUT", "/api/notification-channels/"+data.Record.ChannelID, body, session, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var calls atomic.Int32
	a.notificationTest.sender = func(json.RawMessage) (notifications.Sender, error) {
		calls.Add(1)
		return nil, errors.New("stale configuration")
	}
	w = notificationTestRequest(h, "POST", "/api/notification-tests/"+data.Record.ID+"/execute", `{"confirmation_token":"`+data.Token+`","ack":"send-smtp-test-v1"}`, session, notificationTestGoodOrigin)
	if w.Code != 503 || calls.Load() != 0 {
		t.Fatal(w.Code, w.Body, calls.Load())
	}
	w = notificationTestRequest(h, "GET", "/api/notification-tests/"+data.Record.ID, "", session, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"smtp_recipient_hint":"r***@e***"`) || strings.Contains(w.Body.String(), "new@example.test") {
		t.Fatal(w.Code, w.Body)
	}
}

const notificationAliyunFixture = `{"access_key_id":"SyntheticID","access_key_secret":"SyntheticSecret","sign_name":"部署测试","template_code":"SMS_demo","phone_numbers":["13800138000"],"template_params":{"app":"OpsHub"}}`

func TestNotificationTestAliyunApprovedTemplate(t *testing.T) {
	for _, state := range []string{notifications.Accepted, notifications.Unknown} {
		t.Run(state, func(t *testing.T) {
			a, session := notificationTestProviderFixture(t, filepath.Join(t.TempDir(), "aliyun.db"), "aliyun_sms", notificationAliyunFixture)
			a.cfg.NotificationTests.SMSApprovedSignName = "部署测试"
			a.cfg.NotificationTests.SMSApprovedTemplateCode = "SMS_demo"
			a.cfg.NotificationTests.SMSApprovedParamsJSON = `{"app":"OpsHub"}`
			var calls atomic.Int32
			a.notificationTest.sender = func(raw json.RawMessage) (notifications.Sender, error) {
				if string(raw) != notificationAliyunFixture {
					t.Fatal("saved config changed")
				}
				return notificationTestFakeSender(func(_ context.Context, m notifications.Message) (notifications.Result, error) {
					calls.Add(1)
					if m.Provider != "aliyun_sms" || len(m.Payload) != 0 {
						t.Fatal("SMS must not override fixed template")
					}
					return notifications.Result{State: state}, nil
				}), nil
			}
			h := a.Handler()
			check := func(w *httptest.ResponseRecorder) {
				t.Helper()
				for _, v := range []string{"SyntheticID", "SyntheticSecret", "13800138000"} {
					if strings.Contains(w.Body.String(), v) {
						t.Fatal("secret projected")
					}
				}
				for _, v := range []string{`"sms_recipient_hint":"138****8000"`, `"sms_sign_name":"部署测试"`, `"sms_template_code":"SMS_demo"`, `OpsHub`} {
					if !strings.Contains(w.Body.String(), v) {
						t.Fatal(w.Code, w.Body)
					}
				}
				if w.Code != 200 {
					t.Fatal(w.Code, w.Body)
				}
			}
			w := notificationTestRequest(h, "GET", "/api/notification-tests/capability", "", session, "")
			check(w)
			if !strings.Contains(w.Body.String(), `"fixed_text":""`) || !strings.Contains(w.Body.String(), `"fixed_subject":""`) {
				t.Fatal(w.Body)
			}
			w = notificationTestRequest(h, "POST", "/api/notification-tests/preview", strings.Replace(notificationPreviewBody, "wecom", "aliyun_sms", 1), session, notificationTestGoodOrigin)
			check(w)
			var data struct {
				Record store.NotificationTestDelivery
				Token  string `json:"confirmation_token"`
			}
			if json.Unmarshal(w.Body.Bytes(), &data) != nil || data.Record.Provider != "aliyun_sms" {
				t.Fatal(w.Body)
			}
			path := "/api/notification-tests/" + data.Record.ID + "/execute"
			if w = notificationTestExecute(h, session, data.Record.ID, data.Token); w.Code != 400 || calls.Load() != 0 {
				t.Fatal(w.Code, w.Body)
			}
			for range 2 {
				w = notificationTestRequest(h, "POST", path, `{"confirmation_token":"`+data.Token+`","ack":"send-aliyun_sms-test-v1"}`, session, notificationTestGoodOrigin)
				check(w)
				if !strings.Contains(w.Body.String(), `"status":"`+state+`"`) || calls.Load() != 1 {
					t.Fatal(w.Body, calls.Load())
				}
			}
			assertNotificationTestAttemptReads(t, h, session, data.Record.ID, "aliyun_sms", "local_claim_recorded", state, data.Token, "SyntheticID", "SyntheticSecret", "13800138000")
			if calls.Load() != 1 {
				t.Fatal("read path must not dispatch")
			}
		})
	}
}

func TestNotificationTestAliyunRejectedPreflight(t *testing.T) {
	for _, x := range []struct{ name, provider, raw string }{
		{"multi", "aliyun_sms", strings.Replace(notificationAliyunFixture, `"13800138000"`, `"13800138000","13900139000"`, 1)},
		{"sign", "aliyun_sms", strings.Replace(notificationAliyunFixture, "部署测试", "未授权签名", 1)},
		{"template", "aliyun_sms", strings.Replace(notificationAliyunFixture, "SMS_demo", "SMS_other", 1)},
		{"params", "aliyun_sms", strings.Replace(notificationAliyunFixture, `"OpsHub"`, `"test"`, 1)},
		{"secret params", "aliyun_sms", strings.Replace(notificationAliyunFixture, `"OpsHub"`, `"SyntheticPrivateCustomer"`, 1)},
		{"provider mismatch", "wecom", `{"webhook_key":"synthetic"}`},
	} {
		t.Run(x.name, func(t *testing.T) {
			a, session := notificationTestProviderFixture(t, filepath.Join(t.TempDir(), "invalid-aliyun.db"), x.provider, x.raw)
			a.cfg.NotificationTests.Provider = "aliyun_sms"
			a.cfg.NotificationTests.SMSApprovedSignName = "部署测试"
			a.cfg.NotificationTests.SMSApprovedTemplateCode = "SMS_demo"
			a.cfg.NotificationTests.SMSApprovedParamsJSON = `{"app":"OpsHub"}`
			a.notificationTest.sender = func(json.RawMessage) (notifications.Sender, error) {
				t.Fatal("unexpected dispatch")
				return nil, errors.New("unreachable")
			}
			h := a.Handler()
			w := notificationTestRequest(h, "GET", "/api/notification-tests/capability", "", session, "")
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"available":false`) || !strings.Contains(w.Body.String(), `"sms_params_json":""`) || strings.Contains(w.Body.String(), "SyntheticPrivateCustomer") {
				t.Fatal(w.Code, w.Body)
			}
			w = notificationTestRequest(h, "POST", "/api/notification-tests/preview", strings.Replace(notificationPreviewBody, "wecom", "aliyun_sms", 1), session, notificationTestGoodOrigin)
			if w.Code != 503 {
				t.Fatal(w.Code, w.Body)
			}
			w = notificationTestRequest(h, "GET", "/api/notification-tests", "", session, "")
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"records":[]`) {
				t.Fatal(w.Code, w.Body)
			}
		})
	}
}

const notificationTencentFixture = `{"secret_id":"FakeTencentID","secret_key":"FakeTencentSecret","sdk_app_id":"1400001234","sign_name":"部署测试","template_id":"12345","region":"ap-guangzhou","phone_numbers":["13800138000"],"template_params":["OpsHub","test"]}`

func TestNotificationTestTencentApprovedTemplate(t *testing.T) {
	for _, state := range []string{notifications.Accepted, notifications.Unknown} {
		t.Run(state, func(t *testing.T) {
			a, session := notificationTestProviderFixture(t, filepath.Join(t.TempDir(), "tencent.db"), "tencent_sms", notificationTencentFixture)
			a.cfg.NotificationTests.SMSApprovedSignName = "部署测试"
			a.cfg.NotificationTests.SMSApprovedTemplateCode = "12345"
			a.cfg.NotificationTests.SMSApprovedParamsJSON = `["OpsHub","test"]`
			a.cfg.NotificationTests.SMSApprovedSDKAppID = "1400001234"
			a.cfg.NotificationTests.SMSApprovedRegion = "ap-guangzhou"
			var calls atomic.Int32
			a.notificationTest.sender = func(raw json.RawMessage) (notifications.Sender, error) {
				if string(raw) != notificationTencentFixture {
					t.Fatal("saved config changed")
				}
				return notificationTestFakeSender(func(_ context.Context, m notifications.Message) (notifications.Result, error) {
					calls.Add(1)
					if m.Provider != "tencent_sms" || len(m.Payload) != 0 {
						t.Fatal("SMS must not override fixed template")
					}
					return notifications.Result{State: state}, nil
				}), nil
			}
			h := a.Handler()
			check := func(w *httptest.ResponseRecorder) {
				t.Helper()
				for _, v := range []string{"FakeTencentID", "FakeTencentSecret", "secret_id", "secret_key", "13800138000"} {
					if strings.Contains(w.Body.String(), v) {
						t.Fatal("secret projected")
					}
				}
				for _, v := range []string{`"sms_recipient_hint":"138****8000"`, `"sms_sign_name":"部署测试"`, `"sms_template_code":"12345"`, `OpsHub`, `"sms_sdk_app_id":"1400001234"`, `"sms_region":"ap-guangzhou"`} {
					if !strings.Contains(w.Body.String(), v) {
						t.Fatal(w.Code, w.Body)
					}
				}
				if w.Code != 200 {
					t.Fatal(w.Code, w.Body)
				}
			}
			w := notificationTestRequest(h, "GET", "/api/notification-tests/capability", "", session, "")
			check(w)
			if !strings.Contains(w.Body.String(), `"fixed_text":""`) || !strings.Contains(w.Body.String(), `"fixed_subject":""`) {
				t.Fatal(w.Body)
			}
			w = notificationTestRequest(h, "POST", "/api/notification-tests/preview", strings.Replace(notificationPreviewBody, "wecom", "tencent_sms", 1), session, notificationTestGoodOrigin)
			check(w)
			var data struct {
				Record store.NotificationTestDelivery
				Token  string `json:"confirmation_token"`
			}
			if json.Unmarshal(w.Body.Bytes(), &data) != nil || data.Record.Provider != "tencent_sms" {
				t.Fatal(w.Body)
			}
			path := "/api/notification-tests/" + data.Record.ID + "/execute"
			if w = notificationTestExecute(h, session, data.Record.ID, data.Token); w.Code != 400 || calls.Load() != 0 {
				t.Fatal(w.Code, w.Body)
			}
			for range 2 {
				w = notificationTestRequest(h, "POST", path, `{"confirmation_token":"`+data.Token+`","ack":"send-tencent_sms-test-v1"}`, session, notificationTestGoodOrigin)
				check(w)
				if !strings.Contains(w.Body.String(), `"status":"`+state+`"`) || calls.Load() != 1 {
					t.Fatal(w.Body, calls.Load())
				}
			}
			assertNotificationTestAttemptReads(t, h, session, data.Record.ID, "tencent_sms", "local_claim_recorded", state, data.Token, "FakeTencentID", "FakeTencentSecret", "13800138000")
			if calls.Load() != 1 {
				t.Fatal("read path must not dispatch")
			}
		})
	}
}

func TestNotificationTestTencentRejectedPreflight(t *testing.T) {
	for _, x := range []struct{ name, old, replacement string }{
		{"region", "ap-guangzhou", "ap-nanjing"},
		{"sdk app", "1400001234", "1400001235"},
		{"array order", `["OpsHub","test"]`, `["test","OpsHub"]`},
		{"parameter object", `["OpsHub","test"]`, `{"a":"test"}`},
		{"private parameter", `"test"`, `"SyntheticPrivateCustomer"`},
		{"multiple recipients", `"13800138000"`, `"13800138000","13900139000"`},
	} {
		t.Run(x.name, func(t *testing.T) {
			a, session := notificationTestProviderFixture(t, filepath.Join(t.TempDir(), "tencent.db"), "tencent_sms", strings.Replace(notificationTencentFixture, x.old, x.replacement, 1))
			p := &a.cfg.NotificationTests
			p.SMSApprovedSignName = "部署测试"
			p.SMSApprovedTemplateCode = "12345"
			p.SMSApprovedParamsJSON = `["OpsHub","test"]`
			p.SMSApprovedSDKAppID = "1400001234"
			p.SMSApprovedRegion = "ap-guangzhou"
			a.notificationTest.sender = func(json.RawMessage) (notifications.Sender, error) {
				t.Fatal("unexpected dispatch")
				return nil, errors.New("unreachable")
			}
			h := a.Handler()
			w := notificationTestRequest(h, "GET", "/api/notification-tests/capability", "", session, "")
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"available":false`) || !strings.Contains(w.Body.String(), `"sms_sdk_app_id":""`) || !strings.Contains(w.Body.String(), `"sms_region":""`) || strings.Contains(w.Body.String(), "SyntheticPrivateCustomer") {
				t.Fatal(w.Code, w.Body)
			}
			w = notificationTestRequest(h, "POST", "/api/notification-tests/preview", strings.Replace(notificationPreviewBody, "wecom", "tencent_sms", 1), session, notificationTestGoodOrigin)
			if w.Code != 503 {
				t.Fatal(w.Code, w.Body)
			}
			w = notificationTestRequest(h, "GET", "/api/notification-tests", "", session, "")
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"records":[]`) {
				t.Fatal(w.Code, w.Body)
			}
		})
	}
}
