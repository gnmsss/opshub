package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	alertingdomain "opshub/internal/modules/alerting/domain"
	"opshub/internal/platform/eventbus"
	"opshub/internal/server/notifications"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func wave2dTestFixture(t *testing.T, sender *notifications.DirectSender, bus *eventbus.Bus) (*API, http.Handler, string) {
	t.Helper()
	a, u := auditFixture(t)
	a.box, _ = secret.New(bytes.Repeat([]byte{7}, 32))
	a.store.SetSecretBox(a.box)
	a.cfg.DirectNotificationSender = sender
	a.cfg.EventBus = bus
	token, err := a.store.CreateSession(t.Context(), u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return a, a.Handler(), token
}

func wave2dReq(t *testing.T, h http.Handler, token, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, path, reader)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func startWave2DMockSMTP(t *testing.T) (string, *tls.Config) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mail.example.test"},
		DNSNames:     []string{"mail.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	pool := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(der)
	pool.AddCert(parsed)
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: "mail.example.test"}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("220 mock-smtp ready\r\n"))
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					u := strings.ToUpper(strings.TrimRight(line, "\r\n"))
					switch {
					case strings.HasPrefix(u, "EHLO "):
						_, _ = conn.Write([]byte("250-mock\r\n250 AUTH PLAIN\r\n"))
					case strings.HasPrefix(u, "AUTH PLAIN "):
						_, _ = conn.Write([]byte("235 OK\r\n"))
					case u == "DATA":
						_, _ = conn.Write([]byte("354 Go\r\n"))
						for {
							dl, err := r.ReadString('\n')
							if err != nil || dl == ".\r\n" {
								break
							}
						}
						_, _ = conn.Write([]byte("250 Queued\r\n"))
						return
					default:
						_, _ = conn.Write([]byte("250 OK\r\n"))
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), clientTLS
}

func TestWave2DAlertRulesEventsAndDashboardOverview(t *testing.T) {
	bus := eventbus.New(32, 2, nil)
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = bus.Shutdown(sctx)
	}()

	a, h, token := wave2dTestFixture(t, notifications.NewDirectSender(), bus)

	// 1. GET /api/alerts/rules returns all 8 seeded built-in rules.
	w := wave2dReq(t, h, token, "GET", "/api/alerts/rules", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/alerts/rules: %d %s", w.Code, w.Body.String())
	}
	var listResp struct {
		Rules []alertingdomain.AlertRule `json:"rules"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Rules) != 8 {
		t.Fatalf("expected 8 built-in rules, got %d", len(listResp.Rules))
	}

	// 2. Built-in rule cannot be deleted (409), can be toggled & patched.
	w = wave2dReq(t, h, token, "DELETE", "/api/alerts/rules/builtin_cpu_high", nil)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting builtin rule, got %d %s", w.Code, w.Body.String())
	}
	w = wave2dReq(t, h, token, "POST", "/api/alerts/rules/builtin_cpu_high/toggle", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("toggle builtin rule: %d %s", w.Code, w.Body.String())
	}

	// 3. Create, update, and delete custom rule.
	w = wave2dReq(t, h, token, "POST", "/api/alerts/rules", map[string]any{
		"name":               "API Custom Memory Rule",
		"metric_type":        "memory",
		"operator":           "gte",
		"threshold":          90,
		"duration_seconds":   60,
		"silence_seconds":    300,
		"severity":           "warning",
		"notify_on_recovery": true,
		"enabled":            true,
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("POST /api/alerts/rules: %d %s", w.Code, w.Body.String())
	}
	var created struct {
		Rule alertingdomain.AlertRule `json:"rule"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	w = wave2dReq(t, h, token, "PATCH", "/api/alerts/rules/"+created.Rule.ID, map[string]any{
		"threshold": 92.5,
	})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "92.5") {
		t.Fatalf("PATCH /api/alerts/rules/{id}: %d %s", w.Code, w.Body.String())
	}
	w = wave2dReq(t, h, token, "DELETE", "/api/alerts/rules/"+created.Rule.ID, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE /api/alerts/rules/{id}: %d %s", w.Code, w.Body.String())
	}

	// 4. Fire 1 critical (backup.failed) and 1 warning (container.exited) alert via eventbus!
	a.ensureWave2D()
	bus.Publish(t.Context(), alertingdomain.BackupFailedEvent{
		OrgID:      "default",
		ServerID:   "srv-1",
		ServerName: "prod-db-01",
		JobID:      "job-1",
		Label:      "PG Backup",
		Error:      "disk full",
		At:         time.Now().UTC(),
	})
	bus.Publish(t.Context(), alertingdomain.ContainerExitedEvent{
		OrgID:         "default",
		ServerID:      "srv-2",
		ServerName:    "prod-app-01",
		ContainerID:   "c-99",
		ContainerName: "redis",
		ExitCode:      137,
		At:            time.Now().UTC(),
	})

	var eventsResp struct {
		Events  []alertingdomain.AlertEvent      `json:"events"`
		Summary alertingdomain.ActiveAlertCounts `json:"summary"`
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		w = wave2dReq(t, h, token, "GET", "/api/alerts/events?state=firing", nil)
		if w.Code == http.StatusOK && json.Unmarshal(w.Body.Bytes(), &eventsResp) == nil && len(eventsResp.Events) == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(eventsResp.Events) != 2 || eventsResp.Summary.ActiveTotal != 2 || eventsResp.Summary.Critical != 1 || eventsResp.Summary.Warning != 1 {
		t.Fatalf("expected 2 firing alerts (1 critical, 1 warning), got %+v", eventsResp)
	}

	// Filter query checks: severity & server_id & q & limit.
	w = wave2dReq(t, h, token, "GET", "/api/alerts/events?state=firing&severity=critical&server_id=srv-1&q=PG&limit=5", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("filtered GET /api/alerts/events: %d %s", w.Code, w.Body.String())
	}
	var filtered struct {
		Events []alertingdomain.AlertEvent `json:"events"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &filtered)
	if len(filtered.Events) != 1 || filtered.Events[0].ServerID != "srv-1" {
		t.Fatalf("unexpected filtered events: %+v", filtered.Events)
	}

	// 5. Verify live active alert counts are wired into GET /api/dashboard/overview!
	w = wave2dReq(t, h, token, "GET", "/api/dashboard/overview", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/dashboard/overview: %d %s", w.Code, w.Body.String())
	}
	var dash struct {
		Alerts struct {
			ActiveTotal int `json:"active_total"`
			Critical    int `json:"critical"`
			Warning     int `json:"warning"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &dash); err != nil {
		t.Fatal(err)
	}
	if dash.Alerts.ActiveTotal != 2 || dash.Alerts.Critical != 1 || dash.Alerts.Warning != 1 {
		t.Fatalf("expected dashboard overview alerts={2,1,1}, got %+v", dash.Alerts)
	}

	// 6. Ack the critical event and verify dashboard overview updates immediately!
	w = wave2dReq(t, h, token, "POST", "/api/alerts/events/"+filtered.Events[0].ID+"/ack", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/alerts/events/{id}/ack: %d %s", w.Code, w.Body.String())
	}
	w = wave2dReq(t, h, token, "GET", "/api/dashboard/overview", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/dashboard/overview after ack: %d %s", w.Code, w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &dash)
	if dash.Alerts.ActiveTotal != 1 || dash.Alerts.Critical != 0 || dash.Alerts.Warning != 1 {
		t.Fatalf("expected dashboard overview alerts={1,0,1} after ack, got %+v", dash.Alerts)
	}
}

func TestWave2DNotificationChannelOneClickTestUnlockedByDefault(t *testing.T) {
	// Zero CLI flags configured (a.cfg.NotificationTests.Enabled == false!).
	// Mock HTTPS server answering WeCom/Feishu/DingTalk/Telegram/Aliyun/Tencent + a redirect server.
	mockProviderSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/cgi-bin/webhook/send"), strings.HasPrefix(r.URL.Path, "/robot/send"):
			_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
		case strings.HasPrefix(r.URL.Path, "/open-apis/bot/v2/hook/"):
			_, _ = w.Write([]byte(`{"code":0,"msg":"success","data":{}}`))
		case strings.HasPrefix(r.URL.Path, "/bot"):
			var body struct {
				Chat string `json:"chat_id"`
				Text string `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			resp, _ := json.Marshal(map[string]any{
				"ok": true,
				"result": map[string]any{
					"message_id": 1,
					"date":       1700000000,
					"text":       body.Text,
					"chat":       map[string]any{"id": -12345, "type": "supergroup"},
				},
			})
			_, _ = w.Write(resp)
		case r.Header.Get("X-TC-Action") == "SendSms":
			_, _ = w.Write([]byte(`{"Response":{"RequestId":"req-tc-1","SendStatusSet":[{"Code":"Ok"}]}}`))
		default:
			_, _ = w.Write([]byte(`{"Code":"OK","Message":"OK","RequestId":"req-ali-1","BizId":"123456^0"}`))
		}
	}))
	defer mockProviderSrv.Close()

	smtpAddr, smtpTLS := startWave2DMockSMTP(t)

	sender := notifications.NewDirectSender()
	sender.HTTPClient = mockProviderSrv.Client()
	sender.EndpointOverrides = map[string]string{
		"wecom":       mockProviderSrv.URL,
		"feishu":      mockProviderSrv.URL,
		"dingtalk":    mockProviderSrv.URL,
		"telegram":    mockProviderSrv.URL,
		"aliyun_sms":  mockProviderSrv.URL,
		"tencent_sms": mockProviderSrv.URL,
	}
	sender.SMTPDial = func(ctx context.Context, host string, port int, tlsMode string) (net.Conn, error) {
		return tls.Dial("tcp", smtpAddr, smtpTLS)
	}

	_, h, token := wave2dTestFixture(t, sender, nil)

	// Create and 1-click test all 7 channel types with zero CLI flags!
	fixtures := notificationFixtures()
	fixtures["aliyun_sms"].(map[string]any)["access_key_id"] = "akid123456"
	fixtures["tencent_sms"].(map[string]any)["secret_id"] = "tcid123456"
	channelIDs := map[string]string{}
	for provider, cfg := range fixtures {
		createW := wave2dReq(t, h, token, "POST", "/api/notification-channels", map[string]any{
			"name":           "ch-" + provider,
			"provider":       provider,
			"schema_version": 1,
			"config":         cfg,
			"ack":            "save-notification-draft-v1",
		})
		if createW.Code != http.StatusOK {
			t.Fatalf("create %s channel: %d %s", provider, createW.Code, createW.Body.String())
		}
		var created struct {
			Channel struct {
				ID string `json:"id"`
			} `json:"channel"`
		}
		_ = json.Unmarshal(createW.Body.Bytes(), &created)
		channelIDs[provider] = created.Channel.ID

		var testBody any
		if provider == "smtp" {
			testBody = map[string]any{"recipient": "test-override@example.test"}
		} else if provider == "aliyun_sms" || provider == "tencent_sms" {
			testBody = map[string]any{"recipient": "13900139000"}
		}
		testW := wave2dReq(t, h, token, "POST", "/api/notifications/channels/"+created.Channel.ID+"/test", testBody)
		if testW.Code != http.StatusOK {
			t.Fatalf("POST /api/notifications/channels/%s/test (%s): %d %s", created.Channel.ID, provider, testW.Code, testW.Body.String())
		}
		if !strings.Contains(testW.Body.String(), `"last_test_status":"ok"`) {
			t.Fatalf("expected last_test_status=ok for %s, got %s", provider, testW.Body.String())
		}
	}

	// Verify channel list persists and returns last_test_at & last_test_status!
	listW := wave2dReq(t, h, token, "GET", "/api/notifications/channels", nil)
	if listW.Code != http.StatusOK {
		t.Fatalf("GET /api/notifications/channels: %d %s", listW.Code, listW.Body.String())
	}
	var listResp struct {
		Channels []store.NotificationChannel `json:"channels"`
	}
	if err := json.Unmarshal(listW.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Channels) != 7 {
		t.Fatalf("expected 7 channels, got %d", len(listResp.Channels))
	}
	for _, ch := range listResp.Channels {
		if ch.LastTestStatus != "ok" || ch.LastTestAt == 0 || ch.LastTestError != "" {
			t.Fatalf("expected persisted ok test status on channel %s (%s), got %+v", ch.ID, ch.Provider, ch)
		}
	}

	// Verify invalid recipient override returns 422 VALIDATION_ERROR.
	badRecip := wave2dReq(t, h, token, "POST", "/api/notifications/channels/"+channelIDs["smtp"]+"/test", map[string]any{
		"recipient": "not-an-email",
	})
	if badRecip.Code != http.StatusUnprocessableEntity || !strings.Contains(badRecip.Body.String(), "VALIDATION_ERROR") {
		t.Fatalf("expected 422 VALIDATION_ERROR for bad recipient, got %d %s", badRecip.Code, badRecip.Body.String())
	}

	// Verify HTTP redirect is rejected with 502 REDIRECT_REJECTED and persisted as last_test_status="failed".
	redirectTargetHit := false
	redirectTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()
	redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL+"/evil", http.StatusFound)
	}))
	defer redirectSrv.Close()

	sender.HTTPClient = redirectSrv.Client()
	sender.EndpointOverrides["wecom"] = redirectSrv.URL

	redirW := wave2dReq(t, h, token, "POST", "/api/notifications/channels/"+channelIDs["wecom"]+"/test", nil)
	if redirW.Code != http.StatusBadGateway || !strings.Contains(redirW.Body.String(), "REDIRECT_REJECTED") {
		t.Fatalf("expected 502 REDIRECT_REJECTED, got %d %s", redirW.Code, redirW.Body.String())
	}
	if redirectTargetHit {
		t.Fatal("redirect target was contacted through API test endpoint")
	}
	if strings.Contains(redirW.Body.String(), "synthetic-key") {
		t.Fatal("webhook secret leaked in redirect failure response")
	}
	// Verify persisted failed status in channel detail.
	getW := wave2dReq(t, h, token, "GET", "/api/notification-channels/"+channelIDs["wecom"], nil)
	if getW.Code != http.StatusOK || !strings.Contains(getW.Body.String(), `"last_test_status":"failed"`) {
		t.Fatalf("expected persisted failed test status, got %d %s", getW.Code, getW.Body.String())
	}
}

func TestWave2DUnifiedSystemSettingsAndDynamicBootstrapSync(t *testing.T) {
	_, h, token := wave2dTestFixture(t, nil, nil)

	// 1. Default GET /api/system/settings.
	w := wave2dReq(t, h, token, "GET", "/api/system/settings", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/system/settings: %d %s", w.Code, w.Body.String())
	}
	var got store.GeneralSettings
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.PanelName != "OpsHub" || got.DefaultTheme != "dark" || got.MetricsRetentionDays != 30 {
		t.Fatalf("unexpected default settings: %+v", got)
	}

	// 2. Validation checks: invalid timezone, invalid theme, out-of-range retention days -> 422 VALIDATION_ERROR.
	invalidPayloads := []map[string]any{
		{"panel_name": "OpsHub", "timezone": "Mars/Olympus", "language": "zh-CN", "default_theme": "dark", "metrics_retention_days": 30, "audit_retention_days": 90},
		{"panel_name": "OpsHub", "timezone": "Local", "language": "zh-CN", "default_theme": "dark", "metrics_retention_days": 30, "audit_retention_days": 90},
		{"panel_name": "OpsHub", "timezone": "Asia/Shanghai", "language": "zh-CN", "default_theme": "neon", "metrics_retention_days": 30, "audit_retention_days": 90},
		{"panel_name": "OpsHub", "timezone": "Asia/Shanghai", "language": "zh-CN", "default_theme": "dark", "metrics_retention_days": 0, "audit_retention_days": 90},
		{"panel_name": "OpsHub", "timezone": "Asia/Shanghai", "language": "zh-CN", "default_theme": "dark", "metrics_retention_days": 30, "audit_retention_days": 3651},
		{"panel_name": "", "timezone": "Asia/Shanghai", "language": "zh-CN", "default_theme": "dark", "metrics_retention_days": 30, "audit_retention_days": 90},
	}
	for i, bad := range invalidPayloads {
		bw := wave2dReq(t, h, token, "PUT", "/api/system/settings", bad)
		if bw.Code != http.StatusUnprocessableEntity || !strings.Contains(bw.Body.String(), "VALIDATION_ERROR") {
			t.Fatalf("case %d: expected 422 VALIDATION_ERROR, got %d %s", i, bw.Code, bw.Body.String())
		}
	}

	// 3. Valid PUT /api/system/settings round-trip.
	update := map[string]any{
		"panel_name":             "Acme Ops Control",
		"timezone":               "Asia/Shanghai",
		"language":               "en-US",
		"default_theme":          "light",
		"metrics_retention_days": 90,
		"audit_retention_days":   365,
		"check_updates_enabled":  false,
	}
	putW := wave2dReq(t, h, token, "PUT", "/api/system/settings", update)
	if putW.Code != http.StatusOK {
		t.Fatalf("PUT /api/system/settings: %d %s", putW.Code, putW.Body.String())
	}
	var saved store.GeneralSettings
	if err := json.Unmarshal(putW.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.PanelName != "Acme Ops Control" || saved.Timezone != "Asia/Shanghai" || saved.Language != "en-US" ||
		saved.DefaultTheme != "light" || saved.MetricsRetentionDays != 90 || saved.AuditRetentionDays != 365 || saved.CheckUpdatesEnabled {
		t.Fatalf("unexpected saved settings: %+v", saved)
	}

	// Round-trip GET confirms persistence.
	getW := wave2dReq(t, h, token, "GET", "/api/system/settings", nil)
	if getW.Code != http.StatusOK || !strings.Contains(getW.Body.String(), `"panel_name":"Acme Ops Control"`) {
		t.Fatalf("GET /api/system/settings after PUT: %d %s", getW.Code, getW.Body.String())
	}

	// 4. Verify live sync into GET /api/public/bootstrap and GET /api/system/capabilities!
	bootW := wave2dReq(t, h, "", "GET", "/api/public/bootstrap", nil)
	if bootW.Code != http.StatusOK {
		t.Fatalf("GET /api/public/bootstrap: %d %s", bootW.Code, bootW.Body.String())
	}
	var boot struct {
		BrandName    string `json:"brand_name"`
		DefaultTheme string `json:"default_theme"`
	}
	if err := json.Unmarshal(bootW.Body.Bytes(), &boot); err != nil {
		t.Fatal(err)
	}
	if boot.BrandName != "Acme Ops Control" || boot.DefaultTheme != "light" {
		t.Fatalf("bootstrap did not sync system settings: %+v", boot)
	}

	capW := wave2dReq(t, h, token, "GET", "/api/system/capabilities", nil)
	if capW.Code != http.StatusOK {
		t.Fatalf("GET /api/system/capabilities: %d %s", capW.Code, capW.Body.String())
	}
	var caps struct {
		UI struct {
			BrandName    string `json:"brand_name"`
			DefaultTheme string `json:"default_theme"`
		} `json:"ui"`
	}
	if err := json.Unmarshal(capW.Body.Bytes(), &caps); err != nil {
		t.Fatal(err)
	}
	if caps.UI.BrandName != "Acme Ops Control" || caps.UI.DefaultTheme != "light" {
		t.Fatalf("capabilities ui did not sync system settings: %+v", caps.UI)
	}
}
