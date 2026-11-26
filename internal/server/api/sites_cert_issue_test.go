package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"opshub/internal/server/web"
)

func TestSiteCertificateIssueTerminalEvidence(t *testing.T) {
	const target = "fixture-site-server"
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "apply and inventory save confirmed"},
		{name: "pipeline reports failure", err: errors.New("synthetic reload error")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			finishSiteCertificateIssue(newNDJSON(w), target, tc.err)
			if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected stream header: code=%d", w.Code)
			}
			decode := json.NewDecoder(w.Body)
			type issueEvent struct {
				Type   string `json:"type"`
				Server string `json:"server_id"`
				Data   string `json:"data"`
				OK     *bool  `json:"ok"`
			}
			var event issueEvent
			if tc.err == nil {
				if err := decode.Decode(&event); err != nil || event.Type != "log" || event.Server != target {
					t.Fatalf("missing scoped confirmation log: %v", err)
				}
				for _, phrase := range []string{"证书登记保存操作未返回错误", "配置检查和重载命令均已返回成功", "未核验网站 HTTPS 或实际提供的证书"} {
					if !strings.Contains(event.Data, phrase) {
						t.Errorf("confirmation lacks evidence boundary %q", phrase)
					}
				}
				if strings.Contains(event.Data, "HTTPS 已启用") {
					t.Error("reload does not prove HTTPS is live")
				}
			}
			event = issueEvent{}
			if err := decode.Decode(&event); err != nil || event.Type != "done" || event.Server != target || event.OK == nil || *event.OK != (tc.err == nil) {
				t.Fatalf("invalid completion event: type=%q, error=%v", event.Type, err)
			}
			event = issueEvent{}
			if err := decode.Decode(&event); err != nil || event.Type != "end" {
				t.Fatalf("missing stream end: type=%q, error=%v", event.Type, err)
			}
			if err := decode.Decode(&event); err != io.EOF {
				t.Fatalf("expected EOF after end, got %v", err)
			}
		})
	}
}

func TestSiteCertificateIssueLocalObservationNeverClaimsPublicVerification(t *testing.T) {
	for state, phrase := range map[web.TLSObservation]string{
		web.TLSExpectedLeafObserved: "本机回环 TLS 握手观测到预期证书",
		web.TLSObservationUnknown:   "本机回环未确认实际提供的证书",
	} {
		w := httptest.NewRecorder()
		finishSiteCertificateIssue(newNDJSON(w), "synthetic", nil, state)
		if !strings.Contains(w.Body.String(), phrase) || !strings.Contains(w.Body.String(), "未核验公网访问") {
			t.Fatal("scope or unknown status not shown")
		}
	}
}
