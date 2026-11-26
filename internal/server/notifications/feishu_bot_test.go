package notifications

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const feishuTestConfig = `{"webhook_token":"synthetic-token","signing_secret":"SyntheticSecret"}`

func feishuFixture(t *testing.T) *feishuBot {
	t.Helper()
	raw := []byte(feishuTestConfig)
	s, e := NewFeishuBot(raw)
	if e != nil {
		t.Fatal(e)
	}
	clear(raw)
	a := s.(*feishuBot)
	a.now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	return a
}
func feishuPayload(s string) []byte { b, _ := json.Marshal(map[string]string{"text": s}); return b }
func TestFeishuSignedFrozenRequest(t *testing.T) {
	a := feishuFixture(t)
	calls := 0
	a.client.Transport = aliyunFakeRT(func(r *http.Request) (*http.Response, error) {
		calls++
		b, e := io.ReadAll(r.Body)
		if e != nil {
			t.Fatal(e)
		}
		if r.Method != "POST" || r.URL.String() != "https://open.feishu.cn/open-apis/bot/v2/hook/synthetic-token" || r.GetBody != nil || r.Header.Get("Content-Type") != "application/json" {
			t.Fatal("request policy")
		}
		// Literal independently computed using Python stdlib HMAC-SHA256 with an empty message.
		want := `{"msg_type":"text","content":{"text":"中文\nquote\" slash\\ \u0026"},"timestamp":"1767323045","sign":"Gam2oxUZ7JRTD8I3e1sXjyxwf4TPMtYT2jqTfSvkH5g="}`
		if string(b) != want {
			t.Fatal("body/signature")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"code":0,"msg":"success","data":{}}`))}, nil
	})
	r, e := a.Send(context.Background(), Message{Provider: "feishu", Payload: feishuPayload("中文\nquote\" slash\\ &")})
	if r.State != Accepted || e != nil || calls != 1 {
		t.Fatal(r, e, calls)
	}
}
func TestFeishuTextPreflight(t *testing.T) {
	for _, s := range []string{strings.Repeat("a", 2048), strings.Repeat("中", 682) + "ab", "hello\nworld"} {
		if _, ok := feishuText(feishuPayload(s)); !ok {
			t.Fatal("valid boundary")
		}
	}
	invalid := [][]byte{feishuPayload(strings.Repeat("中", 683)), feishuPayload("<at user_id=\"all\">x</at>"), feishuPayload("<"), feishuPayload(">"), feishuPayload("a\t"), feishuPayload("a\r"), feishuPayload("a\x00"), feishuPayload("a\x7f"), feishuPayload("a\u0085"), feishuPayload("�"), feishuPayload(" \n"), feishuPayload(""), []byte(`{"text":"\ud800"}`), []byte(`{"text":"\udc00"}`), []byte(`{"text":"x","text":"y"}`), []byte(`{"text":null}`), []byte(`{"Text":"x"}`), []byte(`{"text":"x","mentions":[]}`), []byte(`{"text":"x","msg_type":"image"}`), []byte(`{"text":"x","timestamp":"1"}`), []byte(`{"text":"x","sign":"override"}`), []byte(`{"text":"x","webhook_token":"other"}`), []byte(`{"text":"x"}{}`), []byte("{\"text\":\"\xff\"}"), []byte(strings.Repeat(" ", 16385))}
	a := feishuFixture(t)
	calls := 0
	a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("unexpected") })
	for _, b := range invalid {
		r, e := a.Send(context.Background(), Message{Provider: "feishu", Payload: b})
		if r.State != NotAttempted || e != ErrAttempt || calls != 0 {
			t.Fatal("invalid reached transport")
		}
	}
	r, e := a.Send(context.Background(), Message{Provider: "wecom", Payload: feishuPayload("hi")})
	if r.State != NotAttempted || e != ErrAttempt || calls != 0 {
		t.Fatal("provider override")
	}
}
func TestFeishuEscapedTextStaysWithinFinalSignedLimit(t *testing.T) {
	a := feishuFixture(t)
	text := strings.Repeat("&", 2048)
	calls := 0
	a.client.Transport = aliyunFakeRT(func(r *http.Request) (*http.Response, error) {
		calls++
		b, err := io.ReadAll(r.Body)
		if err != nil || len(b) <= len(text) || len(b) > 20_000 || !strings.Contains(string(b), `"sign":"`) || strings.Count(string(b), `\u0026`) != len(text) {
			t.Fatal("provider bound must include final JSON escape and signature bytes")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"code":0,"msg":"success","data":{}}`))}, nil
	})
	if got, err := a.Send(t.Context(), Message{Provider: "feishu", Payload: feishuPayload(text)}); err != nil || got.State != Accepted || calls != 1 {
		t.Fatal(got, err, calls)
	}
}

func TestFeishuReceipts(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		want       string
	}{
		{"minimal", `{"code":0,"msg":"success","data":{}}`, 200, Accepted}, {"optional", `{"code":0,"msg":"success","data":{},"StatusCode":0,"StatusMessage":"success"}`, 200, Accepted},
		{"signature refusal", `{"code":19021,"msg":"sign match fail or timestamp is not within one hour from current time"}`, 200, Rejected},
		{"IP refusal", `{"code":19022,"msg":"Ip Not Allowed"}`, 200, Rejected},
		{"keyword refusal", `{"code":19024,"msg":"Key Words Not Found"}`, 200, Rejected},
		{"invalid body refusal", `{"code":9499,"msg":"Bad Request","data":{}}`, 200, Rejected},
		{"contradictory known code", `{"code":19021,"msg":"sent"}`, 200, Unknown},
		{"unusable msg", `{"code":19021,"msg":"\ud800"}`, 200, Unknown},
		{"unknown business code", `{"code":99888,"msg":"unexpected"}`, 200, Unknown},
		{"refusal conflicts with legacy success", `{"code":19021,"msg":"sign match fail or timestamp is not within one hour from current time","StatusCode":0}`, 200, Unknown},
		{"refusal under gateway failure", `{"code":19021,"msg":"sign match fail or timestamp is not within one hour from current time"}`, 502, Unknown},
		{"missing", `{"msg":"success","data":{}}`, 200, Unknown}, {"nonzero", `{"code":9499,"msg":"success","data":{}}`, 200, Unknown}, {"extra", `{"code":0,"msg":"success","data":{},"extra":1}`, 200, Unknown}, {"duplicate", `{"code":0,"code":0,"msg":"success","data":{}}`, 200, Unknown}, {"null", `{"code":null,"msg":"success","data":{}}`, 200, Unknown}, {"string", `{"code":"0","msg":"success","data":{}}`, 200, Unknown}, {"float", `{"code":0.0,"msg":"success","data":{}}`, 200, Unknown}, {"case", `{"code":0,"msg":"Success","data":{}}`, 200, Unknown}, {"dataarray", `{"code":0,"msg":"success","data":[]}`, 200, Unknown}, {"datanull", `{"code":0,"msg":"success","data":null}`, 200, Unknown}, {"dataextra", `{"code":0,"msg":"success","data":{"x":1}}`, 200, Unknown}, {"conflict", `{"code":0,"msg":"success","data":{},"StatusCode":1}`, 200, Unknown}, {"optionalnull", `{"code":0,"msg":"success","data":{},"StatusMessage":null}`, 200, Unknown}, {"optionalmsg", `{"code":0,"msg":"success","data":{},"StatusMessage":"failed"}`, 200, Unknown}, {"trailing", `{"code":0,"msg":"success","data":{}}{}`, 200, Unknown}, {"malformed", "{", 200, Unknown}, {"oversize", strings.Repeat("x", 65537), 200, Unknown}, {"redirect", "", 302, Unknown}, {"server", "", 503, Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := feishuFixture(t)
			calls := 0
			a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Location": []string{"https://unapproved.invalid/"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			r, e := a.Send(context.Background(), Message{Provider: "feishu", Payload: feishuPayload("hi")})
			if r.State != tc.want || calls != 1 || (e != nil && e != ErrAttempt) {
				t.Fatal(r, e, calls)
			}
		})
	}
}
func TestFeishuTransportAndErrors(t *testing.T) {
	a := feishuFixture(t)
	tr := a.client.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.DialContext == nil || !tr.DisableKeepAlives || !tr.DisableCompression || tr.ForceAttemptHTTP2 || tr.TLSNextProto == nil || len(tr.TLSNextProto) != 0 || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.ServerName != feishuBotHost || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 || tr.TLSClientConfig.RootCAs != nil || tr.MaxResponseHeaderBytes != 16384 || tr.TLSHandshakeTimeout != 10*time.Second || tr.ResponseHeaderTimeout != 10*time.Second || a.client.Timeout != 10*time.Second || a.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("transport policy")
	}
	calls := 0
	a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("SyntheticSecret synthetic-token raw URL")
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := Message{Provider: "feishu", Payload: feishuPayload("hello")}
	r, e := a.Send(ctx, m)
	if r.State != NotAttempted || e != ErrAttempt || calls != 0 {
		t.Fatal(r, e, calls)
	}
	r, e = a.Send(context.Background(), m)
	if r.State != Unknown || e != ErrAttempt || calls != 1 {
		t.Fatal(r, e, calls)
	}
	a.client.Transport = aliyunFakeRT(func(r *http.Request) (*http.Response, error) {
		calls++
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	r, e = a.Send(ctx, m)
	if r.State != Unknown || e != ErrAttempt || calls != 2 {
		t.Fatal(r, e, calls)
	}
	body := &aliyunReadFailure{}
	a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Body: body}, nil
	})
	r, e = a.Send(context.Background(), m)
	if r.State != Unknown || e != ErrAttempt || calls != 3 || !body.closed {
		t.Fatal(r, e, calls)
	}
	if _, e := feishuBotDial(context.Background(), "tcp", "other.invalid:443"); e != ErrAttempt {
		t.Fatal("destination guard")
	}
}
