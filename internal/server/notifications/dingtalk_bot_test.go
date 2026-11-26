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

func dingtalkFixture(t *testing.T) *dingtalkBot {
	t.Helper()
	raw := []byte(`{"access_token":"synthetic-token","signing_secret":"SyntheticSecret"}`)
	s, e := NewDingTalkBot(raw)
	if e != nil {
		t.Fatal(e)
	}
	clear(raw)
	f := s.(*dingtalkBot)
	f.now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	return f
}
func dingtalkPayload(s string) []byte { b, _ := json.Marshal(map[string]string{"text": s}); return b }
func TestDingTalkFrozenRequestShape(t *testing.T) {
	a := dingtalkFixture(t)
	calls := 0
	content := "中文\nquote\" slash\\ &"
	a.client.Transport = aliyunFakeRT(func(r *http.Request) (*http.Response, error) {
		calls++
		b, e := io.ReadAll(r.Body)
		if e != nil {
			t.Fatal(e)
		}
		if r.Method != "POST" || r.URL.String() != "https://oapi.dingtalk.com/robot/send?access_token=synthetic-token&timestamp=1767323045000&sign=mefs7%2BIY%2BfXX1FTFs2ltlP0iKaJQE3%2BXhCHs%2Ft%2FagIQ%3D" || r.GetBody != nil || r.Header.Get("Content-Type") != "application/json" {
			t.Fatal("request policy")
		}
		expected := `{"msgtype":"text","text":{"content":"中文\nquote\" slash\\ \u0026"}}`
		if string(b) != expected {
			t.Fatal("body shape")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"errcode":0,"errmsg":"ok"}`))}, nil
	})
	r, e := a.Send(context.Background(), Message{Provider: "dingtalk", Payload: dingtalkPayload(content)})
	if r.State != Accepted || e != nil || calls != 1 {
		t.Fatal(r, e, calls)
	}
}
func TestDingTalkTextBoundaryAndRejectedInput(t *testing.T) {
	for _, s := range []string{strings.Repeat("a", 2048), strings.Repeat("中", 682) + "ab", "hello\nworld"} {
		if _, ok := dingtalkText(dingtalkPayload(s)); !ok {
			t.Fatal("valid byte boundary")
		}
	}
	invalid := [][]byte{dingtalkPayload(strings.Repeat("中", 683)), dingtalkPayload("<@all>"), dingtalkPayload("@"), dingtalkPayload("<"), dingtalkPayload(">"), dingtalkPayload("a\t"), dingtalkPayload("a\r"), dingtalkPayload("a\x00"), dingtalkPayload("a\x7f"), dingtalkPayload("a\u0085"), dingtalkPayload("�"), dingtalkPayload(" \n"), dingtalkPayload(""), []byte(`{"text":"\ud800"}`), []byte(`{"text":"\udc00"}`), []byte(`{"text":"x","text":"y"}`), []byte(`{"text":null}`), []byte(`{"Text":"x"}`), []byte(`{"text":"x","mentions":[]}`), []byte(`{"text":"x","msgtype":"image"}`), []byte(`{"text":"x","key":"other"}`), []byte(`{"text":"x"}{}`), []byte("{\"text\":\"\xff\"}"), []byte(strings.Repeat(" ", 16385))}
	a := dingtalkFixture(t)
	calls := 0
	a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("unexpected") })
	for _, b := range invalid {
		r, e := a.Send(context.Background(), Message{Provider: "dingtalk", Payload: b})
		if r.State != NotAttempted || e != ErrAttempt || calls != 0 {
			t.Fatal("invalid input reached transport")
		}
	}
	r, _ := a.Send(context.Background(), Message{Provider: "smtp", Payload: dingtalkPayload("hello")})
	if r.State != NotAttempted || calls != 0 {
		t.Fatal("provider override")
	}
}
func TestDingTalkReceiptMatrix(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"missing", `{"errmsg":"ok"}`, 200}, {"nonzero", `{"errcode":40013,"errmsg":"bad"}`, 200}, {"extra", `{"errcode":0,"errmsg":"ok","extra":1}`, 200}, {"duplicate", `{"errcode":0,"errcode":0,"errmsg":"ok"}`, 200}, {"null", `{"errcode":null,"errmsg":"ok"}`, 200}, {"string_nonzero", `{"errcode":"1","errmsg":"ok"}`, 200}, {"float", `{"errcode":0.0,"errmsg":"ok"}`, 200}, {"case", `{"errcode":0,"errmsg":"OK"}`, 200}, {"malformed", "{", 200}, {"trailing", `{"errcode":0,"errmsg":"ok"}{}`, 200}, {"oversize", strings.Repeat("x", 65537), 200}, {"redirect", "", 302}, {"server", "", 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := dingtalkFixture(t)
			calls := 0
			a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Location": []string{"https://unapproved.invalid/"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			r, e := a.Send(context.Background(), Message{Provider: "dingtalk", Payload: dingtalkPayload("hello")})
			if r.State != Unknown || e != ErrAttempt || calls != 1 {
				t.Fatal(r, e, calls)
			}
		})
	}
}
func TestDingTalkTransportAndFailures(t *testing.T) {
	a := dingtalkFixture(t)
	tr := a.client.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.DialContext == nil || !tr.DisableKeepAlives || !tr.DisableCompression || tr.ForceAttemptHTTP2 || tr.TLSNextProto == nil || len(tr.TLSNextProto) != 0 || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.ServerName != dingtalkBotHost || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 || tr.TLSClientConfig.RootCAs != nil || tr.MaxResponseHeaderBytes != 16384 || tr.TLSHandshakeTimeout != 10*time.Second || tr.ResponseHeaderTimeout != 10*time.Second || a.client.Timeout != 10*time.Second || a.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("transport policy")
	}
	calls := 0
	a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("SyntheticSecret synthetic-token secret URL")
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := Message{Provider: "dingtalk", Payload: dingtalkPayload("hello")}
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
	if _, e := dingtalkBotDial(context.Background(), "tcp", "other.invalid:443"); e != ErrAttempt {
		t.Fatal("destination guard")
	}
}

// Independently calculated offline using Python hashlib/hmac/base64; synthetic vector.
func TestDingTalkLiteralSignatureAndSuccessVariants(t *testing.T) {
	if dingtalkSign("1767323045000", "SyntheticSecret") != "mefs7+IY+fXX1FTFs2ltlP0iKaJQE3+XhCHs/t/agIQ=" {
		t.Fatal("signature")
	}
	for _, b := range []string{`{"errcode":0,"errmsg":"ok"}`, `{"errcode":"0","errmsg":"ok"}`} {
		if !dingtalkAccepted([]byte(b)) {
			t.Fatal("success shape")
		}
	}
	for _, b := range []string{`{"errcode":"00","errmsg":"ok"}`, `{"errcode":" 0","errmsg":"ok"}`, `{"errcode":"0","errmsg":"failure"}`, `{"errcode":false,"errmsg":"ok"}`, `{"errcode":"0","errmsg":"ok","code":1}`} {
		if dingtalkAccepted([]byte(b)) {
			t.Fatal("contradictory receipt")
		}
	}
}
