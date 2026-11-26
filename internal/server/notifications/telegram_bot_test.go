package notifications

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func telegramFixture(t *testing.T, chat string) *telegramBot {
	t.Helper()
	raw := []byte(`{"bot_token":"123456:SyntheticToken","chat_id":"` + chat + `"}`)
	s, e := NewTelegramBot(raw)
	if e != nil {
		t.Fatal(e)
	}
	clear(raw)
	return s.(*telegramBot)
}
func telegramPayload(s string) []byte { b, _ := json.Marshal(map[string]string{"text": s}); return b }
func telegramReceipt(chat, text string) string {
	b, _ := json.Marshal(text)
	return `{"ok":true,"result":{"message_id":1,"date":1767323045,"chat":{"id":` + chat + `,"type":"group","title":"synthetic"},"text":` + string(b) + `,"from":{"id":123456,"is_bot":true}}}`
}
func TestTelegramFrozenRequest(t *testing.T) {
	for _, chat := range []string{"123", "-123", "4503599627370495", "-4503599627370495"} {
		t.Run(chat, func(t *testing.T) {
			a := telegramFixture(t, chat)
			calls := 0
			content := "中文\nquote\" slash\\ &"
			a.client.Transport = aliyunFakeRT(func(r *http.Request) (*http.Response, error) {
				calls++
				b, e := io.ReadAll(r.Body)
				if e != nil {
					t.Fatal(e)
				}
				want := `{"chat_id":"` + chat + `","text":"中文\nquote\" slash\\ \u0026","link_preview_options":{"is_disabled":true}}`
				if r.Method != "POST" || r.URL.String() != "https://api.telegram.org/bot123456:SyntheticToken/sendMessage" || r.GetBody != nil || r.Header.Get("Content-Type") != "application/json" || string(b) != want {
					t.Fatal("request shape")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(telegramReceipt(chat, content)))}, nil
			})
			r, e := a.Send(context.Background(), Message{Provider: "telegram", Payload: telegramPayload(content)})
			if r.State != Accepted || e != nil || calls != 1 {
				t.Fatal(r, e, calls)
			}
		})
	}
}
func TestTelegramConstructorAndPayload(t *testing.T) {
	for _, chat := range []string{"0", "4503599627370496", "-4503599627370496", "9223372036854775808", "-9223372036854775808", "@username"} {
		s, e := NewTelegramBot([]byte(`{"bot_token":"123456:SyntheticToken","chat_id":"` + chat + `"}`))
		if s != nil || e != ErrConfig {
			t.Fatal("invalid chat accepted")
		}
	}
	for _, s := range []string{strings.Repeat("a", 2048), strings.Repeat("中", 682) + "ab", "hello\nworld"} {
		if _, ok := telegramText(telegramPayload(s)); !ok {
			t.Fatal("valid boundary")
		}
	}
	invalid := [][]byte{telegramPayload(strings.Repeat("中", 683)), telegramPayload("@x"), telegramPayload("<"), telegramPayload(">"), telegramPayload("a\t"), telegramPayload("a\r"), telegramPayload("a\x00"), telegramPayload("a\x7f"), telegramPayload("a\u0085"), telegramPayload("�"), telegramPayload(" \n"), telegramPayload(""), []byte(`{"text":"\ud800"}`), []byte(`{"text":"\udc00"}`), []byte(`{"text":"x","text":"y"}`), []byte(`{"text":null}`), []byte(`{"Text":"x"}`), []byte(`{"text":"x"}{}`), []byte("{\"text\":\"\xff\"}"), []byte(strings.Repeat(" ", 16385))}
	for _, key := range []string{"chat_id", "parse_mode", "entities", "message_thread_id", "business_connection_id", "reply_parameters", "allow_paid_broadcast", "link_preview_options"} {
		invalid = append(invalid, []byte(`{"text":"hello","`+key+`":"override"}`))
	}
	a := telegramFixture(t, "123")
	calls := 0
	a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("unexpected") })
	for _, b := range invalid {
		r, e := a.Send(context.Background(), Message{Provider: "telegram", Payload: b})
		if r.State != NotAttempted || e != ErrAttempt || calls != 0 {
			t.Fatal("invalid payload sent")
		}
	}
	r, _ := a.Send(context.Background(), Message{Provider: "smtp", Payload: telegramPayload("hi")})
	if r.State != NotAttempted || calls != 0 {
		t.Fatal("provider override")
	}
}
func TestTelegramReceiptMatrix(t *testing.T) {
	good := telegramReceipt("123", "hello")
	bodies := []string{telegramReceipt("124", "hello"), telegramReceipt("123", "other"), strings.Replace(good, `"id":123,`, `"id":123.0,`, 1), strings.Replace(good, `"id":123,`, `"id":"123",`, 1), strings.Replace(good, `"message_id":1,`, `"message_id":0,`, 1), strings.Replace(good, `"message_id":1,`, `"message_id":"1",`, 1), strings.Replace(good, `"date":1767323045,`, `"date":1.0,`, 1), strings.Replace(good, `"date":1767323045,`, ``, 1), strings.Replace(good, `"text":"hello",`, ``, 1), strings.Replace(good, `"type":"group"`, `"type":"unknown"`, 1), strings.Replace(good, `"ok":true`, `"ok":"true"`, 1), strings.Replace(good, `"ok":true`, `"ok":false`, 1), strings.Replace(good, `"ok":true`, `"ok":true,"error_code":400`, 1), strings.Replace(good, `"ok":true`, `"ok":true,"parameters":{"migrate_to_chat_id":456}`, 1), strings.Replace(good, `"ok":true`, `"ok":true,"ok":true`, 1), strings.Replace(good, `"is_bot":true`, `"is_bot":null`, 1), "{", good + "{}", strings.Repeat("x", 65537)}
	for _, field := range []string{"business_connection_id", "message_thread_id", "direct_messages_topic", "ephemeral_message_id", "receiver_user"} {
		bodies = append(bodies, strings.Replace(good, `"message_id":1,`, `"`+field+`":1,"message_id":1,`, 1))
	}
	for i, b := range bodies {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			a := telegramFixture(t, "123")
			calls := 0
			a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(b))}, nil
			})
			r, e := a.Send(context.Background(), Message{Provider: "telegram", Payload: telegramPayload("hello")})
			if r.State != Unknown || e != ErrAttempt || calls != 1 {
				t.Fatal(r, e, calls)
			}
		})
	}
}
func TestTelegramTransportAndFailures(t *testing.T) {
	a := telegramFixture(t, "123")
	tr := a.client.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.DialContext == nil || !tr.DisableKeepAlives || !tr.DisableCompression || tr.ForceAttemptHTTP2 || tr.TLSNextProto == nil || len(tr.TLSNextProto) != 0 || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.ServerName != telegramBotHost || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 || tr.TLSClientConfig.RootCAs != nil || tr.MaxResponseHeaderBytes != 16384 || tr.TLSHandshakeTimeout != 10*time.Second || tr.ResponseHeaderTimeout != 10*time.Second || a.client.Timeout != 10*time.Second || a.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("transport policy")
	}
	calls := 0
	a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("SyntheticToken raw URL") })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := Message{Provider: "telegram", Payload: telegramPayload("hello")}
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
	for _, status := range []int{302, 503} {
		a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: http.Header{"Location": []string{"https://unapproved.invalid/"}}, Body: io.NopCloser(strings.NewReader(telegramReceipt("123", "hello")))}, nil
		})
		r, e = a.Send(context.Background(), m)
		if r.State != Unknown || e != ErrAttempt {
			t.Fatal(r, e)
		}
	}
	if _, e := telegramBotDial(context.Background(), "tcp", "other.invalid:443"); e != ErrAttempt {
		t.Fatal("destination guard")
	}
}

func TestTelegramReceiptIntegerPrecision(t *testing.T) {
	for _, id := range []int64{4503599627370495, -4503599627370495} {
		exact := strconv.FormatInt(id, 10)
		if !telegramAccepted([]byte(telegramReceipt(exact, "hello")), id, "hello") {
			t.Fatal("exact boundary")
		}
		for _, wrong := range []string{strconv.FormatInt(id-1, 10), strconv.FormatInt(id+1, 10), exact + ".0", `"` + exact + `"`} {
			if telegramAccepted([]byte(telegramReceipt(wrong, "hello")), id, "hello") {
				t.Fatal("imprecise ID accepted")
			}
		}
	}
}
