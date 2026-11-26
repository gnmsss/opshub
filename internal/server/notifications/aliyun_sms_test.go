package notifications

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type aliyunFakeRT func(*http.Request) (*http.Response, error)

func (f aliyunFakeRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func aliyunFixture(t *testing.T) *aliyunSMS {
	t.Helper()
	s, e := NewAliyunSMS([]byte(`{"access_key_id":"SyntheticID","access_key_secret":"SyntheticSecret","sign_name":"中文 +","template_code":"SMS_123","phone_numbers":["13800000000"],"template_params":{"code":"a + b"}}`))
	if e != nil {
		t.Fatal(e)
	}
	a := s.(*aliyunSMS)
	a.now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	a.nonce = func() (string, error) { return "synthetic-nonce", nil }
	return a
}
func TestAliyunACS3SyntheticIndependentVector(t *testing.T) {
	a := aliyunFixture(t)
	calls := 0
	a.client.Transport = aliyunFakeRT(func(r *http.Request) (*http.Response, error) {
		calls++
		query := "PhoneNumbers=13800000000&SignName=%E4%B8%AD%E6%96%87%20%2B&TemplateCode=SMS_123&TemplateParam=%7B%22code%22%3A%22a%20%2B%20b%22%7D"
		if r.Method != "POST" || r.URL.Scheme != "https" || r.URL.Host != "dysmsapi.aliyuncs.com" || r.URL.Path != "/" || r.URL.RawQuery != query || r.Body != nil || r.GetBody != nil {
			t.Fatal("request shape mismatch")
		}
		empty := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		signed := "host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version"
		canonical := "POST\n/\n" + query + "\nhost:dysmsapi.aliyuncs.com\nx-acs-action:SendSms\nx-acs-content-sha256:" + empty + "\nx-acs-date:2026-01-02T03:04:05Z\nx-acs-signature-nonce:synthetic-nonce\nx-acs-version:2017-05-25\n\n" + signed + "\n" + empty
		// Offline Python hashlib/hmac synthetic reference, not an official provider vector.
		digest := sha256.Sum256([]byte(canonical))
		if hex.EncodeToString(digest[:]) != "7bcd92cb482aa5215a4f06d411e07cd6ffcdfaa42e822a85a25729b1743912eb" {
			t.Fatal("canonical digest mismatch")
		}
		expected := "ACS3-HMAC-SHA256 Credential=SyntheticID,SignedHeaders=" + signed + ",Signature=1e00fc47915d9fda53abd9bc52ca9c3e1a36a7e2f40f15dfb448f020c10d0bff"
		if r.Header.Get("Authorization") != expected {
			t.Fatal("signature mismatch")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"Code":"OK","RequestId":"request-1","BizId":"biz-1","Message":"OK"}`))}, nil
	})
	r, e := a.Send(context.Background(), Message{Provider: "aliyun_sms"})
	if e != nil || r.State != Accepted || calls != 1 {
		t.Fatal(r, e, calls)
	}
}
func TestAliyunSingleAttemptClassification(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{{"malformed", 200, `{`, Unknown}, {"partial", 200, `{"Code":"OK","RequestId":"r"}`, Unknown}, {"duplicate", 200, `{"Code":"OK","Code":"OK","RequestId":"r","BizId":"b"}`, Unknown}, {"oversize", 200, strings.Repeat("x", 65537), Unknown}, {"redirect", 302, ``, Unknown}, {"servererror", 503, ``, Unknown}, {"reject", 200, `{"Code":"isv.MOBILE_NUMBER_ILLEGAL","RequestId":"r"}`, Rejected}, {"unrecognized", 200, `{"Code":"unknown","RequestId":"r"}`, Unknown}} {
		t.Run(tc.name, func(t *testing.T) {
			a := aliyunFixture(t)
			calls := 0
			a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: http.Header{"Location": []string{"https://unapproved.invalid/"}}}, nil
			})
			r, e := a.Send(context.Background(), Message{Provider: "aliyun_sms"})
			if r.State != tc.want || calls != 1 {
				t.Fatal(r, e, calls)
			}
			if e != nil && e != ErrAttempt {
				t.Fatal("raw provider error")
			}
		})
	}
}
func TestAliyunPreflightAndErrorsDoNotLeak(t *testing.T) {
	a := aliyunFixture(t)
	calls := 0
	a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("SyntheticSecret secret-bearing-url")
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, _ := a.Send(ctx, Message{Provider: "aliyun_sms"})
	if r.State != NotAttempted || calls != 0 {
		t.Fatal(r, calls)
	}
	r, _ = a.Send(context.Background(), Message{Provider: "aliyun_sms", Payload: []byte("override")})
	if r.State != NotAttempted || calls != 0 {
		t.Fatal(r, calls)
	}
	r, e := a.Send(context.Background(), Message{Provider: "aliyun_sms"})
	if r.State != Unknown || e != ErrAttempt || calls != 1 {
		t.Fatal(r, e, calls)
	}
	a.client.Transport = aliyunFakeRT(func(r *http.Request) (*http.Response, error) {
		calls++
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	ctx, cancel = context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	r, e = a.Send(ctx, Message{Provider: "aliyun_sms"})
	if r.State != Unknown || e != ErrAttempt || calls != 2 {
		t.Fatal(r, e, calls)
	}
}

func TestAliyunAddressPolicyOffline(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.1.1", "192.0.2.1", "198.18.0.1", "203.0.113.1", "::1", "::ffff:127.0.0.1", "2001:db8::1", "fc00::1", "64:ff9b::7f00:1", "4000::1", "fe80::1%en0"} {
		if aliyunPublicIP(netip.MustParseAddr(s)) {
			t.Fatal("nonpublic accepted", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !aliyunPublicIP(netip.MustParseAddr(s)) {
			t.Fatal("public rejected", s)
		}
	}
	if _, e := aliyunDial(context.Background(), "tcp", "other.invalid:443"); e == nil {
		t.Fatal("unapproved destination")
	}
}

func TestAliyunProductionTransportPolicy(t *testing.T) {
	a := aliyunFixture(t)
	tr, ok := a.client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("not dedicated transport")
	}
	if tr.Proxy != nil || tr.DialContext == nil || !tr.DisableKeepAlives || !tr.DisableCompression || tr.TLSClientConfig == nil {
		t.Fatal("transport policy")
	}
	c := tr.TLSClientConfig
	if c.ServerName != aliyunSMSHost || c.MinVersion < tls.VersionTLS12 || c.InsecureSkipVerify || c.RootCAs != nil {
		t.Fatal("TLS policy")
	}
	if tr.ForceAttemptHTTP2 || len(c.NextProtos) != 0 {
		t.Fatal("HTTP/2 must not enable transparent stream retries")
	}
	if a.client.Timeout != 10*time.Second || tr.TLSHandshakeTimeout != 10*time.Second || tr.ResponseHeaderTimeout != 10*time.Second || tr.MaxResponseHeaderBytes != 16384 {
		t.Fatal("bounds")
	}
	if a.client.CheckRedirect == nil || a.client.CheckRedirect(&http.Request{}, nil) != http.ErrUseLastResponse {
		t.Fatal("redirect policy")
	}
}
func TestAliyunInvalidInputsNeverAttempt(t *testing.T) {
	raw := `{"access_key_id":"SyntheticID","access_key_secret":"SyntheticSecret","sign_name":"test","template_code":"SMS_123","phone_numbers":["13800000000"],"template_params":{}}`
	for _, id := range []string{"bad-id", "bad_id", "bad,ID", strings.Repeat("a", 129)} {
		if s, e := NewAliyunSMS([]byte(strings.Replace(raw, "SyntheticID", id, 1))); e != ErrConfig || s != nil {
			t.Fatal("unsafe ID accepted")
		}
	}
	for _, tc := range []struct {
		name, provider, nonce string
		err                   error
	}{{"provider", "smtp", "valid", nil}, {"nonceerror", "aliyun_sms", "", errors.New("SyntheticSecret")}, {"nonceshape", "aliyun_sms", "bad nonce", nil}} {
		t.Run(tc.name, func(t *testing.T) {
			a := aliyunFixture(t)
			calls := 0
			a.nonce = func() (string, error) { return tc.nonce, tc.err }
			a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("must not call") })
			r, e := a.Send(context.Background(), Message{Provider: tc.provider})
			if r.State != NotAttempted || e != ErrAttempt || calls != 0 {
				t.Fatal(r, e, calls)
			}
		})
	}
}

type aliyunReadFailure struct {
	ctx    context.Context
	cancel context.CancelFunc
	closed bool
}

func (b *aliyunReadFailure) Read(p []byte) (int, error) {
	if b.cancel != nil {
		b.cancel()
		<-b.ctx.Done()
	}
	return 0, errors.New("SyntheticSecret body failure")
}
func (b *aliyunReadFailure) Close() error { b.closed = true; return nil }
func TestAliyunBodyFailureAndCancellation(t *testing.T) {
	for _, cancelRead := range []bool{false, true} {
		t.Run(map[bool]string{false: "read_error", true: "cancel_during_body"}[cancelRead], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			body := &aliyunReadFailure{ctx: ctx}
			if cancelRead {
				body.cancel = cancel
			}
			a := aliyunFixture(t)
			calls := 0
			a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: 200, Body: body}, nil
			})
			r, e := a.Send(ctx, Message{Provider: "aliyun_sms"})
			if r.State != Unknown || e != ErrAttempt || calls != 1 || !body.closed {
				t.Fatal(r, e, calls, body.closed)
			}
		})
	}
}
