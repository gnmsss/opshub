package notifications

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const tencentTestConfig = `{"secret_id":"SyntheticID","secret_key":"SyntheticSecret","sdk_app_id":"123","sign_name":"测试","template_id":"456","region":"ap-guangzhou","phone_numbers":["13800000000","13900000000"],"template_params":["a + b"]}`

func tencentFixture(t *testing.T) *tencentSMS {
	t.Helper()
	s, e := NewTencentSMS([]byte(tencentTestConfig))
	if e != nil {
		t.Fatal(e)
	}
	a := s.(*tencentSMS)
	a.now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	return a
}
func tencentRow(phone, code string) string {
	if code != "Ok" {
		return `{"SerialNo":"","PhoneNumber":"` + phone + `","Fee":0,"SessionContext":"","Code":"` + code + `","Message":"rejected","IsoCode":""}`
	}
	return `{"SerialNo":"5000:104571","PhoneNumber":"` + phone + `","Fee":1,"SessionContext":"","Code":"` + code + `","Message":"safe","IsoCode":"CN"}`
}
func tencentEnvelope(rows string) string {
	return `{"Response":{"RequestId":"request-1","SendStatusSet":[` + rows + `]}}`
}
func TestTencentTC3OfflineLiteralVector(t *testing.T) {
	a := tencentFixture(t)
	calls := 0
	a.client.Transport = aliyunFakeRT(func(r *http.Request) (*http.Response, error) {
		calls++
		body, e := io.ReadAll(r.Body)
		if e != nil {
			t.Fatal(e)
		}
		expectedBody := `{"PhoneNumberSet":["+8613800000000","+8613900000000"],"SmsSdkAppId":"123","SignName":"测试","TemplateId":"456","TemplateParamSet":["a + b"]}`
		if string(body) != expectedBody || r.Method != "POST" || r.URL.String() != "https://sms.tencentcloudapi.com/" || r.GetBody != nil {
			t.Fatal("request shape")
		}
		// Precomputed with offline Python stdlib hashlib/hmac, synthetic not official vector.
		expected := "TC3-HMAC-SHA256 Credential=SyntheticID/2026-01-02/sms/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=ac5e750d4eea55598a63153f5d7b78953806782b67e983cc4f6262b227524ff5"
		if r.Header.Get("Authorization") != expected || r.Header.Get("X-TC-Timestamp") != "1767323045" || r.Header.Get("X-TC-Action") != "SendSms" || r.Header.Get("X-TC-Version") != "2021-01-11" || r.Header.Get("X-TC-Region") != "ap-guangzhou" || r.Header.Get("Content-Type") != "application/json; charset=utf-8" {
			t.Fatal("signature/headers")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tencentEnvelope(tencentRow("+8613900000000", "Ok") + "," + tencentRow("+8613800000000", "Ok"))))}, nil
	})
	r, e := a.Send(context.Background(), Message{Provider: "tencent_sms"})
	if e != nil || r.State != Accepted || calls != 1 {
		t.Fatal(r, e, calls)
	}
}
func TestTencentResponseMatrix(t *testing.T) {
	good := tencentRow("+8613800000000", "Ok")
	second := tencentRow("+8613900000000", "Ok")
	code := "FailedOperation.TemplateParamSetNotMatchApprovedTemplate"
	bad := tencentRow("+8613900000000", code)
	for _, tc := range []struct {
		name, body, want string
		status           int
	}{
		{"whitespace", " \n" + tencentEnvelope(good+","+second) + " \n", Accepted, 200},
		{"mixed", tencentEnvelope(good + "," + bad), Unknown, 200},
		{"reject", tencentEnvelope(tencentRow("+8613800000000", code) + "," + bad), Rejected, 200},
		{"contradictory_rejection", tencentEnvelope(strings.Replace(good, `"Ok"`, `"`+code+`"`, 1) + "," + bad), Unknown, 200},
		{"missing", tencentEnvelope(good), Unknown, 200}, {"extra", tencentEnvelope(good + "," + second + "," + good), Unknown, 200}, {"duplicatephone", tencentEnvelope(good + "," + good), Unknown, 200},
		{"unknowncode", tencentEnvelope(good + "," + tencentRow("+8613900000000", "Mystery")), Unknown, 200},
		{"typo", tencentEnvelope(good + "," + tencentRow("+8613900000000", strings.TrimSuffix(code, "e"))), Unknown, 200},
		{"wrongphone", tencentEnvelope(good + "," + tencentRow("13900000000", "Ok")), Unknown, 200},
		{"emptyserial", tencentEnvelope(strings.Replace(good, `"5000:104571"`, `""`, 1) + "," + second), Unknown, 200},
		{"duplicatejson", strings.Replace(tencentEnvelope(good+","+second), `"Code":"Ok"`, `"Code":"Ok","Code":"Ok"`, 1), Unknown, 200},
		{"null", `{"Response":null}`, Unknown, 200}, {"unknownfield", `{"Response":{"Error":{"Code":"unknown"},"RequestId":"r"}}`, Unknown, 200},
		{"casealias", strings.Replace(tencentEnvelope(good+","+second), "RequestId", "requestid", 1), Unknown, 200},
		{"oversize", strings.Repeat("x", 65537), Unknown, 200}, {"malformed", "{", Unknown, 200}, {"redirect", "", Unknown, 302}, {"server", "", Unknown, 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := tencentFixture(t)
			calls := 0
			a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Location": []string{"https://unapproved.invalid/"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			r, e := a.Send(context.Background(), Message{Provider: "tencent_sms"})
			if r.State != tc.want || calls != 1 || (e != nil && e != ErrAttempt) {
				t.Fatal(r, e, calls)
			}
		})
	}
}
func TestTencentPolicyAndPreflight(t *testing.T) {
	a := tencentFixture(t)
	tr := a.client.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.DialContext == nil || !tr.DisableKeepAlives || !tr.DisableCompression || tr.ForceAttemptHTTP2 || tr.TLSNextProto == nil || len(tr.TLSNextProto) != 0 || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.ServerName != tencentSMSHost || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 || tr.TLSClientConfig.RootCAs != nil || tr.MaxResponseHeaderBytes != 16384 || tr.TLSHandshakeTimeout != 10*time.Second || tr.ResponseHeaderTimeout != 10*time.Second || a.client.Timeout != 10*time.Second || a.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("transport policy")
	}
	for _, id := range []string{"bad-id", "bad_id", "bad,ID", strings.Repeat("x", 129)} {
		if s, e := NewTencentSMS([]byte(strings.Replace(tencentTestConfig, "SyntheticID", id, 1))); s != nil || e != ErrConfig {
			t.Fatal("unsafe ID")
		}
	}
	calls := 0
	a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("SyntheticSecret raw URL")
	})
	for _, m := range []Message{{Provider: "smtp"}, {Provider: "tencent_sms", Payload: []byte("override")}} {
		r, e := a.Send(context.Background(), m)
		if r.State != NotAttempted || e != ErrAttempt || calls != 0 {
			t.Fatal(r, e, calls)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, e := a.Send(ctx, Message{Provider: "tencent_sms"})
	if r.State != NotAttempted || e != ErrAttempt || calls != 0 {
		t.Fatal(r, e, calls)
	}
	r, e = a.Send(context.Background(), Message{Provider: "tencent_sms"})
	if r.State != Unknown || e != ErrAttempt || calls != 1 {
		t.Fatal(r, e, calls)
	}
	if _, e := tencentDial(context.Background(), "tcp", "other.invalid:443"); e != ErrAttempt {
		t.Fatal("destination guard")
	}
}
func TestTencentReadFailureAndTimeout(t *testing.T) {
	for _, duringBody := range []bool{false, true} {
		t.Run(map[bool]string{false: "timeout", true: "bodyerror"}[duringBody], func(t *testing.T) {
			a := tencentFixture(t)
			calls := 0
			body := &aliyunReadFailure{}
			a.client.Transport = aliyunFakeRT(func(r *http.Request) (*http.Response, error) {
				calls++
				if !duringBody {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				return &http.Response{StatusCode: 200, Body: body}, nil
			})
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			r, e := a.Send(ctx, Message{Provider: "tencent_sms"})
			if r.State != Unknown || e != ErrAttempt || calls != 1 || (duringBody && !body.closed) {
				t.Fatal(r, e, calls)
			}
		})
	}
}

func TestTencentAcceptedIdentityOnlyFromExactOneAttempt(t *testing.T) {
	const phone = "+8613800000000"
	for _, tc := range []struct {
		name, body, want string
		clockShift       time.Duration
	}{
		{"accepted", tencentEnvelope(tencentRow(phone, "Ok")), Accepted, 2 * time.Second},
		{"different full recipient", tencentEnvelope(tencentRow("+8613899990000", "Ok")), Unknown, 0},
		{"duplicate results", tencentEnvelope(tencentRow(phone, "Ok") + "," + tencentRow(phone, "Ok")), Unknown, 0},
		{"clock reversed", tencentEnvelope(tencentRow(phone, "Ok")), Unknown, -2 * time.Second},
		{"expired local interval", tencentEnvelope(tencentRow(phone, "Ok")), Unknown, 11 * time.Second},
		{"explicit rejection", tencentEnvelope(tencentRow(phone, "FailedOperation.TemplateParamSetNotMatchApprovedTemplate")), Rejected, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tencentFixture(t)
			s.config.Phones = s.config.Phones[:1]
			start := s.now()
			calls := 0
			s.now = func() time.Time {
				if calls > 0 {
					return start.Add(tc.clockShift)
				}
				return start
			}
			s.client.Transport = aliyunFakeRT(func(r *http.Request) (*http.Response, error) {
				calls++
				wire := new(strings.Builder)
				_, _ = io.Copy(wire, r.Body)
				if !strings.Contains(wire.String(), `"PhoneNumberSet":["`+phone+`"]`) || !strings.Contains(wire.String(), `"SmsSdkAppId":"123"`) ||
					r.Header.Get("X-TC-Action") != "SendSms" || r.GetBody != nil {
					t.Fatal("unexpected field or replayable request")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			result, identity := OneTencentAttemptWithIdentity(t.Context(), s, Message{Provider: "tencent_sms"}, time.Second)
			if calls != 1 || result.State != tc.want || (identity != nil) != (tc.want == Accepted) {
				t.Fatalf("wrong state or identity: %s %d", result.State, calls)
			}
			if identity != nil {
				want := sha256.Sum256([]byte("opshub:tencent-recipient:v1\x00" + phone))
				if identity.App != "123" || identity.Serial != "5000:104571" || identity.RecipientSHA256 != hex.EncodeToString(want[:]) ||
					identity.RequestStartedAt != start.Unix() || identity.AcknowledgedAt != start.Add(tc.clockShift).Unix() {
					t.Fatal("identity not from original accepted response and request")
				}
			}
		})
	}
	adapter := tencentFixture(t)
	adapter.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
		t.Fatal("multi-recipient capture dispatched")
		return nil, nil
	})
	if r, id := OneTencentAttemptWithIdentity(t.Context(), adapter, Message{Provider: "tencent_sms"}, time.Second); r.State != NotAttempted || id != nil {
		t.Fatal("multi-recipient text was correlated")
	}
}
