package notifications

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAliyunAcceptedReceiptUsesOwnBizAndOutIDWithoutBlockingDayBoundary(t *testing.T) {
	a := aliyunFixture(t)
	// Send remains available even when automatic receipt correlation
	// cannot choose UTC versus UTC+8.
	now := time.Date(2026, 1, 2, 17, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return now }
	out := ""
	calls := 0
	a.client.Transport = aliyunFakeRT(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("x-acs-action") != "SendSms" {
			t.Fatal("a send unexpectedly queried records")
		}
		out = r.URL.Query().Get("OutId")
		if !pattern(`^[0-9a-f]{32}$`, out) || r.URL.Query().Get("PhoneNumbers") != "13800000000" {
			t.Fatal("no single exact original target")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"Code":"OK","RequestId":"different-request-id","BizId":"123456789^0","Message":"fixture"}`))}, nil
	})
	result, original := OneAliyunAttemptWithIdentity(t.Context(), a, Message{Provider: "aliyun_sms"}, time.Second)
	if result.State != Accepted || original == nil || original.BizID != "123456789^0" || original.OutID != out || calls != 1 {
		t.Fatal("lost exact accepted attempt")
	}
	if (aliyunReceiptReader{a}).Lookup(t.Context(), *original) != SMSDeliveryUnknown || calls != 1 {
		t.Fatal("ambiguous day performed a lookup")
	}
}

func TestAliyunReceiptDayUTCAndUTC8Boundary(t *testing.T) {
	v := time.Date(2026, 1, 2, 15, 59, 59, 0, time.UTC)
	for _, tc := range []struct {
		start, end time.Time
		want       string
	}{
		{v, v, "20260102"},
		{v, v.Add(time.Second), ""},
		{v.Add(time.Second), v.Add(time.Second), ""},
		{time.Date(2026, 1, 2, 23, 59, 59, 0, time.UTC), time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC), ""},
		{time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC), time.Date(2026, 1, 3, 0, 0, 1, 0, time.UTC), "20260103"},
	} {
		if got := aliyunReceiptDay(tc.start.Unix(), tc.end.Unix(), tc.end.Add(10*time.Second)); got != tc.want {
			t.Fatal("ambiguous or wrong send date", got)
		}
	}
	if aliyunReceiptDay(v.Unix(), v.Unix(), v.Add(30*24*time.Hour)) != "" {
		t.Fatal("old receipt was eligible")
	}
}

func TestAliyunReceiptExactPageAndProviderState(t *testing.T) {
	const phone = "13800000000"
	const out = "123456789abcdef0123456789abcdef0"
	row := func(out, phone, code, when string, state int) string {
		received := ""
		if code == "DELIVERED" {
			sent, _ := time.Parse("2006-01-02 15:04:05", when)
			received = sent.Add(3 * time.Second).Format("2006-01-02 15:04:05")
		}
		return fmt.Sprintf(`{"OutId":%q,"PhoneNum":%q,"SendDate":%q,"ReceiveDate":%q,"ErrCode":%q,"TemplateCode":"SMS_123","Content":"DUMMY_DO_NOT_LEAK","SendStatus":%d}`,
			out, phone, when, received, code, state)
	}
	page := func(n string, rows ...string) string {
		return `{"Code":"OK","RequestId":"fixture-id","TotalCount":"` + n + `","SmsSendDetailDTOs":{"SmsSendDetailDTO":[` + strings.Join(rows, ",") + `]}}`
	}
	ok := row(out, phone, "DELIVERED", "2026-01-02 03:04:05", 3)
	for _, tc := range []struct {
		name, body string
		want       SMSDeliveryEvidence
	}{
		{"confirmed", page("1", ok), SMSDeliverySuccess},
		{"confirmed UTC+8", page("1", row(out, phone, "DELIVERED", "2026-01-02 11:04:05", 3)), SMSDeliverySuccess},
		{"wrong original second", page("1", row(out, phone, "DELIVERED", "2026-01-02 03:04:04", 3)), SMSDeliveryUnknown},
		{"future receipt", page("1", strings.Replace(ok, "2026-01-02 03:04:08", "2026-01-02 03:04:16", 1)), SMSDeliveryUnknown},
		{"processing", page("1", row(out, phone, "", "2026-01-02 03:04:05", 1)), SMSDeliveryPending},
		{"failed", page("1", row(out, phone, "ERR", "2026-01-02 03:04:05", 2)), SMSDeliveryFailure},
		{"wrong OutId", page("1", row("other", phone, "DELIVERED", "2026-01-02 03:04:05", 3)), SMSDeliveryUnknown},
		{"wrong phone", page("1", row(out, "13899990000", "DELIVERED", "2026-01-02 03:04:05", 3)), SMSDeliveryUnknown},
		{"different date", page("1", row(out, phone, "DELIVERED", "2026-01-03 03:04:05", 3)), SMSDeliveryUnknown},
		{"duplicate", page("2", ok, ok), SMSDeliveryUnknown},
		{"partial", page("2", ok), SMSDeliveryUnknown},
		{"full page", page("50", strings.Repeat(ok+",", 49)+ok), SMSDeliveryUnknown},
		{"empty", page("0"), SMSDeliveryUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := aliyunFixture(t)
			at := a.now().Unix()
			a.now = func() time.Time { return time.Unix(at+10, 0) }
			calls := 0
			a.client.Transport = aliyunFakeRT(func(req *http.Request) (*http.Response, error) {
				calls++
				expected := "BizId=123456789%5E0&CurrentPage=1&PageSize=50&PhoneNumber=13800000000&SendDate=20260102"
				if req.URL.Host != "dysmsapi.aliyuncs.com" || req.Method != "POST" || req.URL.RawQuery != expected ||
					req.GetBody != nil || req.Header.Get("x-acs-action") != "QuerySendDetails" || !strings.HasPrefix(req.Header.Get("Authorization"), "ACS3-HMAC-SHA256 ") {
					t.Fatal("wrong bound query or signature metadata")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			id := AliyunAcceptedIdentity{BizID: "123456789^0", OutID: out, RecipientSHA256: aliyunRecipientCommitment(phone), RequestStartedAt: at, AcknowledgedAt: at}
			got := (aliyunReceiptReader{a}).Lookup(t.Context(), id)
			if got != tc.want || calls != 1 {
				t.Fatal("unexpected receipt mapping", got, calls)
			}
			id.RecipientSHA256 = aliyunRecipientCommitment("13899990000")
			if (aliyunReceiptReader{a}).Lookup(t.Context(), id) != SMSDeliveryUnknown || calls != 1 {
				t.Fatal("wrong recipient queried")
			}
		})
	}
}
