package notifications

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTencentLookupExactBoundRequestAndStrictPage(t *testing.T) {
	const phone = "+8613800000000"
	const serial = "5000:104571"
	const start = int64(1767323045)
	record := func(serial, phone, result, code string, send, received int64) string {
		return `{"PhoneNumber":"` + phone + `","SerialNo":"` + serial + `","SendStatus":` + result + `,"RequestCode":"Ok","StatusCode":"` + code +
			`","Content":"MUST_NOT_EXPOSE","IsoCode":"CN","SendTime":` + strconv.FormatInt(send, 10) + `,"UserReceiveTime":` + strconv.FormatInt(received, 10) + `}`
	}
	makePage := func(count int, records ...string) string {
		return `{"Response":{"RequestId":"synthetic-r1","TotalCount":` + strconv.Itoa(count) + `,"SendRecordSet":[` + strings.Join(records, ",") + `]}}`
	}
	good := record(serial, phone, "2", "DELIVRD", start, start+8)
	neighbor := record("different", phone, "2", "DELIVRD", start+1, start+8)
	for _, tc := range []struct {
		name, body string
		want       TencentDeliveryEvidence
	}{
		{"confirmed despite unrelated exact-scope record", makePage(2, neighbor, good), TencentDeliverySuccess},
		{"unrelated only", makePage(1, neighbor), TencentDeliveryUnknown},
		{"processing", makePage(1, record(serial, phone, "3", "", start, 0)), TencentDeliveryPending},
		{"failed", makePage(1, record(serial, phone, "4", "REJECTED", start, 0)), TencentDeliveryFailure},
		{"contradicts accepted", makePage(1, record(serial, phone, "1", "", start, 0)), TencentDeliveryUnknown},
		{"truncated", makePage(2, good), TencentDeliveryUnknown},
		{"full page cannot prove completeness", makePage(50, good, strings.Repeat(neighbor+",", 48)+neighbor), TencentDeliveryUnknown},
		{"duplicate serial", makePage(2, good, good), TencentDeliveryUnknown},
		{"different but same mask", makePage(1, record(serial, "+8613899990000", "2", "DELIVRD", start, start+8)), TencentDeliveryUnknown},
		{"time mismatch", makePage(1, record(serial, phone, "2", "DELIVRD", start-1, start+8)), TencentDeliveryUnknown},
		{"invalid receipt chronology", makePage(1, record(serial, phone, "2", "DELIVRD", start, start-1)), TencentDeliveryUnknown},
		{"future receipt", makePage(1, record(serial, phone, "2", "DELIVRD", start, start+60)), TencentDeliveryUnknown},
		{"missing", makePage(0), TencentDeliveryUnknown},
		{"duplicate json field", strings.Replace(makePage(1, good), `"SendStatus":2`, `"SendStatus":2,"SendStatus":2`, 1), TencentDeliveryUnknown},
		{"provider error", `{"Response":{"RequestId":"synthetic-r1","Error":{"Code":"denied"}}}`, TencentDeliveryUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tencentFixture(t)
			s.config.Phones = s.config.Phones[:1]
			s.now = func() time.Time { return time.Unix(start+10, 0) }
			calls := 0
			s.client.Transport = aliyunFakeRT(func(req *http.Request) (*http.Response, error) {
				calls++
				body, err := io.ReadAll(req.Body)
				expect := `{"PhoneNumber":"` + phone + `","SmsSdkAppId":"123","BeginTime":1767323045,"EndTime":1767323046,"Limit":50,"Offset":0}`
				if err != nil || string(body) != expect || req.URL.String() != "https://sms.tencentcloudapi.com/" ||
					req.Method != "POST" || req.GetBody != nil || req.Header.Get("X-TC-Action") != "DescribeSendRecordList" ||
					req.Header.Get("X-TC-Version") != "2021-01-11" || req.Header.Get("X-TC-Region") != "ap-guangzhou" {
					t.Fatal("query not scoped to exact original request")
				}
				const independentSignature = "TC3-HMAC-SHA256 Credential=SyntheticID/2026-01-02/sms/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=816037aaf19b73b3430c1b779349d8233d35c63550dabd49dadf8c75e5de3d44"
				if req.Header.Get("Authorization") != independentSignature {
					t.Fatal("lookup did not sign the exact independent action vector")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			original := TencentAcceptedIdentity{App: "123", Serial: serial, RecipientSHA256: tencentRecipientCommitment(phone), RequestStartedAt: start, AcknowledgedAt: start + 1}
			got := (tencentReceiptReader{s}).Lookup(t.Context(), original)
			if got != tc.want || calls != 1 {
				t.Fatal("unexpected result or repeated live operation", got, calls)
			}
			b, _ := json.Marshal(got)
			if strings.Contains(string(b), phone) || strings.Contains(string(b), serial) || strings.Contains(string(b), "MUST_NOT_EXPOSE") {
				t.Fatal("raw provider information escaped")
			}
			for _, bad := range []TencentAcceptedIdentity{
				{App: "456", Serial: serial, RecipientSHA256: original.RecipientSHA256, RequestStartedAt: start, AcknowledgedAt: start + 1},
				{App: "123", Serial: serial, RecipientSHA256: tencentRecipientCommitment("+8613899990000"), RequestStartedAt: start, AcknowledgedAt: start + 1},
				{App: "123", Serial: serial, RecipientSHA256: original.RecipientSHA256, RequestStartedAt: start - 72*3600, AcknowledgedAt: start - 72*3600 + 2},
			} {
				if (tencentReceiptReader{s}).Lookup(t.Context(), bad) != TencentDeliveryUnknown || calls != 1 {
					t.Fatal("invalid linkage contacted transport")
				}
			}
		})
	}
}
