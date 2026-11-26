package notifications

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestAliyunBizIDAcceptance(t *testing.T) {
	const requestID = "REQ-85cb0bb7-1234-4111-abcd-0123456789ef"
	for _, tc := range []struct {
		name, request, biz, want string
	}{
		{"documented_numeric_caret", requestID, "123456789^0", Accepted},
		{"legacy_plain", requestID, "opaque-id_1", Accepted},
		{"max_bounded_caret", requestID, strings.Repeat("1", 126) + "^0", Accepted},
		{"request_id_unchanged", "12^0", "123456789^0", Unknown},
		{"oversize_caret", requestID, strings.Repeat("1", 127) + "^0", Unknown},
		{"extra_caret", requestID, "123^^0", Unknown},
		{"missing_component", requestID, "123^", Unknown},
		{"not_numeric_caret", requestID, "123^b", Unknown},
		{"injected_delimiter", requestID, "123^0/1", Unknown},
		{"whitespace", requestID, " 123^0", Unknown},
		{"control_byte", requestID, "123^0\n", Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]string{
				"Code": "OK", "RequestId": tc.request, "BizId": tc.biz, "Message": "SYNTHETIC_PROVIDER_BODY",
			})
			if err != nil {
				t.Fatal("cannot encode fixture")
			}
			a := aliyunFixture(t)
			n := 0
			a.client.Transport = aliyunFakeRT(func(*http.Request) (*http.Response, error) {
				n++
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
			})
			got, err := a.Send(context.Background(), Message{Provider: "aliyun_sms"})
			if got != (Result{State: tc.want}) || n != 1 {
				t.Fatalf("classification got %q; expected %q, attempts=%d", got.State, tc.want, n)
			}
			if tc.want == Accepted && err != nil || tc.want == Unknown && err != ErrAttempt {
				t.Fatal("must not expose provider data")
			}
		})
	}
}
