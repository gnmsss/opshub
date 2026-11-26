package smsreceipt

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// These built-in minimized JSON examples verify provider wire paths. Only the
// exact fictional constants below are decoded. This is not a vendor parser.
func TestProviderReceiptWireExamples(t *testing.T) {
	const sent = fixtureStart + 60
	const received = sent + 40
	const observed = sent + 60
	t.Run("AliyunStringTotalAndNestedDetails", func(t *testing.T) {
		const example = `{
			"Code":"OK","TotalCount":"1","Message":"DUMMY_ALI_PROVIDER_FREE_TEXT",
			"SmsSendDetailDTOs":{"SmsSendDetailDTO":[
				{"PhoneNum":"12025550104","SendDate":"2030-01-01 08:01:00",
				 "ReceiveDate":"2030-01-01 08:01:40","SendStatus":3,"ErrCode":"DELIVERED",
				 "Content":"DUMMY_ALI_BODY"}
			]}
		}`
		var wire struct {
			Code, TotalCount  string
			SmsSendDetailDTOs struct {
				SmsSendDetailDTO []struct {
					PhoneNum, SendDate, ReceiveDate, ErrCode string
					SendStatus                               uint8
				}
			}
		}
		if json.Unmarshal([]byte(example), &wire) != nil || wire.Code != "OK" || wire.TotalCount != "1" || len(wire.SmsSendDetailDTOs.SmsSendDetailDTO) != 1 {
			t.Fatal("unexpected synthetic Aliyun envelope")
		}
		v := wire.SmsSendDetailDTOs.SmsSendDetailDTO[0]
		const layout = "2006-01-02 15:04:05"
		start, e1 := time.ParseInLocation(layout, v.SendDate, fixtureDateZone)
		end, e2 := time.ParseInLocation(layout, v.ReceiveDate, fixtureDateZone)
		if e1 != nil || e2 != nil || start.Unix() != sent || end.Unix() != received ||
			v.PhoneNum != "12025550104" || v.ErrCode != "DELIVERED" {
			t.Fatal("unexpected synthetic Aliyun observation")
		}
		a := fixtureAttempt{scope: fixtureScope{provider: aliyun, account: 1, recipient: 1, reference: 1},
			prior: confirmedAccepted, sent: sent, accepted: sent + 1}
		q, ok := receiptQuery(a, observed)
		if !ok {
			t.Fatal("synthetic Aliyun request scope")
		}
		// BizId is only in the frozen trusted query context, not in a row.
		pages := []fixturePage{{query: q, ok: true, number: 1, size: 1, total: 1,
			rows: []fixtureRow{{recipient: 1, sent: start.Unix(), received: end.Unix(), code: v.SendStatus, carrier: carrierSuccess}}}}
		got := assessFixtureReceipt(a, observed, fixturePrior{}, pages)
		if got != (receiptAssessment{delivered, delivered}) {
			t.Fatal("synthetic Aliyun wire example did not give the expected evidence")
		}
		assertOnlyOutcomeEnums(t, got)
	})
	t.Run("TencentIntegerTotalAndNestedRecords", func(t *testing.T) {
		const example = `{"Response":{"TotalCount":1,"SendRecordSet":[
			{"PhoneNumber":"+12025550104","SerialNo":"SYNTHETIC-TC-1",
			 "SendTime":1893456060,"UserReceiveTime":1893456100,
			 "SendStatus":2,"RequestCode":"Ok","StatusCode":"DELIVRD",
			 "Content":"DUMMY_TC_BODY","IsoCode":"DUMMY_TC_PROVIDER_FREE_TEXT"}
		]}}`
		var wire struct {
			Response struct {
				TotalCount    int
				SendRecordSet []struct {
					PhoneNumber, SerialNo, RequestCode, StatusCode string
					SendTime, UserReceiveTime                      int64
					SendStatus                                     uint8
				}
			}
		}
		if json.Unmarshal([]byte(example), &wire) != nil || wire.Response.TotalCount != 1 || len(wire.Response.SendRecordSet) != 1 {
			t.Fatal("unexpected synthetic Tencent envelope")
		}
		v := wire.Response.SendRecordSet[0]
		if v.PhoneNumber != "+12025550104" || v.SerialNo != "SYNTHETIC-TC-1" ||
			v.SendTime != sent || v.UserReceiveTime != received || v.RequestCode != "Ok" || v.StatusCode != "DELIVRD" {
			t.Fatal("unexpected synthetic Tencent observation")
		}
		a := fixtureAttempt{scope: fixtureScope{provider: tencent, account: 1, app: 1, region: 1, recipient: 1, reference: 1},
			prior: confirmedAccepted, sent: sent, accepted: sent + 1}
		q, ok := receiptQuery(a, observed)
		if !ok || q.end >= v.UserReceiveTime {
			t.Fatal("synthetic Tencent send range should not bound the later receive time")
		}
		pages := []fixturePage{{query: q, ok: true, offset: 0, size: 1, total: wire.Response.TotalCount,
			rows: []fixtureRow{{recipient: 1, reference: 1, sent: v.SendTime, received: v.UserReceiveTime,
				code: v.SendStatus, requestAccepted: true, carrier: carrierSuccess}}}}
		got := assessFixtureReceipt(a, observed, fixturePrior{}, pages)
		if got != (receiptAssessment{delivered, delivered}) {
			t.Fatal("synthetic Tencent wire example did not give the expected evidence")
		}
		assertOnlyOutcomeEnums(t, got)
	})
}

// Result has no representation for original or masked recipient, message
// body, provider free-form data, or raw payload: only two finite enums.
func assertOnlyOutcomeEnums(t *testing.T, got receiptAssessment) {
	t.Helper()
	shape := reflect.TypeOf(got)
	if shape.NumField() != 2 ||
		shape.Field(0).Type != reflect.TypeOf(noConfirmation) ||
		shape.Field(1).Type != reflect.TypeOf(noConfirmation) {
		t.Fatal("synthetic outcome must not expose evidence inputs")
	}
}
