package notifications

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"
)

const tencentRecordAction = "DescribeSendRecordList"
const tencentRecordLimit = 50

type SMSDeliveryEvidence string

type TencentDeliveryEvidence = SMSDeliveryEvidence

const (
	SMSDeliveryUnknown SMSDeliveryEvidence = "unconfirmed"
	SMSDeliveryPending SMSDeliveryEvidence = "provider_processing"
	SMSDeliverySuccess SMSDeliveryEvidence = "provider_reported_delivered"
	SMSDeliveryFailure SMSDeliveryEvidence = "provider_reported_failed"

	TencentDeliveryUnknown = SMSDeliveryUnknown
	TencentDeliveryPending = SMSDeliveryPending
	TencentDeliverySuccess = SMSDeliverySuccess
	TencentDeliveryFailure = SMSDeliveryFailure
)

// Lookup-only capability: no Send, queue consumption, custom endpoint, or
// configurable transport. No production caller is enabled by default.
type TencentSMSReceiptLookup interface {
	Lookup(context.Context, TencentAcceptedIdentity) TencentDeliveryEvidence
}

type tencentReceiptReader struct{ adapter *tencentSMS }

func NewTencentSMSReceiptLookup(config json.RawMessage) (TencentSMSReceiptLookup, error) {
	s, err := NewTencentSMS(config)
	if err != nil {
		return nil, ErrConfig
	}
	a := s.(*tencentSMS)
	if len(a.config.Phones) != 1 {
		return nil, ErrConfig
	}
	return tencentReceiptReader{a}, nil
}

func tencentRecipientCommitment(e164 string) string {
	h := sha256.Sum256([]byte("opshub:tencent-recipient:v1\x00" + e164))
	return hex.EncodeToString(h[:])
}

func (r tencentReceiptReader) Lookup(ctx context.Context, original TencentAcceptedIdentity) TencentDeliveryEvidence {
	t := r.adapter
	if ctx.Err() != nil || len(t.config.Phones) != 1 || original.App != t.config.App ||
		!pattern(`^[A-Za-z0-9_:-]{1,128}$`, original.Serial) {
		return TencentDeliveryUnknown
	}
	phone := "+86" + t.config.Phones[0]
	if subtle.ConstantTimeCompare([]byte(tencentRecipientCommitment(phone)), []byte(original.RecipientSHA256)) != 1 {
		return TencentDeliveryUnknown
	}
	now := t.now()
	start, end := original.RequestStartedAt, original.AcknowledgedAt
	if start <= 1 || start > end || end > now.Unix() || now.Unix()-start >= 72*3600 || end-start > 10 {
		return TencentDeliveryUnknown
	}
	begin := start
	if begin == end {
		// Some providers require a positive interval; a same-serial row
		// outside the original exact span is still ineligible below.
		begin--
	}
	body, err := json.Marshal(struct {
		Phone  string `json:"PhoneNumber"`
		App    string `json:"SmsSdkAppId"`
		Start  int64  `json:"BeginTime"`
		End    int64  `json:"EndTime"`
		Limit  int    `json:"Limit"`
		Offset int    `json:"Offset"`
	}{phone, original.App, begin, end, tencentRecordLimit, 0})
	if err != nil {
		return TencentDeliveryUnknown
	}
	defer clear(body)
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(call, http.MethodPost, "https://"+tencentSMSHost+"/", bytes.NewReader(body))
	if err != nil {
		return TencentDeliveryUnknown
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-TC-Action", tencentRecordAction)
	req.Header.Set("X-TC-Version", "2021-01-11")
	req.Header.Set("X-TC-Region", t.config.Region)
	req.Header.Set("X-TC-Timestamp", strconv.FormatInt(now.Unix(), 10))
	req.Header.Set("Authorization", tencentAuthorizationAction(t.config.ID, t.config.Secret, tencentRecordAction, now, body))
	response, err := t.client.Do(req)
	if err != nil || response == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return TencentDeliveryUnknown
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 131073))
	defer clear(raw)
	if err != nil || call.Err() != nil || response.StatusCode != http.StatusOK || len(raw) > 131072 {
		return TencentDeliveryUnknown
	}
	return tencentReceiptPage(raw, original, phone, begin, now.Unix())
}

func tencentReceiptPage(raw []byte, original TencentAcceptedIdentity, phone string, begin, now int64) TencentDeliveryEvidence {
	d := json.NewDecoder(bytes.NewReader(raw))
	if !scanJSON(d, 0) || d.Decode(new(any)) != io.EOF {
		return TencentDeliveryUnknown
	}
	top, ok := smsExactObject(raw, []string{"Response"})
	if !ok || len(top) != 1 {
		return TencentDeliveryUnknown
	}
	fields, ok := smsExactObject(top["Response"], []string{"RequestId", "TotalCount", "SendRecordSet"})
	if !ok || len(fields) != 3 {
		return TencentDeliveryUnknown
	}
	var count *int
	var req string
	var records []json.RawMessage
	if json.Unmarshal(fields["RequestId"], &req) != nil || !pattern(`^[A-Za-z0-9_-]{1,128}$`, req) ||
		json.Unmarshal(fields["TotalCount"], &count) != nil || count == nil ||
		json.Unmarshal(fields["SendRecordSet"], &records) != nil || records == nil ||
		*count != len(records) || *count >= tencentRecordLimit {
		// Do not page into a moving history. A full/truncated page, even
		// with a tempting match, is not complete confirmation.
		return TencentDeliveryUnknown
	}
	matches := 0
	state := TencentDeliveryUnknown
	for _, rawRow := range records {
		f, ok := smsExactObject(rawRow, []string{"PhoneNumber", "SerialNo", "SendStatus", "RequestCode", "StatusCode", "IsoCode", "Content", "SendTime", "UserReceiveTime"})
		var row struct {
			Phone    string  `json:"PhoneNumber"`
			Serial   string  `json:"SerialNo"`
			Request  string  `json:"RequestCode"`
			Code     *string `json:"StatusCode"`
			Status   int     `json:"SendStatus"`
			Sent     int64   `json:"SendTime"`
			Received *int64  `json:"UserReceiveTime"`
		}
		if !ok || len(f) < 7 || json.Unmarshal(rawRow, &row) != nil || row.Phone != phone || row.Serial == "" ||
			row.Sent < begin || row.Sent > original.AcknowledgedAt || row.Code == nil || row.Received == nil ||
			row.Status < 1 || row.Status > 4 || row.Request == "" {
			return TencentDeliveryUnknown
		}
		if row.Serial != original.Serial {
			continue
		}
		matches++
		if matches != 1 || row.Sent < original.RequestStartedAt || row.Request != "Ok" {
			return TencentDeliveryUnknown
		}
		switch {
		case row.Status == 2 && *row.Code == "DELIVRD" && *row.Received >= row.Sent && *row.Received <= now:
			state = TencentDeliverySuccess
		case row.Status == 3 && *row.Code == "" && *row.Received == 0:
			state = TencentDeliveryPending
		case row.Status == 4 && *row.Code != "" && *row.Code != "DELIVRD" && *row.Received == 0:
			state = TencentDeliveryFailure
		}
	}
	return state
}
