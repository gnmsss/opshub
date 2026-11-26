package notifications

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const aliyunReceiptAction = "QuerySendDetails"

type AliyunSMSReceiptLookup interface {
	Lookup(context.Context, AliyunAcceptedIdentity) SMSDeliveryEvidence
}
type aliyunReceiptReader struct{ adapter *aliyunSMS }

func NewAliyunSMSReceiptLookup(raw json.RawMessage) (AliyunSMSReceiptLookup, error) {
	s, err := NewAliyunSMS(raw)
	if err != nil {
		return nil, ErrConfig
	}
	a := s.(*aliyunSMS)
	if len(a.config.Phones) != 1 {
		return nil, ErrConfig
	}
	return aliyunReceiptReader{a}, nil
}
func validAliyunBizID(s string) bool {
	return pattern(`^[A-Za-z0-9_-]{1,128}$`, s) || len(s) <= 128 && pattern(`^[0-9]+\^[0-9]+$`, s)
}
func aliyunRecipientCommitment(phone string) string {
	return aliyunHash([]byte("opshub:aliyun-domestic-recipient:v1\x00+86" + phone))
}

// The API does not specify its calendar timezone. Require UTC and UTC+8 to
// agree across the original request interval; never guess or widen the day.
func aliyunReceiptDay(start, end int64, now time.Time) string {
	if start <= 0 || start > end || end > now.Unix() || end-start > 10 || now.Unix()-start >= 30*24*3600 {
		return ""
	}
	cn := time.FixedZone("UTC+08", 8*3600)
	utcStart, utcEnd := time.Unix(start, 0).UTC(), time.Unix(end, 0).UTC()
	day := utcStart.Format("20060102")
	if utcEnd.Format("20060102") != day || utcStart.In(cn).Format("20060102") != day || utcEnd.In(cn).Format("20060102") != day {
		return ""
	}
	if day < now.UTC().AddDate(0, 0, -29).Format("20060102") || day < now.In(cn).AddDate(0, 0, -29).Format("20060102") {
		return ""
	}
	return day
}

func (r aliyunReceiptReader) Lookup(ctx context.Context, v AliyunAcceptedIdentity) SMSDeliveryEvidence {
	a := r.adapter
	unknown := SMSDeliveryUnknown
	if ctx.Err() != nil || len(a.config.Phones) != 1 || !validAliyunBizID(v.BizID) || !pattern(`^[0-9a-f]{32}$`, v.OutID) {
		return unknown
	}
	phone := a.config.Phones[0]
	if subtle.ConstantTimeCompare([]byte(aliyunRecipientCommitment(phone)), []byte(v.RecipientSHA256)) != 1 {
		return unknown
	}
	now := a.now()
	day := aliyunReceiptDay(v.RequestStartedAt, v.AcknowledgedAt, now)
	if day == "" {
		return unknown
	}
	nonce, err := a.nonce()
	if err != nil || !pattern(`^[A-Za-z0-9-]{1,128}$`, nonce) {
		return unknown
	}
	query := aliyunQuery(map[string]string{"PhoneNumber": phone, "BizId": v.BizID, "SendDate": day, "PageSize": "50", "CurrentPage": "1"})
	headers := map[string]string{"host": aliyunSMSHost, "x-acs-action": aliyunReceiptAction, "x-acs-content-sha256": aliyunHash(nil),
		"x-acs-date": now.UTC().Format("2006-01-02T15:04:05Z"), "x-acs-signature-nonce": nonce, "x-acs-version": "2017-05-25"}
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(call, http.MethodPost, "https://"+aliyunSMSHost+"/?"+query, nil)
	if err != nil {
		return unknown
	}
	for k, val := range headers {
		if k != "host" {
			req.Header.Set(k, val)
		}
	}
	req.Header.Set("Authorization", aliyunAuthorization(a.config.ID, a.config.Secret, query, headers))
	req.Header.Set("Accept", "application/json")
	req.GetBody = nil
	resp, err := a.client.Do(req)
	if err != nil || resp == nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return unknown
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 131073))
	defer clear(raw)
	if err != nil || call.Err() != nil || resp.StatusCode != http.StatusOK || len(raw) > 131072 {
		return unknown
	}
	return aliyunReceiptPage(raw, phone, day, v.OutID, a.config.Template, v.RequestStartedAt, v.AcknowledgedAt, now.Unix())
}

func aliyunReceiptPage(raw []byte, phone, day, outID, template string, start, end, now int64) SMSDeliveryEvidence {
	unknown := SMSDeliveryUnknown
	d := json.NewDecoder(bytes.NewReader(raw))
	if !scanJSON(d, 0) || d.Decode(new(any)) != io.EOF {
		return unknown
	}
	o, ok := smsExactObject(raw, []string{"Code", "Message", "RequestId", "TotalCount", "SmsSendDetailDTOs"})
	if !ok {
		return unknown
	}
	var code, id, total string
	if json.Unmarshal(o["Code"], &code) != nil || code != "OK" || json.Unmarshal(o["RequestId"], &id) != nil ||
		!pattern(`^[A-Za-z0-9_-]{1,128}$`, id) || json.Unmarshal(o["TotalCount"], &total) != nil {
		return unknown
	}
	n, err := strconv.Atoi(total)
	if err != nil || strconv.Itoa(n) != total || n < 1 || n >= 50 {
		return unknown
	}
	set, ok := smsExactObject(o["SmsSendDetailDTOs"], []string{"SmsSendDetailDTO"})
	var records []json.RawMessage
	if !ok || json.Unmarshal(set["SmsSendDetailDTO"], &records) != nil || len(records) != n {
		return unknown
	}
	matches := 0
	result := unknown
	for _, rawRow := range records {
		_, ok := smsExactObject(rawRow, []string{"ErrCode", "TemplateCode", "OutId", "ReceiveDate", "SendDate", "PhoneNum", "Content", "SendStatus", "SkuCode", "ServiceItemStatus"})
		var row struct {
			Phone    string `json:"PhoneNum"`
			OutID    string `json:"OutId"`
			Sent     string `json:"SendDate"`
			Got      string `json:"ReceiveDate"`
			Code     string `json:"ErrCode"`
			Template string `json:"TemplateCode"`
			State    int    `json:"SendStatus"`
		}
		if !ok || json.Unmarshal(rawRow, &row) != nil || row.Phone != phone || row.State < 1 || row.State > 3 {
			return unknown
		}
		if row.OutID != outID {
			continue
		}
		matches++
		sent, err := time.Parse("2006-01-02 15:04:05", row.Sent)
		if matches != 1 || err != nil || sent.Format("20060102") != day || row.Template != "" && row.Template != template {
			return unknown
		}
		// Aliyun does not specify display timezone. Exactly one
		// interpretation must land inside the original send interval.
		var adjustment int64
		plausible := 0
		for _, offset := range []int64{0, -8 * 3600} {
			ts := sent.Unix() + offset
			if ts >= start && ts <= end {
				plausible++
				adjustment = offset
			}
		}
		if plausible != 1 {
			return unknown
		}
		received, timeErr := time.Parse("2006-01-02 15:04:05", row.Got)
		validReceiptTime := timeErr == nil && !received.Before(sent) && received.Unix()+adjustment <= now
		switch {
		case row.State == 1 && row.Code != "DELIVERED" && row.Got == "":
			result = SMSDeliveryPending
		case row.State == 2 && strings.TrimSpace(row.Code) != "" && row.Code != "DELIVERED" && (row.Got == "" || validReceiptTime):
			result = SMSDeliveryFailure
		case row.State == 3 && row.Code == "DELIVERED" && validReceiptTime:
			result = SMSDeliverySuccess
		}
	}
	return result
}
