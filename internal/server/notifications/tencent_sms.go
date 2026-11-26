package notifications

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const tencentSMSHost = "sms.tencentcloudapi.com"

type tencentSMS struct {
	config tencentConfig
	client *http.Client
	now    func() time.Time
}

// NewTencentSMS creates an unregistered, single-attempt adapter. No destination
// or transport override is exposed to callers.
func NewTencentSMS(raw json.RawMessage) (Sender, error) {
	b, e := ValidateConfig("tencent_sms", raw)
	if e != nil {
		return nil, ErrConfig
	}
	defer clear(b)
	var c tencentConfig
	if json.Unmarshal(b, &c) != nil || !pattern(`^[A-Za-z0-9]{1,128}$`, c.ID) {
		return nil, ErrConfig
	}
	tr := &http.Transport{Proxy: nil, DialContext: tencentDial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: tencentSMSHost}, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384, ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	return &tencentSMS{config: c, now: time.Now, client: &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func tencentMAC(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return m.Sum(nil)
}
func tencentAuthorization(id, secret string, now time.Time, body []byte) string {
	return tencentAuthorizationAction(id, secret, "SendSms", now, body)
}

func tencentAuthorizationAction(id, secret, action string, now time.Time, body []byte) string {
	date := now.UTC().Format("2006-01-02")
	scope := date + "/sms/tc3_request"
	signed := "content-type;host;x-tc-action"
	canonical := "POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:" + tencentSMSHost + "\nx-tc-action:" + strings.ToLower(action) + "\n\n" + signed + "\n" + aliyunHash(body)
	str := "TC3-HMAC-SHA256\n" + strconv.FormatInt(now.Unix(), 10) + "\n" + scope + "\n" + aliyunHash([]byte(canonical))
	k1 := tencentMAC([]byte("TC3"+secret), date)
	defer clear(k1)
	k2 := tencentMAC(k1, "sms")
	defer clear(k2)
	k3 := tencentMAC(k2, "tc3_request")
	defer clear(k3)
	return "TC3-HMAC-SHA256 Credential=" + id + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + hex.EncodeToString(tencentMAC(k3, str))
}

// TencentAcceptedIdentity is an ephemeral, single-recipient submission
// witness, not delivery evidence. Do not expose it on the generic Result.
type TencentAcceptedIdentity struct {
	App, Serial, RecipientSHA256     string `json:"-"`
	RequestStartedAt, AcknowledgedAt int64  `json:"-"`
}

type tencentEvidenceAttempt struct {
	sender   *tencentSMS
	identity *TencentAcceptedIdentity
}

func (a tencentEvidenceAttempt) Send(ctx context.Context, m Message) (Result, error) {
	return a.sender.send(ctx, m, a.identity)
}

// OneTencentAttemptWithIdentity does not accept other senders as evidence
// sources. It retains OneAttempt's uncertainty and timeout semantics.
func OneTencentAttemptWithIdentity(ctx context.Context, sender Sender, m Message, timeout time.Duration) (Result, *TencentAcceptedIdentity) {
	t, ok := sender.(*tencentSMS)
	if !ok || t == nil || len(t.config.Phones) != 1 {
		return Result{NotAttempted}, nil
	}
	var identity TencentAcceptedIdentity
	r, e := OneAttempt(ctx, tencentEvidenceAttempt{t, &identity}, m, timeout)
	if e != nil || r.State != Accepted {
		return r, nil
	}
	if identity.Serial == "" {
		return Result{Unknown}, nil
	}
	return r, &identity
}

func (t *tencentSMS) Send(ctx context.Context, m Message) (Result, error) {
	return t.send(ctx, m, nil)
}

func (t *tencentSMS) send(ctx context.Context, m Message, identity *TencentAcceptedIdentity) (Result, error) {
	if ctx.Err() != nil || m.Provider != "tencent_sms" || len(m.Payload) != 0 {
		return Result{NotAttempted}, ErrAttempt
	}
	phones := make([]string, len(t.config.Phones))
	for i, p := range t.config.Phones {
		phones[i] = "+86" + p
	}
	payload := struct {
		Phones   []string `json:"PhoneNumberSet"`
		App      string   `json:"SmsSdkAppId"`
		Sign     string   `json:"SignName"`
		Template string   `json:"TemplateId"`
		Params   []string `json:"TemplateParamSet"`
	}{phones, t.config.App, t.config.Sign, t.config.Template, t.config.Params}
	body, e := json.Marshal(payload)
	if e != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	defer clear(body)
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(call, "POST", "https://"+tencentSMSHost+"/", bytes.NewReader(body))
	if e != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	req.GetBody = nil
	now := t.now()
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-TC-Action", "SendSms")
	req.Header.Set("X-TC-Version", "2021-01-11")
	req.Header.Set("X-TC-Region", t.config.Region)
	req.Header.Set("X-TC-Timestamp", strconv.FormatInt(now.Unix(), 10))
	req.Header.Set("Authorization", tencentAuthorization(t.config.ID, t.config.Secret, now, body))
	if call.Err() != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	r, e := t.client.Do(req)
	if e != nil {
		if r != nil && r.Body != nil {
			r.Body.Close()
		}
		return Result{Unknown}, ErrAttempt
	}
	defer r.Body.Close()
	b, e := io.ReadAll(io.LimitReader(r.Body, 65537))
	defer clear(b)
	if e != nil || call.Err() != nil || len(b) > 65536 || r.StatusCode != 200 {
		return Result{Unknown}, ErrAttempt
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if !scanJSON(d, 0) || d.Decode(new(any)) != io.EOF {
		return Result{Unknown}, ErrAttempt
	}
	top, ok := smsExactObject(b, []string{"Response"})
	if !ok || len(top) != 1 {
		return Result{Unknown}, ErrAttempt
	}
	response, ok := smsExactObject(top["Response"], []string{"RequestId", "SendStatusSet"})
	if !ok || len(response) != 2 {
		return Result{Unknown}, ErrAttempt
	}
	var rid string
	if json.Unmarshal(response["RequestId"], &rid) != nil || !pattern(`^[A-Za-z0-9_-]{1,128}$`, rid) {
		return Result{Unknown}, ErrAttempt
	}
	var rows []json.RawMessage
	if json.Unmarshal(response["SendStatusSet"], &rows) != nil || len(rows) != len(phones) {
		return Result{Unknown}, ErrAttempt
	}
	expected := map[string]bool{}
	for _, p := range phones {
		expected[p] = true
	}
	accepted, rejected := 0, 0
	var serial string
	for _, raw := range rows {
		fields, ok := smsExactObject(raw, []string{"SerialNo", "PhoneNumber", "Fee", "SessionContext", "Code", "Message", "IsoCode"})
		if !ok {
			return Result{Unknown}, ErrAttempt
		}
		for _, required := range []string{"PhoneNumber", "Code"} {
			if _, ok := fields[required]; !ok {
				return Result{Unknown}, ErrAttempt
			}
		}
		var row struct {
			Serial  string `json:"SerialNo"`
			Phone   string `json:"PhoneNumber"`
			Fee     int    `json:"Fee"`
			Session string `json:"SessionContext"`
			Code    string `json:"Code"`
			Message string `json:"Message"`
			ISO     string `json:"IsoCode"`
		}
		if json.Unmarshal(raw, &row) != nil || !expected[row.Phone] || row.Fee < 0 {
			return Result{Unknown}, ErrAttempt
		}
		delete(expected, row.Phone)
		switch row.Code {
		case "Ok":
			if !pattern(`^[A-Za-z0-9_:-]{1,128}$`, row.Serial) {
				return Result{Unknown}, ErrAttempt
			}
			serial = row.Serial
			accepted++
		case "FailedOperation.TemplateParamSetNotMatchApprovedTemplate":
			if row.Serial != "" || row.Fee != 0 {
				return Result{Unknown}, ErrAttempt
			}
			rejected++
		default:
			return Result{Unknown}, ErrAttempt
		}
	}
	if len(expected) != 0 {
		return Result{Unknown}, ErrAttempt
	}
	if accepted == len(phones) {
		if identity != nil && len(phones) == 1 {
			done := t.now()
			end, start := done.Unix(), now.Unix()
			if call.Err() != nil || done.Before(now) || start <= 0 || end-start > 10 {
				return Result{Unknown}, ErrAttempt
			}
			// This low-entropy commitment must never be persisted in clear;
			// the internal caller seals it using attempt-bound AEAD.
			*identity = TencentAcceptedIdentity{App: t.config.App, Serial: serial, RecipientSHA256: tencentRecipientCommitment(phones[0]), RequestStartedAt: start, AcknowledgedAt: end}
		}
		return Result{Accepted}, nil
	}
	if rejected == len(phones) {
		return Result{Rejected}, nil
	}
	return Result{Unknown}, ErrAttempt
}
func smsExactObject(b []byte, allowed []string) (map[string]json.RawMessage, bool) {
	b = bytes.TrimSpace(b)
	var m map[string]json.RawMessage
	if len(b) == 0 || b[0] != '{' || json.Unmarshal(b, &m) != nil || m == nil {
		return nil, false
	}
	for k := range m {
		found := false
		for _, a := range allowed {
			if k == a {
				found = true
			}
		}
		if !found {
			return nil, false
		}
	}
	return m, true
}
func tencentDial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" || address != tencentSMSHost+":443" {
		return nil, ErrAttempt
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", tencentSMSHost)
	if e != nil || len(ips) == 0 || len(ips) > 64 {
		return nil, ErrAttempt
	}
	for _, ip := range ips {
		if ip.Zone() != "" || !aliyunPublicIP(ip) || (ip.Is6() && !ip.Is4In6() && !netip.MustParsePrefix("2000::/3").Contains(ip)) {
			return nil, ErrAttempt
		}
	}
	c, e := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(ips[0].String(), "443"))
	if e != nil {
		return nil, ErrAttempt
	}
	return c, nil
}
