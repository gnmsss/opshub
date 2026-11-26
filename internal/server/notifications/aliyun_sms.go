package notifications

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
)

const aliyunSMSHost = "dysmsapi.aliyuncs.com"

type aliyunSMS struct {
	config aliyunConfig
	client *http.Client
	now    func() time.Time
	nonce  func() (string, error)
}

// NewAliyunSMS freezes the saved draft; there is no public endpoint or transport
// override. This adapter is deliberately not registered in Dispatcher.
func NewAliyunSMS(raw json.RawMessage) (Sender, error) {
	canonical, e := ValidateConfig("aliyun_sms", raw)
	if e != nil {
		return nil, ErrConfig
	}
	defer clear(canonical)
	var c aliyunConfig
	if json.Unmarshal(canonical, &c) != nil || !pattern(`^[A-Za-z0-9]{1,128}$`, c.ID) {
		return nil, ErrConfig
	}
	tr := &http.Transport{Proxy: nil, DialContext: aliyunDial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: aliyunSMSHost}, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384}
	return &aliyunSMS{config: c, client: &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, now: time.Now, nonce: func() (string, error) {
		b := make([]byte, 16)
		if _, e := io.ReadFull(rand.Reader, b); e != nil {
			return "", e
		}
		return hex.EncodeToString(b), nil
	}}, nil
}
func aliyunEscape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
func aliyunQuery(values map[string]string) string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, aliyunEscape(k)+"="+aliyunEscape(values[k]))
	}
	return strings.Join(pairs, "&")
}
func aliyunHash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func aliyunAuthorization(id, secret, query string, headers map[string]string) string {
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var lines strings.Builder
	for _, k := range keys {
		lines.WriteString(k + ":" + strings.TrimSpace(headers[k]) + "\n")
	}
	signed := strings.Join(keys, ";")
	canonical := "POST\n/\n" + query + "\n" + lines.String() + "\n" + signed + "\n" + aliyunHash(nil)
	toSign := "ACS3-HMAC-SHA256\n" + aliyunHash([]byte(canonical))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(toSign))
	return "ACS3-HMAC-SHA256 Credential=" + id + ",SignedHeaders=" + signed + ",Signature=" + hex.EncodeToString(mac.Sum(nil))
}

type AliyunAcceptedIdentity struct {
	BizID, OutID, RecipientSHA256    string `json:"-"`
	RequestStartedAt, AcknowledgedAt int64  `json:"-"`
}

type aliyunIdentityAttempt struct {
	sender   *aliyunSMS
	identity *AliyunAcceptedIdentity
}

func (a aliyunIdentityAttempt) Send(ctx context.Context, m Message) (Result, error) {
	return a.sender.send(ctx, m, a.identity)
}

func OneAliyunAttemptWithIdentity(ctx context.Context, sender Sender, m Message, timeout time.Duration) (Result, *AliyunAcceptedIdentity) {
	a, ok := sender.(*aliyunSMS)
	if !ok || a == nil || len(a.config.Phones) != 1 {
		return Result{NotAttempted}, nil
	}
	var identity AliyunAcceptedIdentity
	r, e := OneAttempt(ctx, aliyunIdentityAttempt{a, &identity}, m, timeout)
	if e != nil || r.State != Accepted {
		return r, nil
	}
	if identity.BizID == "" {
		return Result{Unknown}, nil
	}
	return r, &identity
}

func (a *aliyunSMS) Send(ctx context.Context, message Message) (Result, error) {
	return a.send(ctx, message, nil)
}

func (a *aliyunSMS) send(ctx context.Context, message Message, identity *AliyunAcceptedIdentity) (Result, error) {
	if message.Provider != "aliyun_sms" || len(message.Payload) != 0 || ctx.Err() != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	nonce, e := a.nonce()
	if e != nil || !pattern(`^[A-Za-z0-9-]{1,128}$`, nonce) {
		return Result{NotAttempted}, ErrAttempt
	}
	params, e := json.Marshal(a.config.Params)
	if e != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	values := map[string]string{"PhoneNumbers": strings.Join(a.config.Phones, ","), "SignName": a.config.Sign, "TemplateCode": a.config.Template, "TemplateParam": string(params)}
	outID := ""
	if identity != nil {
		var token [16]byte
		if _, e := rand.Read(token[:]); e != nil {
			return Result{NotAttempted}, ErrAttempt
		}
		outID = hex.EncodeToString(token[:])
		values["OutId"] = outID
	}
	query := aliyunQuery(values)
	requestAt := a.now()
	headers := map[string]string{"host": aliyunSMSHost, "x-acs-action": "SendSms", "x-acs-content-sha256": aliyunHash(nil), "x-acs-date": requestAt.UTC().Format("2006-01-02T15:04:05Z"), "x-acs-signature-nonce": nonce, "x-acs-version": "2017-05-25"}
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(call, http.MethodPost, "https://"+aliyunSMSHost+"/?"+query, nil)
	if e != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	for k, v := range headers {
		if k != "host" {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("Authorization", aliyunAuthorization(a.config.ID, a.config.Secret, query, headers))
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	if call.Err() != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	response, e := a.client.Do(req)
	if e != nil {
		if response != nil && response.Body != nil {
			response.Body.Close()
		}
		return Result{Unknown}, ErrAttempt
	}
	defer response.Body.Close()
	body, e := io.ReadAll(io.LimitReader(response.Body, 65537))
	defer clear(body)
	if e != nil || call.Err() != nil || len(body) > 65536 || response.StatusCode != http.StatusOK {
		return Result{Unknown}, ErrAttempt
	}
	var receipt struct {
		Code      string `json:"Code"`
		RequestID string `json:"RequestId"`
		BizID     string `json:"BizId"`
		Message   string `json:"Message"`
	}
	// Ambiguous duplicate JSON is never proof of provider acceptance.
	d := json.NewDecoder(strings.NewReader(string(body)))
	if !scanJSON(d, 0) || d.Decode(new(any)) != io.EOF {
		return Result{Unknown}, ErrAttempt
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		return Result{Unknown}, ErrAttempt
	}
	for k := range fields {
		if k != "Code" && k != "RequestId" && k != "BizId" && k != "Message" {
			return Result{Unknown}, ErrAttempt
		}
	}
	strict := json.NewDecoder(strings.NewReader(string(body)))
	strict.DisallowUnknownFields()
	if strict.Decode(&receipt) != nil {
		return Result{Unknown}, ErrAttempt
	}
	safeID := func(s string) bool { return pattern(`^[A-Za-z0-9_-]{1,128}$`, s) }
	// The original BizId (not RequestId) can contain a literal caret.
	if receipt.Code == "OK" && safeID(receipt.RequestID) && validAliyunBizID(receipt.BizID) {
		if identity != nil {
			ack := a.now()
			if requestAt.Unix() <= 0 || ack.Before(requestAt) || ack.Unix()-requestAt.Unix() > 10 || call.Err() != nil {
				return Result{Unknown}, ErrAttempt
			}
			*identity = AliyunAcceptedIdentity{BizID: receipt.BizID, OutID: outID, RecipientSHA256: aliyunRecipientCommitment(a.config.Phones[0]),
				RequestStartedAt: requestAt.Unix(), AcknowledgedAt: ack.Unix()}
		}
		return Result{Accepted}, nil
	}
	if safeID(receipt.RequestID) {
		switch receipt.Code {
		case "isv.MOBILE_NUMBER_ILLEGAL", "isv.SMS_TEMPLATE_ILLEGAL", "isv.SMS_SIGNATURE_ILLEGAL", "isv.TEMPLATE_MISSING_PARAMETERS", "isv.INVALID_PARAMETERS", "isv.BUSINESS_LIMIT_CONTROL", "isv.AMOUNT_NOT_ENOUGH":
			return Result{Rejected}, nil
		}
	}
	return Result{Unknown}, ErrAttempt
}

func aliyunPublicIP(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "64:ff9b::/96", "64:ff9b:1::/48"} {
		if netip.MustParsePrefix(p).Contains(ip) {
			return false
		}
	}
	return true
}
func aliyunDial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" || address != aliyunSMSHost+":443" {
		return nil, ErrAttempt
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", aliyunSMSHost)
	if e != nil || len(ips) == 0 || len(ips) > 64 {
		return nil, ErrAttempt
	}
	for _, ip := range ips {
		if !aliyunPublicIP(ip) {
			return nil, ErrAttempt
		}
	}
	// One validated IP, one dial attempt. TLS still verifies the fixed DNS name.
	c, e := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(ips[0].String(), "443"))
	if e != nil {
		return nil, ErrAttempt
	}
	return c, nil
}
