package notifications

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const feishuBotHost = "open.feishu.cn"

type feishuBot struct {
	token, secret string
	client        *http.Client
	now           func() time.Time
}

// NewFeishuBot freezes a signed text-only configuration; it is not registered
// with the production dispatcher and exposes no transport override.
func NewFeishuBot(raw json.RawMessage) (Sender, error) {
	b, e := ValidateConfig("feishu", raw)
	if e != nil {
		return nil, ErrConfig
	}
	defer clear(b)
	var c feishuConfig
	if json.Unmarshal(b, &c) != nil {
		return nil, ErrConfig
	}
	tr := &http.Transport{Proxy: nil, DialContext: feishuBotDial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: feishuBotHost}, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 16384, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	return &feishuBot{token: c.Token, secret: c.Secret, now: time.Now, client: &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func feishuText(raw []byte) (string, bool) {
	if len(raw) == 0 || len(raw) > 16384 || !utf8.Valid(raw) {
		return "", false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if !scanJSON(d, 0) || d.Decode(new(any)) != io.EOF {
		return "", false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 1 {
		return "", false
	}
	b, ok := fields["text"]
	if !ok {
		return "", false
	}
	var s string
	if json.Unmarshal(b, &s) != nil || len(s) == 0 || len(s) > 2048 || strings.TrimSpace(s) == "" || strings.ContainsAny(s, "<>") {
		return "", false
	}
	for _, r := range s {
		if r == unicode.ReplacementChar || (unicode.IsControl(r) && r != '\n') {
			return "", false
		}
	}
	return s, true
}
func feishuSign(timestamp, secret string) string {
	m := hmac.New(sha256.New, []byte(timestamp+"\n"+secret))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}
func (f *feishuBot) Send(ctx context.Context, m Message) (Result, error) {
	if ctx.Err() != nil || m.Provider != "feishu" {
		return Result{NotAttempted}, ErrAttempt
	}
	text, ok := feishuText(m.Payload)
	if !ok {
		return Result{NotAttempted}, ErrAttempt
	}
	timestamp := strconv.FormatInt(f.now().Unix(), 10)
	payload := struct {
		Type    string `json:"msg_type"`
		Content struct {
			Text string `json:"text"`
		} `json:"content"`
		Timestamp string `json:"timestamp"`
		Sign      string `json:"sign"`
	}{Type: "text", Timestamp: timestamp, Sign: feishuSign(timestamp, f.secret)}
	payload.Content.Text = text
	body, e := json.Marshal(payload)
	if e != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	defer clear(body)
	// The platform limit applies to the final JSON including signature and escaping.
	if len(body) > 20_000 {
		return Result{NotAttempted}, ErrAttempt
	}
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(call, "POST", "https://"+feishuBotHost+"/open-apis/bot/v2/hook/"+f.token, bytes.NewReader(body))
	if e != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if call.Err() != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	r, e := f.client.Do(req)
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
	state := feishuReceipt(b)
	if state != Accepted {
		return Result{state}, ErrAttempt
	}
	return Result{Accepted}, nil
}

func feishuReceipt(b []byte) string {
	if !utf8.Valid(b) {
		return Unknown
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if !scanJSON(d, 0) || d.Decode(new(any)) != io.EOF {
		return Unknown
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil {
		return Unknown
	}
	var code int
	var msg string
	if json.Unmarshal(fields["code"], &code) != nil || json.Unmarshal(fields["msg"], &msg) != nil {
		return Unknown
	}
	var data map[string]json.RawMessage
	emptyData := json.Unmarshal(fields["data"], &data) == nil && data != nil && len(data) == 0
	if code != 0 {
		// Only the official pre-send validation envelopes are terminal.
		var expected string
		switch code {
		case 19021:
			expected = "sign match fail or timestamp is not within one hour from current time"
		case 19022:
			expected = "Ip Not Allowed"
		case 19024:
			expected = "Key Words Not Found"
		case 9499:
			if len(fields) == 3 && emptyData && msg == "Bad Request" {
				return Rejected
			}
		}
		if expected != "" && len(fields) == 2 && msg == expected {
			return Rejected
		}
		return Unknown
	}
	for k := range fields {
		switch k {
		case "code", "msg", "data", "StatusCode", "StatusMessage":
		default:
			return Unknown
		}
	}
	if msg != "success" || !emptyData {
		return Unknown
	}
	if v, ok := fields["StatusCode"]; ok {
		if json.Unmarshal(v, &code) != nil || code != 0 {
			return Unknown
		}
	}
	if v, ok := fields["StatusMessage"]; ok {
		if json.Unmarshal(v, &msg) != nil || msg != "success" {
			return Unknown
		}
	}
	return Accepted
}
func feishuBotDial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" || address != feishuBotHost+":443" {
		return nil, ErrAttempt
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", feishuBotHost)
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
