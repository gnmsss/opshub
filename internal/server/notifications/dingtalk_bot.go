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
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const dingtalkBotHost = "oapi.dingtalk.com"

type dingtalkBot struct {
	token, secret string
	client        *http.Client
	now           func() time.Time
}

// NewDingTalkBot supports only an existing signed text webhook. It is not
// registered in the production dispatcher and exposes no network override.
func NewDingTalkBot(raw json.RawMessage) (Sender, error) {
	b, e := ValidateConfig("dingtalk", raw)
	if e != nil {
		return nil, ErrConfig
	}
	defer clear(b)
	var c dingtalkConfig
	if json.Unmarshal(b, &c) != nil {
		return nil, ErrConfig
	}
	tr := &http.Transport{Proxy: nil, DialContext: dingtalkBotDial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: dingtalkBotHost}, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 16384, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	return &dingtalkBot{token: c.Token, secret: c.Secret, now: time.Now, client: &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func dingtalkText(raw []byte) (string, bool) {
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
	if json.Unmarshal(b, &s) != nil || len(s) == 0 || len(s) > 2048 || strings.TrimSpace(s) == "" || strings.ContainsAny(s, "@<>") {
		return "", false
	}
	for _, r := range s {
		if r == unicode.ReplacementChar || (unicode.IsControl(r) && r != '\n') {
			return "", false
		}
	}
	return s, true
}
func dingtalkSign(timestamp, secret string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(timestamp + "\n" + secret))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}
func (f *dingtalkBot) Send(ctx context.Context, m Message) (Result, error) {
	if ctx.Err() != nil || m.Provider != "dingtalk" {
		return Result{NotAttempted}, ErrAttempt
	}
	text, ok := dingtalkText(m.Payload)
	if !ok {
		return Result{NotAttempted}, ErrAttempt
	}
	payload := struct {
		Type string `json:"msgtype"`
		Text struct {
			Content string `json:"content"`
		} `json:"text"`
	}{Type: "text"}
	payload.Text.Content = text
	body, e := json.Marshal(payload)
	if e != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	defer clear(body)
	timestamp := strconv.FormatInt(f.now().UnixMilli(), 10)
	endpoint := "https://" + dingtalkBotHost + "/robot/send?access_token=" + url.QueryEscape(f.token) + "&timestamp=" + timestamp + "&sign=" + url.QueryEscape(dingtalkSign(timestamp, f.secret))
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(call, "POST", endpoint, bytes.NewReader(body))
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
	if e != nil || call.Err() != nil || len(b) > 65536 || r.StatusCode != 200 || !dingtalkAccepted(b) {
		return Result{Unknown}, ErrAttempt
	}
	return Result{Accepted}, nil
}
func dingtalkAccepted(b []byte) bool {
	d := json.NewDecoder(bytes.NewReader(b))
	if !scanJSON(d, 0) || d.Decode(new(any)) != io.EOF {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil || len(fields) != 2 {
		return false
	}
	code, ok := fields["errcode"]
	msg, ok2 := fields["errmsg"]
	if !ok || !ok2 {
		return false
	}
	var s string
	if json.Unmarshal(msg, &s) != nil || s != "ok" {
		return false
	}
	code = bytes.TrimSpace(code)
	if bytes.Equal(code, []byte(`"0"`)) {
		return true
	}
	var n int
	return json.Unmarshal(code, &n) == nil && n == 0
}
func dingtalkBotDial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" || address != dingtalkBotHost+":443" {
		return nil, ErrAttempt
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", dingtalkBotHost)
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
