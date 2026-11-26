package notifications

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const wecomBotHost = "qyapi.weixin.qq.com"

type wecomBot struct {
	key    string
	client *http.Client
}

// NewWeComBot is an unregistered text-only bot adapter, not an application API.
func NewWeComBot(raw json.RawMessage) (Sender, error) {
	b, e := ValidateConfig("wecom", raw)
	if e != nil {
		return nil, ErrConfig
	}
	defer clear(b)
	var c wecomConfig
	if json.Unmarshal(b, &c) != nil {
		return nil, ErrConfig
	}
	tr := &http.Transport{Proxy: nil, DialContext: wecomBotDial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: wecomBotHost}, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 16384, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	return &wecomBot{key: c.Key, client: &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func wecomText(raw []byte) (string, bool) {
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
	if json.Unmarshal(b, &s) != nil || len(s) == 0 || len(s) > 2048 || strings.TrimSpace(s) == "" || strings.Contains(s, "<@") {
		return "", false
	}
	for _, r := range s {
		if r == unicode.ReplacementChar || (unicode.IsControl(r) && r != '\n') {
			return "", false
		}
	}
	return s, true
}
func (w *wecomBot) Send(ctx context.Context, m Message) (Result, error) {
	if ctx.Err() != nil || m.Provider != "wecom" {
		return Result{NotAttempted}, ErrAttempt
	}
	text, ok := wecomText(m.Payload)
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
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(call, "POST", "https://"+wecomBotHost+"/cgi-bin/webhook/send?key="+url.QueryEscape(w.key), bytes.NewReader(body))
	if e != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if call.Err() != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	r, e := w.client.Do(req)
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
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil || len(fields) != 2 {
		return Result{Unknown}, ErrAttempt
	}
	code, yes := fields["errcode"]
	msg, yes2 := fields["errmsg"]
	if !yes || !yes2 {
		return Result{Unknown}, ErrAttempt
	}
	var c int
	var s string
	if json.Unmarshal(code, &c) != nil || json.Unmarshal(msg, &s) != nil || c != 0 || s != "ok" {
		return Result{Unknown}, ErrAttempt
	}
	return Result{Accepted}, nil
}
func wecomBotDial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" || address != wecomBotHost+":443" {
		return nil, ErrAttempt
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", wecomBotHost)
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
