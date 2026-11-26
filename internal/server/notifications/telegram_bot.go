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
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const telegramBotHost = "api.telegram.org"

type telegramBot struct {
	token, chat string
	chatID      int64
	client      *http.Client
}

// NewTelegramBot is a frozen plain-text adapter, not registered for dispatch.
func NewTelegramBot(raw json.RawMessage) (Sender, error) {
	b, e := ValidateConfig("telegram", raw)
	if e != nil {
		return nil, ErrConfig
	}
	defer clear(b)
	var c telegramConfig
	if json.Unmarshal(b, &c) != nil {
		return nil, ErrConfig
	}
	id, e := strconv.ParseInt(c.Chat, 10, 64)
	if e != nil || id == 0 || id > 4503599627370495 || id < -4503599627370495 {
		return nil, ErrConfig
	}
	tr := &http.Transport{Proxy: nil, DialContext: telegramBotDial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: telegramBotHost}, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 16384, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	return &telegramBot{token: c.Token, chat: c.Chat, chatID: id, client: &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func telegramText(raw []byte) (string, bool) {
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
func (f *telegramBot) Send(ctx context.Context, m Message) (Result, error) {
	if ctx.Err() != nil || m.Provider != "telegram" {
		return Result{NotAttempted}, ErrAttempt
	}
	text, ok := telegramText(m.Payload)
	if !ok {
		return Result{NotAttempted}, ErrAttempt
	}
	payload := struct {
		Chat    string `json:"chat_id"`
		Text    string `json:"text"`
		Preview struct {
			Disabled bool `json:"is_disabled"`
		} `json:"link_preview_options"`
	}{Chat: f.chat, Text: text}
	payload.Preview.Disabled = true
	body, e := json.Marshal(payload)
	if e != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	defer clear(body)
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(call, "POST", "https://"+telegramBotHost+"/bot"+f.token+"/sendMessage", bytes.NewReader(body))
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
	if e != nil || call.Err() != nil || len(b) > 65536 || r.StatusCode != 200 || !telegramAccepted(b, f.chatID, text) {
		return Result{Unknown}, ErrAttempt
	}
	return Result{Accepted}, nil
}
func telegramAccepted(b []byte, chatID int64, text string) bool {
	d := json.NewDecoder(bytes.NewReader(b))
	if !scanJSON(d, 0) || d.Decode(new(any)) != io.EOF {
		return false
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(b, &top) != nil || len(top) != 2 {
		return false
	}
	var ok bool
	if json.Unmarshal(top["ok"], &ok) != nil || !ok {
		return false
	}
	var result map[string]json.RawMessage
	if json.Unmarshal(top["result"], &result) != nil || result == nil {
		return false
	}
	for _, k := range []string{"business_connection_id", "message_thread_id", "direct_messages_topic", "ephemeral_message_id", "receiver_user"} {
		if _, exists := result[k]; exists {
			return false
		}
	}
	var mid, date int64
	var actual string
	if json.Unmarshal(result["message_id"], &mid) != nil || mid <= 0 || json.Unmarshal(result["date"], &date) != nil || date <= 0 || json.Unmarshal(result["text"], &actual) != nil || actual != text {
		return false
	}
	var chat map[string]json.RawMessage
	if json.Unmarshal(result["chat"], &chat) != nil || chat == nil {
		return false
	}
	for _, k := range []string{"business_connection_id", "message_thread_id", "direct_messages_topic", "ephemeral_message_id", "receiver_user"} {
		if _, exists := chat[k]; exists {
			return false
		}
	}
	var id int64
	var kind string
	if json.Unmarshal(chat["id"], &id) != nil || id != chatID || json.Unmarshal(chat["type"], &kind) != nil {
		return false
	}
	switch kind {
	case "private", "group", "supergroup", "channel":
		return true
	}
	return false
}
func telegramBotDial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" || address != telegramBotHost+":443" {
		return nil, ErrAttempt
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", telegramBotHost)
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
