package notifications

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrRedirectRejected is returned whenever a notification endpoint attempts an HTTP redirect.
	ErrRedirectRejected = errors.New("notification endpoint attempted an HTTP redirect")
	// ErrInvalidRecipient is returned when an explicit test recipient override fails validation.
	ErrInvalidRecipient = errors.New("invalid recipient override")
	// ErrDeliveryRejected is returned when the remote provider explicitly rejects a message.
	ErrDeliveryRejected = errors.New("notification rejected by provider")
	// ErrDeliveryFailed is returned when delivery fails due to network, TLS, or provider error.
	ErrDeliveryFailed = errors.New("notification delivery failed")
)

// DirectMessage describes a safe notification or UI 1-click test message to send
// through a saved channel configuration.
type DirectMessage struct {
	Subject   string
	Text      string
	Recipient string // Optional override: email for smtp, mobile phone for aliyun_sms/tencent_sms.
}

// DirectSender dispatches alerts and UI 1-click test messages across all 7 saved
// channel providers while enforcing redirect rejection, bounded timeouts, TLS >= 1.2,
// and SSRF public-IP dial validation.
type DirectSender struct {
	Timeout time.Duration

	// Test-only injection hooks (never exposed to HTTP callers).
	HTTPClient        *http.Client
	EndpointOverrides map[string]string // provider -> full base URL (e.g. "https://127.0.0.1:12345")
	SMTPDial          func(ctx context.Context, host string, port int, tlsMode string) (net.Conn, error)
	SMTPTLSConfig     *tls.Config
	Now               func() time.Time
}

// NewDirectSender creates a production DirectSender with hardened defaults.
func NewDirectSender() *DirectSender {
	return &DirectSender{
		Timeout: 10 * time.Second,
		Now:     time.Now,
	}
}

func (d *DirectSender) timeout() time.Duration {
	if d == nil || d.Timeout <= 0 || d.Timeout > 30*time.Second {
		return 10 * time.Second
	}
	return d.Timeout
}

func (d *DirectSender) now() time.Time {
	if d != nil && d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// ValidateRecipientOverride validates an optional recipient override for provider.
func ValidateRecipientOverride(provider, recipient string) error {
	recipient = strings.TrimSpace(recipient)
	if recipient == "" {
		return nil
	}
	switch provider {
	case "smtp":
		if !address(recipient) || len(recipient) > 254 || !pattern(`^[A-Za-z0-9.!#$%&'*+/=?^_`+"`"+`{|}~-]+@[A-Za-z0-9.-]+$`, recipient) {
			return ErrInvalidRecipient
		}
		return nil
	case "aliyun_sms", "tencent_sms":
		if !phone(recipient) {
			return ErrInvalidRecipient
		}
		return nil
	default:
		// Webhook/chat bots do not take a recipient override; reject invalid override cleanly.
		return ErrInvalidRecipient
	}
}

// Send dispatches msg using the saved decrypted JSON config for provider.
// Returned errors are strictly sanitized so secrets, tokens, and URLs are never leaked.
func (d *DirectSender) Send(ctx context.Context, provider string, rawConfig json.RawMessage, msg DirectMessage) error {
	if d == nil {
		d = NewDirectSender()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ErrDeliveryFailed
	}
	canonical, err := ValidateConfig(provider, rawConfig)
	if err != nil {
		return ErrConfig
	}
	defer clear(canonical)

	msg.Recipient = strings.TrimSpace(msg.Recipient)
	if msg.Recipient != "" {
		if err := ValidateRecipientOverride(provider, msg.Recipient); err != nil {
			return err
		}
	}

	callCtx, cancel := context.WithTimeout(ctx, d.timeout())
	defer cancel()

	switch provider {
	case "smtp":
		return d.sendSMTP(callCtx, canonical, msg)
	case "wecom":
		return d.sendWeCom(callCtx, canonical, msg)
	case "feishu":
		return d.sendFeishu(callCtx, canonical, msg)
	case "dingtalk":
		return d.sendDingTalk(callCtx, canonical, msg)
	case "telegram":
		return d.sendTelegram(callCtx, canonical, msg)
	case "aliyun_sms":
		return d.sendAliyunSMS(callCtx, canonical, msg)
	case "tencent_sms":
		return d.sendTencentSMS(callCtx, canonical, msg)
	default:
		return ErrConfig
	}
}

// httpClientFor returns a hardened http.Client that always refuses HTTP redirects
// and enforces bounded timeouts and TLS >= 1.2.
func (d *DirectSender) httpClientFor(serverName string, dialFn func(context.Context, string, string) (net.Conn, error)) *http.Client {
	rejectRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if d.HTTPClient != nil {
		// Copy client so redirect rejection is ALWAYS enforced even with injected test transports.
		cloned := *d.HTTPClient
		cloned.Timeout = d.timeout()
		cloned.CheckRedirect = rejectRedirect
		return &cloned
	}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialFn,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName},
		TLSHandshakeTimeout:    d.timeout(),
		ResponseHeaderTimeout:  d.timeout(),
		MaxResponseHeaderBytes: 16384,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		ForceAttemptHTTP2:      false,
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       d.timeout(),
		CheckRedirect: rejectRedirect,
	}
}

func (d *DirectSender) endpoint(provider, defaultURL string) (string, string) {
	if d.EndpointOverrides != nil {
		if base, ok := d.EndpointOverrides[provider]; ok && base != "" {
			u, err := url.Parse(base)
			if err == nil && u.Host != "" {
				defU, err2 := url.Parse(defaultURL)
				if err2 == nil {
					u.Path = defU.Path
					u.RawQuery = defU.RawQuery
					return u.String(), u.Host
				}
			}
		}
	}
	u, _ := url.Parse(defaultURL)
	return defaultURL, u.Host
}

func doHardenedJSON(ctx context.Context, client *http.Client, req *http.Request) (int, []byte, error) {
	req.GetBody = nil
	resp, err := client.Do(req)
	if err != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		return 0, nil, ErrDeliveryFailed
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, nil, ErrRedirectRejected
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || ctx.Err() != nil || len(body) > 65536 {
		clear(body)
		return resp.StatusCode, nil, ErrDeliveryFailed
	}
	return resp.StatusCode, body, nil
}

func sanitizeTextForBot(text string, disallowAt bool) string {
	text = strings.TrimSpace(text)
	if text == "" {
		text = "OpsHub 告警测试消息"
	}
	text = strings.ReplaceAll(text, "<", "(")
	text = strings.ReplaceAll(text, ">", ")")
	if disallowAt {
		text = strings.ReplaceAll(text, "@", "(at)")
	}
	if len(text) > 1800 {
		text = text[:1800]
	}
	return text
}

func (d *DirectSender) sendWeCom(ctx context.Context, canonical []byte, msg DirectMessage) error {
	var c wecomConfig
	if json.Unmarshal(canonical, &c) != nil {
		return ErrConfig
	}
	text := sanitizeTextForBot(msg.Text, false)
	payload := struct {
		Type string `json:"msgtype"`
		Text struct {
			Content string `json:"content"`
		} `json:"text"`
	}{Type: "text"}
	payload.Text.Content = text
	body, err := json.Marshal(payload)
	if err != nil {
		return ErrDeliveryFailed
	}
	defer clear(body)

	targetURL, _ := d.endpoint("wecom", "https://"+wecomBotHost+"/cgi-bin/webhook/send?key="+url.QueryEscape(c.Key))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return ErrDeliveryFailed
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	status, respBody, err := doHardenedJSON(ctx, d.httpClientFor(wecomBotHost, wecomBotDial), req)
	defer clear(respBody)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("%w: http %d", ErrDeliveryFailed, status)
	}
	var out struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if json.Unmarshal(respBody, &out) != nil || out.ErrCode != 0 || out.ErrMsg != "ok" {
		return fmt.Errorf("%w: wecom errcode %d", ErrDeliveryRejected, out.ErrCode)
	}
	return nil
}

func (d *DirectSender) sendFeishu(ctx context.Context, canonical []byte, msg DirectMessage) error {
	var c feishuConfig
	if json.Unmarshal(canonical, &c) != nil {
		return ErrConfig
	}
	text := sanitizeTextForBot(msg.Text, false)
	ts := strconv.FormatInt(d.now().Unix(), 10)
	payload := struct {
		Type    string `json:"msg_type"`
		Content struct {
			Text string `json:"text"`
		} `json:"content"`
		Timestamp string `json:"timestamp"`
		Sign      string `json:"sign"`
	}{Type: "text", Timestamp: ts, Sign: feishuSign(ts, c.Secret)}
	payload.Content.Text = text
	body, err := json.Marshal(payload)
	if err != nil || len(body) > 20_000 {
		return ErrDeliveryFailed
	}
	defer clear(body)

	targetURL, _ := d.endpoint("feishu", "https://"+feishuBotHost+"/open-apis/bot/v2/hook/"+c.Token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return ErrDeliveryFailed
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	status, respBody, err := doHardenedJSON(ctx, d.httpClientFor(feishuBotHost, feishuBotDial), req)
	defer clear(respBody)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("%w: http %d", ErrDeliveryFailed, status)
	}
	state := feishuReceipt(respBody)
	if state == Accepted {
		return nil
	}
	if state == Rejected {
		return ErrDeliveryRejected
	}
	return ErrDeliveryFailed
}

func (d *DirectSender) sendDingTalk(ctx context.Context, canonical []byte, msg DirectMessage) error {
	var c dingtalkConfig
	if json.Unmarshal(canonical, &c) != nil {
		return ErrConfig
	}
	text := sanitizeTextForBot(msg.Text, true)
	payload := struct {
		Type string `json:"msgtype"`
		Text struct {
			Content string `json:"content"`
		} `json:"text"`
	}{Type: "text"}
	payload.Text.Content = text
	body, err := json.Marshal(payload)
	if err != nil {
		return ErrDeliveryFailed
	}
	defer clear(body)

	ts := strconv.FormatInt(d.now().UnixMilli(), 10)
	rawURL := "https://" + dingtalkBotHost + "/robot/send?access_token=" + url.QueryEscape(c.Token) + "&timestamp=" + ts + "&sign=" + url.QueryEscape(dingtalkSign(ts, c.Secret))
	targetURL, _ := d.endpoint("dingtalk", rawURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return ErrDeliveryFailed
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	status, respBody, err := doHardenedJSON(ctx, d.httpClientFor(dingtalkBotHost, dingtalkBotDial), req)
	defer clear(respBody)
	if err != nil {
		return err
	}
	if status != http.StatusOK || !dingtalkAccepted(respBody) {
		return ErrDeliveryRejected
	}
	return nil
}

func (d *DirectSender) sendTelegram(ctx context.Context, canonical []byte, msg DirectMessage) error {
	var c telegramConfig
	if json.Unmarshal(canonical, &c) != nil {
		return ErrConfig
	}
	chatID, err := strconv.ParseInt(c.Chat, 10, 64)
	if err != nil || chatID == 0 {
		return ErrConfig
	}
	text := sanitizeTextForBot(msg.Text, true)
	payload := struct {
		Chat    string `json:"chat_id"`
		Text    string `json:"text"`
		Preview struct {
			Disabled bool `json:"is_disabled"`
		} `json:"link_preview_options"`
	}{Chat: c.Chat, Text: text}
	payload.Preview.Disabled = true
	body, err := json.Marshal(payload)
	if err != nil {
		return ErrDeliveryFailed
	}
	defer clear(body)

	targetURL, _ := d.endpoint("telegram", "https://"+telegramBotHost+"/bot"+c.Token+"/sendMessage")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return ErrDeliveryFailed
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	status, respBody, err := doHardenedJSON(ctx, d.httpClientFor(telegramBotHost, telegramBotDial), req)
	defer clear(respBody)
	if err != nil {
		return err
	}
	if status != http.StatusOK || !telegramAccepted(respBody, chatID, text) {
		return ErrDeliveryRejected
	}
	return nil
}

func (d *DirectSender) sendAliyunSMS(ctx context.Context, canonical []byte, msg DirectMessage) error {
	var c aliyunConfig
	if json.Unmarshal(canonical, &c) != nil || !pattern(`^[A-Za-z0-9]{1,128}$`, c.ID) {
		return ErrConfig
	}
	phones := c.Phones
	if msg.Recipient != "" {
		phones = []string{msg.Recipient}
	}
	var nonceBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, nonceBytes[:]); err != nil {
		return ErrDeliveryFailed
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	params, err := json.Marshal(c.Params)
	if err != nil {
		return ErrDeliveryFailed
	}
	values := map[string]string{
		"PhoneNumbers":  strings.Join(phones, ","),
		"SignName":      c.Sign,
		"TemplateCode":  c.Template,
		"TemplateParam": string(params),
	}
	query := aliyunQuery(values)
	requestAt := d.now()
	headers := map[string]string{
		"host":                  aliyunSMSHost,
		"x-acs-action":          "SendSms",
		"x-acs-content-sha256":  aliyunHash(nil),
		"x-acs-date":            requestAt.UTC().Format("2006-01-02T15:04:05Z"),
		"x-acs-signature-nonce": nonce,
		"x-acs-version":         "2017-05-25",
	}

	targetURL, _ := d.endpoint("aliyun_sms", "https://"+aliyunSMSHost+"/?"+query)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, nil)
	if err != nil {
		return ErrDeliveryFailed
	}
	for k, v := range headers {
		if k != "host" {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("Authorization", aliyunAuthorization(c.ID, c.Secret, query, headers))
	req.Header.Set("Accept", "application/json")

	status, respBody, err := doHardenedJSON(ctx, d.httpClientFor(aliyunSMSHost, aliyunDial), req)
	defer clear(respBody)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("%w: http %d", ErrDeliveryFailed, status)
	}
	var receipt struct {
		Code      string `json:"Code"`
		RequestID string `json:"RequestId"`
		BizID     string `json:"BizId"`
	}
	if json.Unmarshal(respBody, &receipt) != nil {
		return ErrDeliveryFailed
	}
	if receipt.Code == "OK" && receipt.RequestID != "" && validAliyunBizID(receipt.BizID) {
		return nil
	}
	return fmt.Errorf("%w: aliyun_sms code %s", ErrDeliveryRejected, receipt.Code)
}

func (d *DirectSender) sendTencentSMS(ctx context.Context, canonical []byte, msg DirectMessage) error {
	var c tencentConfig
	if json.Unmarshal(canonical, &c) != nil || !pattern(`^[A-Za-z0-9]{1,128}$`, c.ID) {
		return ErrConfig
	}
	rawPhones := c.Phones
	if msg.Recipient != "" {
		rawPhones = []string{msg.Recipient}
	}
	phones := make([]string, len(rawPhones))
	for i, p := range rawPhones {
		phones[i] = "+86" + p
	}
	payload := struct {
		Phones   []string `json:"PhoneNumberSet"`
		App      string   `json:"SmsSdkAppId"`
		Sign     string   `json:"SignName"`
		Template string   `json:"TemplateId"`
		Params   []string `json:"TemplateParamSet"`
	}{phones, c.App, c.Sign, c.Template, c.Params}
	body, err := json.Marshal(payload)
	if err != nil {
		return ErrDeliveryFailed
	}
	defer clear(body)

	now := d.now()
	targetURL, _ := d.endpoint("tencent_sms", "https://"+tencentSMSHost+"/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return ErrDeliveryFailed
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-TC-Action", "SendSms")
	req.Header.Set("X-TC-Version", "2021-01-11")
	req.Header.Set("X-TC-Region", c.Region)
	req.Header.Set("X-TC-Timestamp", strconv.FormatInt(now.Unix(), 10))
	req.Header.Set("Authorization", tencentAuthorization(c.ID, c.Secret, now, body))

	status, respBody, err := doHardenedJSON(ctx, d.httpClientFor(tencentSMSHost, tencentDial), req)
	defer clear(respBody)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("%w: http %d", ErrDeliveryFailed, status)
	}
	var resp struct {
		Response struct {
			RequestID     string `json:"RequestId"`
			SendStatusSet []struct {
				Code string `json:"Code"`
			} `json:"SendStatusSet"`
		} `json:"Response"`
	}
	if json.Unmarshal(respBody, &resp) != nil || resp.Response.RequestID == "" || len(resp.Response.SendStatusSet) != len(phones) {
		return ErrDeliveryFailed
	}
	for _, row := range resp.Response.SendStatusSet {
		if row.Code != "Ok" {
			return fmt.Errorf("%w: tencent_sms code %s", ErrDeliveryRejected, row.Code)
		}
	}
	return nil
}

func (d *DirectSender) sendSMTP(ctx context.Context, canonical []byte, msg DirectMessage) error {
	var c smtpConfig
	if json.Unmarshal(canonical, &c) != nil {
		return ErrConfig
	}
	if msg.Recipient != "" {
		c.To = []string{msg.Recipient}
	}
	for _, a := range append([]string{c.From}, c.To...) {
		if len(a) > 254 || !pattern(`^[A-Za-z0-9.!#$%&'*+/=?^_`+"`"+`{|}~-]+@[A-Za-z0-9.-]+$`, a) {
			return ErrConfig
		}
	}
	if strings.ContainsRune(c.Username, 0) || strings.ContainsRune(c.Password, 0) {
		return ErrConfig
	}
	authEnc := base64.StdEncoding.EncodeToString([]byte("\x00" + c.Username + "\x00" + c.Password))
	if len("AUTH PLAIN "+authEnc+"\r\n") > 512 {
		return ErrConfig
	}

	subject := strings.TrimSpace(msg.Subject)
	if subject == "" {
		subject = "OpsHub 通知测试"
	}
	text := strings.TrimSpace(msg.Text)
	if text == "" {
		text = "OpsHub 告警测试消息"
	}

	var conn net.Conn
	var err error
	if d.SMTPDial != nil {
		conn, err = d.SMTPDial(ctx, c.Host, c.Port, c.TLSMode)
	} else {
		conn, err = smtpDialPublic(ctx, c.Host, c.Port, c.TLSMode, d.timeout())
	}
	if err != nil {
		return ErrDeliveryFailed
	}
	closed := false
	defer func() {
		if !closed {
			_ = conn.Close()
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		if conn.SetDeadline(deadline) != nil {
			return ErrDeliveryFailed
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	r := &smtpReplies{reader: bufio.NewReaderSize(conn, 512)}
	code, _, err := r.read()
	if err != nil || code != 220 {
		return ErrDeliveryFailed
	}
	if smtpWrite(conn, []byte("EHLO opshub.invalid\r\n")) != nil {
		return ErrDeliveryFailed
	}
	code, lines, err := r.read()
	if err != nil || code != 250 {
		return ErrDeliveryFailed
	}

	if c.TLSMode == "starttls" && (d.SMTPDial == nil || d.SMTPTLSConfig != nil) {
		if smtpWrite(conn, []byte("STARTTLS\r\n")) != nil {
			return ErrDeliveryFailed
		}
		code, _, err = r.read()
		if err != nil || code != 220 {
			return ErrDeliveryFailed
		}
		tlsCfg := smtpTLSConfig(c.Host)
		if d.SMTPTLSConfig != nil {
			tlsCfg = d.SMTPTLSConfig.Clone()
		}
		tlsConn, tlsErr := smtpHandshake(ctx, conn, tlsCfg)
		if tlsErr != nil {
			return ErrDeliveryFailed
		}
		conn = tlsConn
		r = &smtpReplies{reader: bufio.NewReaderSize(conn, 512)}
		if smtpWrite(conn, []byte("EHLO opshub.invalid\r\n")) != nil {
			return ErrDeliveryFailed
		}
		code, lines, err = r.read()
		if err != nil || code != 250 {
			return ErrDeliveryFailed
		}
	}

	plainSupported := false
	for _, line := range lines[1:] {
		parts := strings.Fields(strings.ToUpper(line))
		if len(parts) > 1 && parts[0] == "AUTH" {
			for _, p := range parts[1:] {
				if p == "PLAIN" {
					plainSupported = true
				}
			}
		}
	}
	if !plainSupported {
		return ErrDeliveryRejected
	}

	commands := []struct {
		command string
		codes   []int
	}{
		{"AUTH PLAIN " + authEnc, []int{235}},
		{"MAIL FROM:<" + c.From + ">", []int{250}},
	}
	for _, to := range c.To {
		commands = append(commands, struct {
			command string
			codes   []int
		}{"RCPT TO:<" + to + ">", []int{250, 251}})
	}
	commands = append(commands, struct {
		command string
		codes   []int
	}{"DATA", []int{354}})

	for _, cmd := range commands {
		if smtpWrite(conn, []byte(cmd.command+"\r\n")) != nil {
			return ErrDeliveryFailed
		}
		code, _, err = r.read()
		valid := false
		for _, want := range cmd.codes {
			if code == want {
				valid = true
			}
		}
		if err != nil || !valid {
			return ErrDeliveryRejected
		}
	}
	body := smtpMIME(c, subject, text)
	defer clear(body)
	if smtpWrite(conn, body) != nil {
		return ErrDeliveryFailed
	}
	code, _, err = r.read()
	if err != nil || code != 250 || ctx.Err() != nil {
		return ErrDeliveryRejected
	}
	_ = conn.Close()
	closed = true
	return nil
}

func smtpDialPublic(ctx context.Context, hostName string, port int, tlsMode string, timeout time.Duration) (net.Conn, error) {
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(hostName); err == nil {
		ips = []netip.Addr{ip}
	} else {
		var err error
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", hostName)
		if err != nil || len(ips) == 0 || len(ips) > 64 {
			return nil, ErrAttempt
		}
	}
	if !smtpPublicAddresses(ips) {
		return nil, ErrAttempt
	}
	raw, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", net.JoinHostPort(ips[0].String(), strconv.Itoa(port)))
	if err != nil {
		return nil, ErrAttempt
	}
	if tlsMode == "implicit" {
		return smtpHandshake(ctx, raw, smtpTLSConfig(hostName))
	}
	return raw, nil
}
