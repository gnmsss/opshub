package notifications

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// SMTPPolicy must come from trusted deployment code, never a saved draft.
type SMTPPolicy struct{ AllowedHosts []string }
type smtpSender struct {
	config smtpConfig
	dial   func(context.Context) (net.Conn, error)
}

func NewSMTP(raw json.RawMessage, policy SMTPPolicy) (Sender, error) {
	b, e := ValidateConfig("smtp", raw)
	if e != nil {
		return nil, ErrConfig
	}
	defer clear(b)
	var c smtpConfig
	if json.Unmarshal(b, &c) != nil || c.Port != 465 || c.TLSMode != "implicit" {
		return nil, ErrConfig
	}
	allowed := false
	if !smtpDNS(c.Host) || len(policy.AllowedHosts) == 0 || len(policy.AllowedHosts) > 64 {
		return nil, ErrConfig
	}
	seen := map[string]bool{}
	for _, h := range policy.AllowedHosts {
		if !smtpDNS(h) || seen[h] {
			return nil, ErrConfig
		}
		seen[h] = true
		if h == c.Host {
			allowed = true
		}
	}
	if !allowed || strings.ContainsRune(c.Username, 0) || strings.ContainsRune(c.Password, 0) {
		return nil, ErrConfig
	}
	auth := base64.StdEncoding.EncodeToString([]byte("\x00" + c.Username + "\x00" + c.Password))
	if len("AUTH PLAIN "+auth+"\r\n") > 512 {
		return nil, ErrConfig
	}
	for _, a := range append([]string{c.From}, c.To...) {
		if len(a) > 254 || !pattern(`^[A-Za-z0-9.!#$%&'*+/=?^_`+"`"+`{|}~-]+@[A-Za-z0-9.-]+$`, a) {
			return nil, ErrConfig
		}
	}
	s := &smtpSender{config: c}
	s.dial = func(ctx context.Context) (net.Conn, error) { return smtpDial(ctx, c.Host) }
	return s, nil
}
func smtpDial(ctx context.Context, hostName string) (net.Conn, error) {
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", hostName)
	if e != nil || len(ips) == 0 || len(ips) > 64 {
		return nil, ErrAttempt
	}
	if !smtpPublicAddresses(ips) {
		return nil, ErrAttempt
	}
	raw, e := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(ips[0].String(), "465"))
	if e != nil {
		return nil, ErrAttempt
	}
	return smtpHandshake(ctx, raw, smtpTLSConfig(hostName))
}
func smtpPayload(raw []byte) (string, string, bool) {
	if len(raw) == 0 || len(raw) > 128*1024 || !utf8.Valid(raw) {
		return "", "", false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if !scanJSON(d, 0) || d.Decode(new(any)) != io.EOF {
		return "", "", false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(m) != 2 {
		return "", "", false
	}
	var subject, text string
	if json.Unmarshal(m["subject"], &subject) != nil || json.Unmarshal(m["text"], &text) != nil || len(subject) == 0 || len(subject) > 200 || len(text) == 0 || len(text) > 16384 || strings.TrimSpace(subject) == "" || strings.TrimSpace(text) == "" {
		return "", "", false
	}
	for _, r := range subject {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return "", "", false
		}
	}
	for _, r := range text {
		if (unicode.IsControl(r) && r != '\n') || r == unicode.ReplacementChar {
			return "", "", false
		}
	}
	return subject, text, true
}
func smtpMIME(c smtpConfig, subject, text string) []byte {
	var b strings.Builder
	b.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\nFrom: " + c.From + "\r\nTo: ")
	for i, a := range c.To {
		if i > 0 {
			b.WriteString(",\r\n ")
		}
		b.WriteString(a)
	}
	b.WriteString("\r\nSubject: " + smtpSubject(subject) + "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	enc := base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(text, "\n", "\r\n")))
	for len(enc) > 0 {
		n := 76
		if len(enc) < n {
			n = len(enc)
		}
		b.WriteString(enc[:n])
		b.WriteString("\r\n")
		enc = enc[n:]
	}
	b.WriteString(".\r\n")
	return []byte(b.String())
}

type smtpReplies struct {
	reader *bufio.Reader
	total  int
}

func (r *smtpReplies) read() (int, []string, error) {
	code := 0
	var lines []string
	for i := 0; i < 64; i++ {
		b, e := r.reader.ReadSlice('\n')
		r.total += len(b)
		if e != nil || len(b) > 512 || r.total > 32768 || len(b) < 5 || !bytes.HasSuffix(b, []byte("\r\n")) {
			return 0, nil, ErrAttempt
		}
		if b[0] < '2' || b[0] > '5' || b[1] < '0' || b[1] > '9' || b[2] < '0' || b[2] > '9' {
			return 0, nil, ErrAttempt
		}
		n, _ := strconv.Atoi(string(b[:3]))
		if code != 0 && code != n {
			return 0, nil, ErrAttempt
		}
		code = n
		// A bare reply code (including a final multiline terminator)
		// is legal when the optional reply text and its space are omitted.
		if len(b) == 5 {
			return code, append(lines, ""), nil
		}
		if b[3] != ' ' && b[3] != '-' {
			return 0, nil, ErrAttempt
		}
		for _, c := range b[4 : len(b)-2] {
			if c < 32 || c > 126 {
				return 0, nil, ErrAttempt
			}
		}
		lines = append(lines, string(b[4:len(b)-2]))
		if b[3] == ' ' {
			return code, lines, nil
		}
	}
	return 0, nil, ErrAttempt
}
func smtpWrite(c net.Conn, b []byte) error {
	n, e := c.Write(b)
	if e != nil || n != len(b) {
		return ErrAttempt
	}
	return nil
}
func (s *smtpSender) Send(ctx context.Context, m Message) (Result, error) {
	if ctx.Err() != nil || m.Provider != "smtp" {
		return Result{NotAttempted}, ErrAttempt
	}
	subject, text, ok := smtpPayload(m.Payload)
	if !ok {
		return Result{NotAttempted}, ErrAttempt
	}
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, e := s.dial(call)
	if e != nil {
		return Result{Unknown}, ErrAttempt
	}
	closed := false
	defer func() {
		if !closed {
			c.Close()
		}
	}()
	deadline, _ := call.Deadline()
	if c.SetDeadline(deadline) != nil {
		return Result{Unknown}, ErrAttempt
	}
	stop := context.AfterFunc(call, func() { c.Close() })
	defer stop()
	r := &smtpReplies{reader: bufio.NewReaderSize(c, 512)}
	code, _, e := r.read()
	if e != nil || code != 220 {
		return Result{Unknown}, ErrAttempt
	}
	if smtpWrite(c, []byte("EHLO opshub.invalid\r\n")) != nil {
		return Result{Unknown}, ErrAttempt
	}
	code, lines, e := r.read()
	if e != nil || code != 250 {
		return Result{Unknown}, ErrAttempt
	}
	plain := false
	for _, line := range lines[1:] {
		parts := strings.Fields(strings.ToUpper(line))
		if len(parts) > 1 && parts[0] == "AUTH" {
			for _, p := range parts[1:] {
				if p == "PLAIN" {
					plain = true
				}
			}
		}
	}
	if !plain {
		return Result{Unknown}, ErrAttempt
	}
	commands := []struct {
		command string
		codes   []int
	}{{"AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00"+s.config.Username+"\x00"+s.config.Password)), []int{235}}, {"MAIL FROM:<" + s.config.From + ">", []int{250}}}
	for _, to := range s.config.To {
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
		if smtpWrite(c, []byte(cmd.command+"\r\n")) != nil {
			return Result{Unknown}, ErrAttempt
		}
		code, _, e = r.read()
		valid := false
		for _, want := range cmd.codes {
			if code == want {
				valid = true
			}
		}
		if e != nil || !valid {
			return Result{Unknown}, ErrAttempt
		}
	}
	body := smtpMIME(s.config, subject, text)
	defer clear(body)
	if smtpWrite(c, body) != nil {
		return Result{Unknown}, ErrAttempt
	}
	code, _, e = r.read()
	if e != nil || code != 250 || call.Err() != nil {
		return Result{Unknown}, ErrAttempt
	}
	_ = c.Close()
	closed = true
	return Result{Accepted}, nil
}

// Short UTF-8-safe encoded words keep every Subject physical line below 76.
func smtpSubject(s string) string {
	var words []string
	for len(s) > 0 {
		n := len(s)
		if n > 30 {
			n = 30
			for n > 0 && !utf8.RuneStart(s[n]) {
				n--
			}
		}
		words = append(words, "=?UTF-8?B?"+base64.StdEncoding.EncodeToString([]byte(s[:n]))+"?=")
		s = s[n:]
	}
	return strings.Join(words, "\r\n ")
}

func smtpDNS(s string) bool {
	if !host(s) || s != strings.ToLower(s) || strings.HasSuffix(s, ".") {
		return false
	}
	_, e := netip.ParseAddr(s)
	return e != nil
}

func smtpTLSConfig(name string) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name}
}
func smtpHandshake(ctx context.Context, raw net.Conn, config *tls.Config) (net.Conn, error) {
	c := tls.Client(raw, config)
	if e := c.HandshakeContext(ctx); e != nil {
		raw.Close()
		return nil, ErrAttempt
	}
	return c, nil
}
func smtpPublicAddresses(ips []netip.Addr) bool {
	if len(ips) == 0 || len(ips) > 64 {
		return false
	}
	for _, ip := range ips {
		if ip.Zone() != "" || !aliyunPublicIP(ip) || (ip.Is6() && !ip.Is4In6() && !netip.MustParsePrefix("2000::/3").Contains(ip)) {
			return false
		}
	}
	return true
}
