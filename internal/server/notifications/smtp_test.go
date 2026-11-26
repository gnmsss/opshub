package notifications

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"mime"
	"net"
	"net/mail"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const smtpTestConfig = `{"host":"mail.example.com","port":465,"tls_mode":"implicit","username":"synthetic-user","password":"synthetic-password","from":"sender@example.com","to":["a@example.com","b@example.com"]}`

type smtpFakeConn struct {
	read                      *strings.Reader
	writes                    bytes.Buffer
	short, writeErr, closeErr bool
	bodyShort                 bool
	closed                    bool
	deadline                  time.Time
}

func (c *smtpFakeConn) Read(b []byte) (int, error) { return c.read.Read(b) }
func (c *smtpFakeConn) Write(b []byte) (int, error) {
	if c.writeErr {
		return 0, errors.New("synthetic-password")
	}
	if c.short || (c.bodyShort && bytes.HasPrefix(b, []byte("Date:"))) {
		return len(b) - 1, nil
	}
	return c.writes.Write(b)
}
func (c *smtpFakeConn) Close() error {
	c.closed = true
	if c.closeErr {
		return errors.New("secret close")
	}
	return nil
}
func (c *smtpFakeConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *smtpFakeConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *smtpFakeConn) SetDeadline(t time.Time) error      { c.deadline = t; return nil }
func (c *smtpFakeConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *smtpFakeConn) SetWriteDeadline(t time.Time) error { return nil }

const smtpSuccess = "220 ready\r\n250-server\r\n250 AUTH PLAIN\r\n235 authenticated\r\n250 sender\r\n250 recipient\r\n251 forwarded\r\n354 data\r\n250 queued\r\n"

func smtpFixture(t *testing.T) *smtpSender {
	t.Helper()
	raw := []byte(smtpTestConfig)
	s, e := NewSMTP(raw, SMTPPolicy{AllowedHosts: []string{"mail.example.com"}})
	clear(raw)
	if e != nil {
		t.Fatal(e)
	}
	return s.(*smtpSender)
}
func smtpMessage(subject, text string) Message {
	b, _ := json.Marshal(map[string]string{"subject": subject, "text": text})
	return Message{Provider: "smtp", Payload: b}
}
func TestSMTPMIMEAndSingleSession(t *testing.T) {
	s := smtpFixture(t)
	c := &smtpFakeConn{read: strings.NewReader(smtpSuccess)}
	calls := 0
	s.dial = func(context.Context) (net.Conn, error) { calls++; return c, nil }
	r, e := s.Send(context.Background(), smtpMessage("中文 subject", "first\n.\nlast"))
	if r.State != Accepted || e != nil || calls != 1 || !c.closed || c.deadline.IsZero() {
		t.Fatal(r, e, calls)
	}
	out := c.writes.String()
	want := "EHLO opshub.invalid\r\nAUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00synthetic-user\x00synthetic-password")) + "\r\nMAIL FROM:<sender@example.com>\r\nRCPT TO:<a@example.com>\r\nRCPT TO:<b@example.com>\r\nDATA\r\n"
	if !strings.HasPrefix(out, want) || !strings.Contains(out, "Subject: =?UTF-8?B?") || !strings.HasSuffix(out, "\r\n.\r\n") {
		t.Fatal("protocol shape")
	}
	mime := strings.TrimPrefix(out, want)
	dateLine := strings.SplitN(mime, "\r\n", 2)[0]
	if !strings.HasPrefix(dateLine, "Date: ") {
		t.Fatal("missing Date")
	}
	if _, err := mail.ParseDate(strings.TrimPrefix(dateLine, "Date: ")); err != nil {
		t.Fatal("invalid Date")
	}
	parts := strings.SplitN(mime, "\r\n\r\n", 2)
	if len(parts) != 2 {
		t.Fatal("MIME")
	}
	encoded := strings.TrimSuffix(parts[1], ".\r\n")
	decoded, e := base64.StdEncoding.DecodeString(strings.ReplaceAll(encoded, "\r\n", ""))
	if e != nil || string(decoded) != "first\r\n.\r\nlast" {
		t.Fatal("body encoding")
	}
	for _, line := range strings.Split(encoded, "\r\n") {
		if len(line) > 76 || strings.HasPrefix(line, ".") {
			t.Fatal("line bound/dot stuffing")
		}
	}
}
func TestSMTPBareReplyInteroperability(t *testing.T) {
	for _, tc := range []struct{ name, final, want string }{
		{"bare acceptance", "250\r\n", Accepted},
		{"bare multiline terminator", "250-queued\r\n250\r\n", Accepted},
		{"empty text with space", "250 \r\n", Accepted},
		{"mismatched bare terminator", "250-queued\r\n550\r\n", Unknown},
		{"missing CRLF", "250", Unknown},
		{"partial continuation", "250-queued\r\n", Unknown},
		{"arbitrary reply separator", "250x\r\n", Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := smtpFixture(t)
			replies := strings.TrimSuffix(smtpSuccess, "250 queued\r\n") + tc.final
			c := &smtpFakeConn{read: strings.NewReader(replies)}
			calls := 0
			s.dial = func(context.Context) (net.Conn, error) { calls++; return c, nil }
			r, err := s.Send(t.Context(), smtpMessage("synthetic", "single attempt"))
			if r.State != tc.want || calls != 1 || !c.closed || (err == nil) != (tc.want == Accepted) {
				t.Fatalf("got %v/%v calls=%d closed=%v", r, err, calls, c.closed)
			}
		})
	}
}

func TestSMTPPolicyAndInput(t *testing.T) {
	for _, raw := range []string{smtpTestConfig, strings.Replace(smtpTestConfig, "465", "587", 1), strings.Replace(smtpTestConfig, "implicit", "starttls", 1)} {
		if s, e := NewSMTP([]byte(raw), SMTPPolicy{}); s != nil || e != ErrConfig {
			t.Fatal("default deny")
		}
	}
	for _, raw := range []string{strings.Replace(smtpTestConfig, "465", "587", 1), strings.Replace(smtpTestConfig, "implicit", "starttls", 1), strings.Replace(smtpTestConfig, "sender@example.com", "测试@example.com", 1), strings.Replace(smtpTestConfig, "synthetic-password", strings.Repeat("a", 500), 1)} {
		if s, e := NewSMTP([]byte(raw), SMTPPolicy{AllowedHosts: []string{"mail.example.com"}}); s != nil || e != ErrConfig {
			t.Fatal("unsupported config")
		}
	}
	s := smtpFixture(t)
	calls := 0
	s.dial = func(context.Context) (net.Conn, error) { calls++; return nil, errors.New("must not dial") }
	invalid := []Message{smtpMessage("a\r\nBcc: victim", "body"), smtpMessage(strings.Repeat("a", 201), "body"), smtpMessage("subject", strings.Repeat("a", 16385)), smtpMessage("subject", "bad\t"), smtpMessage("subject", "�"), {Provider: "smtp", Payload: []byte(`{"subject":"a","text":"b","html":"x"}`)}, {Provider: "smtp", Payload: []byte(`{"subject":"a","text":"b","text":"c"}`)}, {Provider: "smtp", Payload: []byte(`{"subject":null,"text":"b"}`)}, {Provider: "smtp", Payload: []byte(`{"subject":"a","text":"\ud800"}`)}, {Provider: "smtp", Payload: []byte(`{"subject":"a","text":"b"}{}`)}}
	for _, m := range invalid {
		r, e := s.Send(context.Background(), m)
		if r.State != NotAttempted || e != ErrAttempt || calls != 0 {
			t.Fatal("invalid attempted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, _ := s.Send(ctx, smtpMessage("subject", "body"))
	if r.State != NotAttempted || calls != 0 {
		t.Fatal("cancel")
	}
}
func TestSMTPFailuresAreUnknownNoRetry(t *testing.T) {
	for _, tc := range []struct {
		name, replies             string
		short, writeErr, closeErr bool
	}{
		{"authreject", strings.Replace(smtpSuccess, "235 authenticated", "535 refused", 1), false, false, false}, {"rcptreject", strings.Replace(smtpSuccess, "251 forwarded", "550 refused", 1), false, false, false}, {"finalreject", strings.Replace(smtpSuccess, "250 queued", "550 refused", 1), false, false, false}, {"mismatch", strings.Replace(smtpSuccess, "250 AUTH", "251 AUTH", 1), false, false, false}, {"noauth", strings.Replace(smtpSuccess, "AUTH PLAIN", "SIZE 100000", 1), false, false, false}, {"oversizeline", "220 " + strings.Repeat("x", 513) + "\r\n", false, false, false}, {"partialreply", "220 ready\n", false, false, false}, {"eof", "", false, false, false}, {"shortwrite", smtpSuccess, true, false, false}, {"writeerror", smtpSuccess, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := smtpFixture(t)
			c := &smtpFakeConn{read: strings.NewReader(tc.replies), short: tc.short, writeErr: tc.writeErr, closeErr: tc.closeErr}
			calls := 0
			s.dial = func(context.Context) (net.Conn, error) { calls++; return c, nil }
			r, e := s.Send(context.Background(), smtpMessage("subject", "body"))
			if r.State != Unknown || e != ErrAttempt || calls != 1 || !c.closed {
				t.Fatal(r, e, calls)
			}
			if tc.name == "rcptreject" && strings.Contains(c.writes.String(), "DATA") {
				t.Fatal("partial recipients sent DATA")
			}
		})
	}
}
func TestSMTPBoundedMultiline(t *testing.T) {
	r := &smtpReplies{reader: bufioReader(strings.Repeat("250-more\r\n", 64) + "250 final\r\n")}
	if _, _, e := r.read(); e != ErrAttempt {
		t.Fatal("unbounded multiline")
	}
	r = &smtpReplies{reader: bufioReader("250 ok\r\n"), total: 32767}
	if _, _, e := r.read(); e != ErrAttempt {
		t.Fatal("total cap")
	}
}
func TestSMTPCancelClosesBlockedSession(t *testing.T) {
	s := smtpFixture(t)
	client, server := net.Pipe()
	defer server.Close()
	s.dial = func(context.Context) (net.Conn, error) { return client, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	r, e := s.Send(ctx, smtpMessage("subject", "body"))
	if r.State != Unknown || e != ErrAttempt {
		t.Fatal(r, e)
	}
	if _, e = server.Write([]byte("x")); e == nil {
		t.Fatal("not closed")
	}
}

var _ io.ReadWriteCloser = (*smtpFakeConn)(nil)

func bufioReader(s string) *bufio.Reader { return bufio.NewReaderSize(strings.NewReader(s), 512) }

func TestSMTPSubjectFolding(t *testing.T) {
	for _, subject := range []string{strings.Repeat("中", 66), strings.Repeat("a", 200), strings.Repeat("😀", 50)} {
		header := "Subject: " + smtpSubject(subject)
		for _, line := range strings.Split(header, "\r\n") {
			if len(line) > 76 {
				t.Fatal("subject line too long")
			}
		}
		decoded, e := new(mime.WordDecoder).DecodeHeader(smtpSubject(subject))
		if e != nil || decoded != subject {
			t.Fatal("subject corruption")
		}
	}
}

func TestSMTPCloseAfterAcceptanceAndPolicy(t *testing.T) {
	s := smtpFixture(t)
	c := &smtpFakeConn{read: strings.NewReader(smtpSuccess), closeErr: true}
	s.dial = func(context.Context) (net.Conn, error) { return c, nil }
	r, e := s.Send(context.Background(), smtpMessage("subject", "body"))
	if r.State != Accepted || e != nil {
		t.Fatal("accepted receipt lost on close")
	}
	for _, hosts := range [][]string{{"MAIL.example.com"}, {"mail.example.com."}, {"127.0.0.1"}, {"*.example.com"}, {"mail.example.com", "bad/host"}, {"mail.example.com", "mail.example.com"}} {
		if s, e := NewSMTP([]byte(smtpTestConfig), SMTPPolicy{AllowedHosts: hosts}); s != nil || e != ErrConfig {
			t.Fatal("invalid policy accepted")
		}
	}
}
func TestSMTPGreetingIsNotAUTHCapability(t *testing.T) {
	s := smtpFixture(t)
	c := &smtpFakeConn{read: strings.NewReader("220 ready\r\n250 AUTH PLAIN\r\n")}
	s.dial = func(context.Context) (net.Conn, error) { return c, nil }
	r, e := s.Send(context.Background(), smtpMessage("subject", "body"))
	if r.State != Unknown || e != ErrAttempt || strings.Contains(c.writes.String(), "AUTH PLAIN") {
		t.Fatal("greeting allowed credential send")
	}
}

func TestSMTPPublicAddressBatch(t *testing.T) {
	public := netip.MustParseAddr("8.8.8.8")
	if !smtpPublicAddresses([]netip.Addr{public}) {
		t.Fatal("public")
	}
	for _, bad := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "192.0.2.1", "4000::1", "fe80::1%lo0"} {
		if smtpPublicAddresses([]netip.Addr{public, netip.MustParseAddr(bad)}) || smtpPublicAddresses([]netip.Addr{netip.MustParseAddr(bad), public}) {
			t.Fatal("mixed batch accepted")
		}
	}
	if smtpPublicAddresses(nil) || smtpPublicAddresses(make([]netip.Addr, 65)) {
		t.Fatal("batch bounds")
	}
}
func TestSMTPBodyShortAndMissingFinal(t *testing.T) {
	for _, short := range []bool{false, true} {
		s := smtpFixture(t)
		c := &smtpFakeConn{read: strings.NewReader(strings.TrimSuffix(smtpSuccess, "250 queued\r\n")), bodyShort: short}
		s.dial = func(context.Context) (net.Conn, error) { return c, nil }
		r, e := s.Send(context.Background(), smtpMessage("subject", "body"))
		if r.State != Unknown || e != ErrAttempt || !strings.Contains(c.writes.String(), "DATA\r\n") {
			t.Fatal(r, e)
		}
	}
}
func TestSMTPFinalReplyTimeout(t *testing.T) {
	s := smtpFixture(t)
	client, server := net.Pipe()
	defer server.Close()
	s.dial = func(context.Context) (net.Conn, error) { return client, nil }
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		rd := bufio.NewReader(server)
		io.WriteString(server, "220 ready\r\n")
		for _, reply := range []string{"250-server\r\n250 AUTH PLAIN\r\n", "235 ok\r\n", "250 ok\r\n", "250 ok\r\n", "251 ok\r\n", "354 data\r\n"} {
			if _, e := rd.ReadString('\n'); e != nil {
				return
			}
			if _, e := io.WriteString(server, reply); e != nil {
				return
			}
		}
		for {
			line, e := rd.ReadString('\n')
			if e != nil {
				return
			}
			if line == ".\r\n" {
				break
			}
		}
		var b [1]byte
		server.Read(b[:])
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	r, e := s.Send(ctx, smtpMessage("subject", "body"))
	if r.State != Unknown || e != ErrAttempt {
		t.Fatal(r, e)
	}
	<-done
}
func TestSMTPTLSHandshakeSyntheticCA(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	caCert, e := x509.ParseCertificate(caDER)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), DNSNames: []string{"mail.example.com"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, caCert, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	cert := tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	for _, tc := range []struct {
		name, host     string
		trust, success bool
	}{{"trusted", "mail.example.com", true, true}, {"wronghostname", "wrong.example.com", true, false}, {"untrusted", "mail.example.com", false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = client.SetDeadline(time.Now().Add(time.Second))
			_ = server.SetDeadline(time.Now().Add(time.Second))
			received := make(chan []byte, 1)
			go func() {
				conn := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				defer server.Close()
				if conn.HandshakeContext(ctx) != nil {
					received <- nil
					return
				}
				buf := make([]byte, 64)
				n, _ := conn.Read(buf)
				received <- buf[:n]
			}()
			config := smtpTLSConfig(tc.host)
			if config.InsecureSkipVerify || config.RootCAs != nil || config.MinVersion < tls.VersionTLS12 {
				t.Fatal("production TLS policy")
			}
			config = config.Clone()
			if tc.trust {
				config.RootCAs = roots
			}
			conn, err := smtpHandshake(ctx, client, config)
			if tc.success {
				if err != nil {
					t.Fatal(err)
				}
				conn.Write([]byte("EHLO synthetic.invalid\r\n"))
				client.Close()
				if got := <-received; string(got) != "EHLO synthetic.invalid\r\n" {
					t.Fatal("TLS stream")
				}
			} else {
				if err != ErrAttempt || conn != nil {
					t.Fatal("invalid TLS accepted")
				}
				client.Close()
				if got := <-received; len(got) != 0 {
					t.Fatal("authentication bytes leaked")
				}
			}
		})
	}
}
