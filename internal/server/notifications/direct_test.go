package notifications

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func selfSignedTLSConfig(t *testing.T, dnsName string) (*tls.Config, *tls.Config) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(parsed)
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: dnsName}
	return serverTLS, clientTLS
}

func startMockSMTPServer(t *testing.T, starttls bool, serverTLS *tls.Config) (string, *[]string, *sync.Mutex) {
	t.Helper()
	var ln net.Listener
	var err error
	if starttls {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	} else {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var commands []string
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte("220 mock-smtp ready\r\n"))
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					trimmed := strings.TrimRight(line, "\r\n")
					mu.Lock()
					commands = append(commands, trimmed)
					mu.Unlock()
					upper := strings.ToUpper(trimmed)
					switch {
					case strings.HasPrefix(upper, "EHLO "):
						if starttls {
							_, _ = c.Write([]byte("250-mock-smtp\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n"))
						} else {
							_, _ = c.Write([]byte("250-mock-smtp\r\n250 AUTH PLAIN\r\n"))
						}
					case upper == "STARTTLS":
						_, _ = c.Write([]byte("220 Ready to start TLS\r\n"))
						tlsConn := tls.Server(c, serverTLS)
						if err := tlsConn.Handshake(); err != nil {
							return
						}
						c = tlsConn
						r = bufio.NewReader(c)
						starttls = false
					case strings.HasPrefix(upper, "AUTH PLAIN "):
						_, _ = c.Write([]byte("235 Authentication successful\r\n"))
					case strings.HasPrefix(upper, "MAIL FROM:"):
						_, _ = c.Write([]byte("250 OK\r\n"))
					case strings.HasPrefix(upper, "RCPT TO:"):
						_, _ = c.Write([]byte("250 OK\r\n"))
					case upper == "DATA":
						_, _ = c.Write([]byte("354 End data with <CR><LF>.<CR><LF>\r\n"))
						for {
							dataLine, err := r.ReadString('\n')
							if err != nil {
								return
							}
							if dataLine == ".\r\n" {
								break
							}
						}
						_, _ = c.Write([]byte("250 Queued\r\n"))
						return
					default:
						_, _ = c.Write([]byte("250 OK\r\n"))
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), &commands, &mu
}

func TestDirectSenderAllSevenProviders(t *testing.T) {
	ctx := t.Context()

	t.Run("smtp_implicit_with_recipient_override", func(t *testing.T) {
		serverTLS, clientTLS := selfSignedTLSConfig(t, "mail.example.test")
		addr, cmds, mu := startMockSMTPServer(t, false, serverTLS)

		sender := NewDirectSender()
		sender.SMTPDial = func(ctx context.Context, host string, port int, tlsMode string) (net.Conn, error) {
			return tls.Dial("tcp", addr, clientTLS)
		}
		cfg := json.RawMessage(`{"host":"mail.example.test","port":465,"tls_mode":"implicit","username":"ops","password":"secret-pw","from":"alerts@example.test","to":["default@example.test"]}`)
		err := sender.Send(ctx, "smtp", cfg, DirectMessage{
			Subject:   "OpsHub Test",
			Text:      "Hello from SMTP",
			Recipient: "override@example.test",
		})
		if err != nil {
			t.Fatalf("smtp implicit send: %v", err)
		}
		mu.Lock()
		joined := strings.Join(*cmds, "\n")
		mu.Unlock()
		if !strings.Contains(joined, "RCPT TO:<override@example.test>") || strings.Contains(joined, "default@example.test") {
			t.Fatalf("expected recipient override in SMTP RCPT TO, got:\n%s", joined)
		}
	})

	t.Run("smtp_starttls", func(t *testing.T) {
		serverTLS, clientTLS := selfSignedTLSConfig(t, "mail.example.test")
		addr, cmds, mu := startMockSMTPServer(t, true, serverTLS)

		sender := NewDirectSender()
		sender.SMTPDial = func(ctx context.Context, host string, port int, tlsMode string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		}
		sender.SMTPTLSConfig = clientTLS
		cfg := json.RawMessage(`{"host":"mail.example.test","port":587,"tls_mode":"starttls","username":"ops","password":"secret-pw","from":"alerts@example.test","to":["default@example.test"]}`)
		if err := sender.Send(ctx, "smtp", cfg, DirectMessage{Subject: "STARTTLS Test", Text: "Hello STARTTLS"}); err != nil {
			t.Fatalf("smtp starttls send: %v", err)
		}
		mu.Lock()
		joined := strings.Join(*cmds, "\n")
		mu.Unlock()
		if !strings.Contains(joined, "STARTTLS") {
			t.Fatalf("expected STARTTLS command, got:\n%s", joined)
		}
	})

	t.Run("wecom", func(t *testing.T) {
		var gotPath, gotQuery, gotBody string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotQuery = r.URL.RawQuery
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
		}))
		defer srv.Close()

		sender := NewDirectSender()
		sender.HTTPClient = srv.Client()
		sender.EndpointOverrides = map[string]string{"wecom": srv.URL}
		cfg := json.RawMessage(`{"webhook_key":"wecom-secret-key"}`)
		if err := sender.Send(ctx, "wecom", cfg, DirectMessage{Text: "WeCom test"}); err != nil {
			t.Fatalf("wecom send: %v", err)
		}
		if gotPath != "/cgi-bin/webhook/send" || !strings.Contains(gotQuery, "key=wecom-secret-key") || !strings.Contains(gotBody, "WeCom test") {
			t.Fatalf("unexpected wecom request: path=%s query=%s body=%s", gotPath, gotQuery, gotBody)
		}
	})

	t.Run("feishu", func(t *testing.T) {
		var gotBody map[string]any
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"code":0,"msg":"success","data":{}}`))
		}))
		defer srv.Close()

		sender := NewDirectSender()
		sender.HTTPClient = srv.Client()
		sender.EndpointOverrides = map[string]string{"feishu": srv.URL}
		cfg := json.RawMessage(`{"webhook_token":"feishu-tok","signing_secret":"feishu-sign"}`)
		if err := sender.Send(ctx, "feishu", cfg, DirectMessage{Text: "Feishu test"}); err != nil {
			t.Fatalf("feishu send: %v", err)
		}
		if gotBody["sign"] == "" || gotBody["timestamp"] == "" {
			t.Fatalf("expected signed feishu payload, got %+v", gotBody)
		}
	})

	t.Run("dingtalk", func(t *testing.T) {
		var gotQuery string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotQuery = r.URL.RawQuery
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
		}))
		defer srv.Close()

		sender := NewDirectSender()
		sender.HTTPClient = srv.Client()
		sender.EndpointOverrides = map[string]string{"dingtalk": srv.URL}
		cfg := json.RawMessage(`{"access_token":"dt-token","signing_secret":"dt-secret"}`)
		if err := sender.Send(ctx, "dingtalk", cfg, DirectMessage{Text: "DingTalk test"}); err != nil {
			t.Fatalf("dingtalk send: %v", err)
		}
		if !strings.Contains(gotQuery, "access_token=dt-token") || !strings.Contains(gotQuery, "sign=") {
			t.Fatalf("expected signed dingtalk query, got %q", gotQuery)
		}
	})

	t.Run("telegram", func(t *testing.T) {
		var gotPath string
		var gotBody map[string]any
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":42,"date":1700000000,"text":"Telegram test","chat":{"id":-100999,"type":"supergroup"}}}`))
		}))
		defer srv.Close()

		sender := NewDirectSender()
		sender.HTTPClient = srv.Client()
		sender.EndpointOverrides = map[string]string{"telegram": srv.URL}
		cfg := json.RawMessage(`{"bot_token":"123456:tg-secret","chat_id":"-100999"}`)
		if err := sender.Send(ctx, "telegram", cfg, DirectMessage{Text: "Telegram test"}); err != nil {
			t.Fatalf("telegram send: %v", err)
		}
		if gotPath != "/bot123456:tg-secret/sendMessage" || gotBody["chat_id"] != "-100999" {
			t.Fatalf("unexpected telegram request: path=%s body=%+v", gotPath, gotBody)
		}
	})

	t.Run("aliyun_sms_with_recipient_override", func(t *testing.T) {
		var gotAuth, gotQuery string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotQuery = r.URL.RawQuery
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"Code":"OK","Message":"OK","RequestId":"req-12345","BizId":"123456^0"}`))
		}))
		defer srv.Close()

		sender := NewDirectSender()
		sender.HTTPClient = srv.Client()
		sender.EndpointOverrides = map[string]string{"aliyun_sms": srv.URL}
		cfg := json.RawMessage(`{"access_key_id":"akid1234","access_key_secret":"ak-secret","sign_name":"OpsHub","template_code":"SMS_12345","phone_numbers":["13800138000"],"template_params":{"status":"ok"}}`)
		if err := sender.Send(ctx, "aliyun_sms", cfg, DirectMessage{Recipient: "13900139000"}); err != nil {
			t.Fatalf("aliyun_sms send: %v", err)
		}
		if !strings.HasPrefix(gotAuth, "ACS3-HMAC-SHA256 ") || !strings.Contains(gotQuery, "PhoneNumbers=13900139000") {
			t.Fatalf("unexpected aliyun sms request: auth=%q query=%q", gotAuth, gotQuery)
		}
	})

	t.Run("tencent_sms_with_recipient_override", func(t *testing.T) {
		var gotAuth, gotBody string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"Response":{"RequestId":"req-67890","SendStatusSet":[{"Code":"Ok","PhoneNumber":"+8613900139000"}]}}`))
		}))
		defer srv.Close()

		sender := NewDirectSender()
		sender.HTTPClient = srv.Client()
		sender.EndpointOverrides = map[string]string{"tencent_sms": srv.URL}
		cfg := json.RawMessage(`{"secret_id":"tcid1234","secret_key":"tc-secret","sdk_app_id":"1400000001","sign_name":"OpsHub","template_id":"12345","region":"ap-guangzhou","phone_numbers":["13800138000"],"template_params":["ok"]}`)
		if err := sender.Send(ctx, "tencent_sms", cfg, DirectMessage{Recipient: "13900139000"}); err != nil {
			t.Fatalf("tencent_sms send: %v", err)
		}
		if !strings.HasPrefix(gotAuth, "TC3-HMAC-SHA256 ") || !strings.Contains(gotBody, "+8613900139000") {
			t.Fatalf("unexpected tencent sms request: auth=%q body=%q", gotAuth, gotBody)
		}
	})
}

func TestDirectSenderRejectsHTTPRedirects(t *testing.T) {
	targetHit := false
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"errcode":0}`))
	}))
	defer target.Close()

	redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/ssrf", http.StatusFound)
	}))
	defer redirectSrv.Close()

	sender := NewDirectSender()
	sender.HTTPClient = redirectSrv.Client()
	sender.EndpointOverrides = map[string]string{"wecom": redirectSrv.URL}

	err := sender.Send(t.Context(), "wecom", json.RawMessage(`{"webhook_key":"super-secret-wecom-key"}`), DirectMessage{Text: "redirect check"})
	if !errors.Is(err, ErrRedirectRejected) {
		t.Fatalf("expected ErrRedirectRejected, got %v", err)
	}
	if targetHit {
		t.Fatal("redirect target was contacted! SSRF redirect protection failed")
	}
	if strings.Contains(err.Error(), "super-secret-wecom-key") {
		t.Fatal("webhook secret leaked in error")
	}
}

func TestValidateRecipientOverride(t *testing.T) {
	if err := ValidateRecipientOverride("smtp", "ops@example.com"); err != nil {
		t.Fatalf("expected valid email, got %v", err)
	}
	if !errors.Is(ValidateRecipientOverride("smtp", "not-an-email"), ErrInvalidRecipient) {
		t.Fatal("expected ErrInvalidRecipient for invalid email")
	}
	if err := ValidateRecipientOverride("aliyun_sms", "13800138000"); err != nil {
		t.Fatalf("expected valid phone, got %v", err)
	}
	if !errors.Is(ValidateRecipientOverride("tencent_sms", "abc"), ErrInvalidRecipient) {
		t.Fatal("expected ErrInvalidRecipient for invalid phone")
	}
	if !errors.Is(ValidateRecipientOverride("wecom", "someone@example.com"), ErrInvalidRecipient) {
		t.Fatal("expected ErrInvalidRecipient when overriding recipient on webhook channel")
	}
}
