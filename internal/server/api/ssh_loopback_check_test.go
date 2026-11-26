package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

const sshTrialOrigin = "https://panel.example.test"
const sshTrialBody = `{"ack":"check-loopback-ssh-auth-v1","expected_revision":1}`

type sshTrialRecorder struct {
	*httptest.ResponseRecorder
	deadlineUpdates int
}

func (r *sshTrialRecorder) SetReadDeadline(_ time.Time) error {
	r.deadlineUpdates++
	return nil
}

func TestSSHLoopbackPreview(t *testing.T) {
	for _, mode := range []string{"scope", "authenticate", "revoke_in_flight", "revise_in_flight"} {
		t.Run(mode, func(t *testing.T) {
			var l *net.TCPListener
			targetPort := 22022 // scope test has no dial: wrong bindings and bad sealed input only.
			if mode != "scope" {
				if os.Getenv("OPSHUB_API_SSH_LOOPBACK_FIXTURE") != "1" {
					t.Skip("explicit owned loopback fixture")
				}
				var err error
				l, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal("owned IPv4 fixture unavailable")
				}
				defer l.Close()
				targetPort = l.Addr().(*net.TCPAddr).Port
				if l.SetDeadline(time.Now().Add(10*time.Second)) != nil {
					t.Fatal("fixture deadline")
				}
			}
			a, u := auditFixture(t)
			var err error
			a.box, err = secret.New(bytes.Repeat([]byte{7}, 32))
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			issuer, err := a.store.CreateSession(ctx, u.ID, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			another, err := a.store.CreateSession(ctx, u.ID, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			other, err := a.store.CreateUser(ctx, "other-ssh-fixture", "unused-hash")
			if err != nil {
				t.Fatal(err)
			}
			outsider, err := a.store.CreateSession(ctx, other.ID, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			hostSigner, err := ssh.NewSignerFromKey(hostPrivate)
			if err != nil {
				t.Fatal(err)
			}
			clientPub, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			clientKey, err := ssh.NewPublicKey(clientPub)
			if err != nil {
				t.Fatal(err)
			}
			block, err := ssh.MarshalPrivateKey(clientPrivate, "")
			if err != nil {
				t.Fatal(err)
			}
			raw := pem.EncodeToMemory(block)
			defer clear(raw)
			id := "1234567890abcdef"
			enc := "broken synthetic sealed format" // proves failure before any dial.
			if l != nil {
				enc, err = a.box.EncryptBound(secret.Binding{Purpose: sshCredentialPurpose, ServerID: id, Revision: 1}, raw)
				if err != nil {
					t.Fatal(err)
				}
			}
			target := store.SSHConnection{ServerID: id, Name: "fixture", Host: "127.0.0.1", Port: targetPort, Username: "fixture", AuthType: "private_key",
				HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))), EncryptedCredential: enc}
			row, err := a.store.CreateSSHServer(ctx, u.ID, issuer, target)
			if err != nil {
				t.Fatal(err)
			}
			a.cfg.PublicURL = sshTrialOrigin
			policy := SSHLoopbackCheckPolicy{UserID: u.ID, Revision: 1, ServerID: id, Port: targetPort, Pin: ssh.FingerprintSHA256(hostSigner.PublicKey())}
			path := "/api/ssh-servers/" + id
			execute := path + "/verify-loopback"
			request := func(h http.Handler, method, dest, token, origin, body string, tls bool) *httptest.ResponseRecorder {
				root := sshTrialOrigin
				if !tls {
					root = "http://panel.example.test"
				}
				r := httptest.NewRequest(method, root+dest, strings.NewReader(body))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("X-Forwarded-Proto", "https") // not an authority
				if origin != "" {
					r.Header.Set("Origin", origin)
				}
				if token != "" {
					r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
				}
				w := httptest.NewRecorder()
				if origin == "unsupported-writer" {
					r.Header.Set("Origin", sshTrialOrigin)
					h.ServeHTTP(w, r)
				} else {
					rec := &sshTrialRecorder{ResponseRecorder: w}
					h.ServeHTTP(rec, r)
					if r.Method == "POST" && r.TLS != nil && r.Header.Get("Origin") == sshTrialOrigin &&
						rec.deadlineUpdates == 1 && (w.Code != 400 || w.Header().Get("Connection") != "close") {
						t.Error("unread rejected HTTP/1 body lost its read bound")
					}
				}
				return w
			}
			post := func(h http.Handler, token string) *httptest.ResponseRecorder {
				return request(h, "POST", execute, token, sshTrialOrigin, sshTrialBody, true)
			}
			check := func(w *httptest.ResponseRecorder, want int, contains string) {
				t.Helper()
				if w.Code != want || contains != "" && !strings.Contains(w.Body.String(), contains) {
					t.Fatalf("unexpected preview status: HTTP%d expected HTTP%d, body %q", w.Code, want, w.Body.String())
				}
				if bytes.Contains(w.Body.Bytes(), raw) || strings.Contains(w.Body.String(), enc) || strings.Contains(w.Body.String(), issuer) {
					t.Fatal("trial response leaked synthetic secret")
				}
			}
			if l == nil {
				disabled := a.Handler()
				if w := post(disabled, issuer); w.Code < 400 {
					t.Fatal("default route enabled")
				}
				if w := request(disabled, "GET", path, issuer, "", "", true); strings.Contains(w.Body.String(), "loopback_check_available") {
					t.Fatal("default flag exposed")
				}
				a.cfg.SSHLoopbackCheck = policy
				h := a.Handler()
				check(request(h, "GET", path, issuer, "", "", true), 200, `"loopback_check_available":true`)
				if w := request(h, "GET", path, outsider, "", "", true); strings.Contains(w.Body.String(), "loopback_check_available") {
					t.Fatal("unapproved capability exposed")
				}
				check(post(h, outsider), 404, "")
				check(post(h, ""), 401, "")
				check(request(h, "POST", execute, issuer, sshTrialOrigin, sshTrialBody, false), 403, "")
				check(request(h, "POST", execute, issuer, "https://wrong.example.test", sshTrialBody, true), 403, "")
				check(request(h, "POST", execute, issuer, "unsupported-writer", sshTrialBody, true), 503, "未发起连接")
				for _, arg := range []string{
					`{"expected_revision":2,"ack":"check-loopback-ssh-auth-v1"}`,
					`{"expected_revision":1,"ack":"check-loopback-ssh-auth-v1","port":3333}`,
					`{"expected_revision":1,"expected_revision":1,"ack":"check-loopback-ssh-auth-v1"}`,
					`{"expected_revision":1,"ack":"check-loopback-ssh-auth-v1"} {}`,
					strings.Repeat(" ", 520) + sshTrialBody,
				} {
					check(request(h, "POST", execute, issuer, sshTrialOrigin, arg, true), 400, "")
				}
				check(request(h, "POST", execute+"?", issuer, sshTrialOrigin, sshTrialBody, true), 400, "")
				check(request(h, "POST", "/api/ssh-servers/9876543210abcdef/verify-loopback", issuer, sshTrialOrigin, sshTrialBody, true), 404, "")
				a.audit = faultAudit{auditSink: a.store, startFail: true}
				check(post(h, issuer), 503, "")
				a.audit = a.store
				if !a.sshLoopback.acquire(time.Now()) {
					t.Fatal("test reserve")
				}
				check(post(h, issuer), 429, "")
				a.sshLoopback.release()
				check(post(h, issuer), 429, "")
				a.sshLoopback = sshLoopbackState{}
				check(post(h, issuer), 409, "") // bad AEAD cannot initiate a connection
				for _, change := range []func(*SSHLoopbackCheckPolicy){
					func(p *SSHLoopbackCheckPolicy) { p.Port++ },
					func(p *SSHLoopbackCheckPolicy) { p.Pin = ssh.FingerprintSHA256(clientKey) },
				} {
					updated := policy
					change(&updated)
					a.cfg.SSHLoopbackCheck = updated
					if w := request(h, "GET", path, issuer, "", "", true); strings.Contains(w.Body.String(), "loopback_check_available") {
						t.Fatal("deployment mismatch allowed check")
					}
					check(post(h, issuer), 409, "")
				}
				a.cfg.SSHLoopbackCheck = policy
				if !ValidSSHLoopbackCheckOrigin(sshTrialOrigin) || ValidSSHLoopbackCheckOrigin("http://panel.example.test") ||
					ValidSSHLoopbackCheckOrigin("https://panel.example.test/path") ||
					ValidSSHLoopbackCheckOrigin("https://user@panel.example.test") {
					t.Fatal("HTTPS origin contract changed")
				}

				if err := a.store.DeleteSession(ctx, issuer); err != nil {
					t.Fatal(err)
				}
				check(post(h, issuer), 401, "")
				return
			}
			a.cfg.SSHLoopbackCheck = policy
			h := a.Handler()
			entered, release := make(chan struct{}), make(chan struct{})
			defer func() {
				select {
				case <-release:
				default:
					close(release)
				}
			}()
			done := make(chan bool, 1)
			go func() {
				done <- serveOneSSHTrial(t.Context(), l, hostSigner, clientKey, func(ctx context.Context) error {
					select {
					case <-entered:
					default:
						close(entered)
					}
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-release:
						return nil
					}
				})
			}()
			responses := make(chan *httptest.ResponseRecorder, 1)
			go func() { responses <- post(h, issuer) }()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("expected owned authentication attempt")
			}
			check(post(h, another), 429, "")
			switch mode {
			case "revoke_in_flight":
				if err := a.store.DeleteSession(ctx, issuer); err != nil {
					t.Fatal(err)
				}
			case "revise_in_flight":
				target.Name = "fixture updated"
				if _, err := a.store.UpdateSSHServer(ctx, u.ID, another, row.Revision, target); err != nil {
					t.Fatal(err)
				}
			}
			close(release)
			select {
			case w := <-responses:
				if mode == "authenticate" {
					check(w, 200, `"status":"authenticated_then_closed"`)
				} else {
					check(w, 409, "")
				}
			case <-time.After(6 * time.Second):
				t.Fatal("test response timeout")
			}
			select {
			case quiet := <-done:
				if !quiet {
					t.Fatal("fixture did not observe authenticated quiet close")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("fixture connection left open")
			}
			if mode == "authenticate" {
				check(post(h, issuer), 429, "")
			}
		})
	}
}

func TestSSHLoopbackRateWindow(t *testing.T) {
	var state sshLoopbackState
	now := time.Now()
	if !state.acquire(now) || state.acquire(now.Add(time.Minute)) {
		t.Fatal("active request not serialized")
	}
	state.release()
	if state.acquire(now.Add(29*time.Second)) || !state.acquire(now.Add(30*time.Second)) {
		t.Fatal("incorrect cooldown boundary")
	}
	state.release()
}

// A fixture accepts one local Ed25519 authentication and fails if the client
// asks for any SSH channel or global request. It never implements a shell.
func serveOneSSHTrial(ctx context.Context, l *net.TCPListener, host ssh.Signer, key ssh.PublicKey, onKey func(context.Context) error) bool {
	c, err := l.AcceptTCP()
	if err != nil {
		return false
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if deadline, ok := ctx.Deadline(); !ok || c.SetDeadline(deadline) != nil {
		return false
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != "fixture" || !bytes.Equal(k.Marshal(), key.Marshal()) {
			return nil, io.ErrUnexpectedEOF
		}
		return &ssh.Permissions{}, onKey(ctx)
	}}
	cfg.AddHostKey(host)
	peer, channels, requests, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return false
	}
	defer peer.Close()
	for channels != nil || requests != nil {
		select {
		case _, ok := <-channels:
			if ok {
				return false
			}
			channels = nil
		case _, ok := <-requests:
			if ok {
				return false
			}
			requests = nil
		}
	}
	return ctx.Err() == nil && errors.Is(peer.Wait(), io.EOF)
}
