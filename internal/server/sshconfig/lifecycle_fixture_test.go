package sshconfig

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Test-only bounded write buffering avoids the SSH version exchange's two
// simultaneous first writes on unbuffered net.Pipe. No sockets are created.
// Enqueue is bounded; all deadlines belong to the underlying in-memory pipe.
type lifecycleConn struct {
	net.Conn
	writes   chan []byte
	closed   chan struct{}
	pumpDone chan struct{}
	once     sync.Once
}

func lifecycleBuffered(c net.Conn) *lifecycleConn {
	b := &lifecycleConn{Conn: c, writes: make(chan []byte, 16), closed: make(chan struct{}), pumpDone: make(chan struct{})}
	go func() {
		defer close(b.pumpDone)
		for {
			select {
			case <-b.closed:
				return
			case p := <-b.writes:
				if _, e := c.Write(p); e != nil {
					b.Close()
					return
				}
			}
		}
	}()
	return b
}
func (b *lifecycleConn) Write(p []byte) (int, error) {
	if len(p) > 64<<10 {
		return 0, errors.New("fixture write bound")
	}
	select {
	case <-b.closed:
		return 0, net.ErrClosed
	default:
	}
	copyP := append([]byte(nil), p...)
	select {
	case <-b.closed:
		return 0, net.ErrClosed
	case b.writes <- copyP:
		return len(p), nil
	default:
		return 0, errors.New("fixture queue full")
	}
}
func (b *lifecycleConn) Close() error {
	b.once.Do(func() { close(b.closed); b.Conn.Close() })
	return nil
}
func lifecycleAwait(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("fixture did not finish:", label)
	}
}

func TestMemorySSHLifecycle(t *testing.T) {
	for _, phase := range []string{"banner", "handshake", "auth"} {
		for _, ending := range []string{"deadline", "cancel"} {
			t.Run(phase+"/"+ending, func(t *testing.T) { runMemoryLifecycle(t, phase, ending) })
		}
	}
	for _, phase := range []string{"success", "reject_auth", "wrong_pin", "close_error", "cancel_on_close"} {
		t.Run(phase, func(t *testing.T) { runMemoryLifecycle(t, phase, "response") })
	}
}
func runMemoryLifecycle(t *testing.T, phase, ending string) {
	key, e := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, 32)))
	if e != nil {
		t.Fatal(e)
	}
	pin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key.PublicKey())))
	if phase == "wrong_pin" {
		seed := make([]byte, 32)
		seed[0] = 1
		k, _ := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
		pin = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey())))
	}
	v, e := Validate("synthetic.invalid", 22, "synthetic", "password", pin, "synthetic-password")
	if e != nil {
		t.Fatal(e)
	}
	var authCalls atomic.Int32
	rawClient, rawServer := net.Pipe()
	client, server := lifecycleBuffered(rawClient), lifecycleBuffered(rawServer)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	phaseReady := make(chan struct{})
	release := make(chan struct{})
	serverDone := make(chan struct{})
	clientDone := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer func() {
		cancel()
		unblock()
		client.Close()
		server.Close()
		waits := []struct {
			ch   <-chan struct{}
			name string
		}{{clientDone, "client"}, {serverDone, "server"}, {client.pumpDone, "client pump"}, {server.pumpDone, "server pump"}}

		for _, w := range waits {
			select {
			case <-w.ch:
			case <-time.After(3 * time.Second):
				t.Errorf("cleanup worker incomplete: %s", w.name)
			}
		}
	}()
	go func() {
		defer close(serverDone)
		defer server.Close()
		_ = server.SetDeadline(time.Now().Add(2 * time.Second))
		if phase == "banner" || phase == "handshake" {
			reader := bufio.NewReader(server)
			if _, e := reader.ReadString('\n'); e != nil {
				return
			}
			if phase == "handshake" {
				if _, e := server.Write([]byte("SSH-2.0-synthetic\r\n")); e != nil {
					return
				}
				var first [1]byte
				if _, e := io.ReadFull(reader, first[:]); e != nil {
					return
				}
			}
			close(phaseReady)
			_, _ = io.Copy(io.Discard, server)
			return
		}
		cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			authCalls.Add(1)
			if phase == "auth" {
				close(phaseReady)
				<-release
				return nil, errors.New("synthetic rejection")
			}
			if phase == "reject_auth" || string(p) != "synthetic-password" {
				return nil, errors.New("synthetic rejection")
			}
			return nil, nil
		}}
		cfg.AddHostKey(key)
		sc, _, _, e := ssh.NewServerConn(server, cfg)
		if e == nil {
			<-release
			sc.Close()
			_ = sc.Wait()
		}
	}()
	result := make(chan VerificationStatus, 1)
	var input net.Conn = client
	if phase == "close_error" {
		input = &verificationFaultConn{Conn: client, closeFail: true}
	}
	if phase == "cancel_on_close" {
		input = &verificationFaultConn{Conn: client, onClose: cancel}
	}
	go func() { defer close(clientDone); result <- VerifyConnected(ctx, input, v, "synthetic-password") }()
	start := time.Now()
	if ending != "response" {
		lifecycleAwait(t, phaseReady, "selected phase")
		start = time.Now()
		if ending == "cancel" {
			cancel()
		} else {
			if e := client.SetDeadline(time.Now().Add(80 * time.Millisecond)); e != nil {
				t.Fatal(e)
			}
		}
	}
	var got VerificationStatus
	select {
	case got = <-result:
	case <-time.After(3 * time.Second):
		t.Fatal("client did not terminate")
	}
	if time.Since(start) > time.Second {
		t.Fatal("termination exceeded fixture bound")
	}
	expected := VerificationFailed
	switch {
	case ending == "deadline":
		expected = VerificationDeadline
	case ending == "cancel":
		expected = VerificationCanceled
	case phase == "success":
		expected = VerificationAuthenticatedClosed
	case phase == "close_error":
		expected = VerificationClosureUnknown
	case phase == "cancel_on_close":
		expected = VerificationCanceled
	case phase == "wrong_pin":
		expected = VerificationPinMismatch
	}
	if got != expected {
		t.Fatal("unexpected safe result", got, expected)
	}
	lifecycleAwait(t, client.closed, "client close")
	if phase == "auth" || phase == "reject_auth" || phase == "success" || phase == "close_error" || phase == "cancel_on_close" {
		if authCalls.Load() != 1 {
			t.Fatal("auth phase evidence", authCalls.Load())
		}
	}
	if (phase == "banner" || phase == "handshake" || phase == "wrong_pin") && authCalls.Load() != 0 {
		t.Fatal("premature authentication")
	}
	// A blocked server callback is fixture-owned and needs explicit release;
	// closing the client cannot cancel arbitrary application callback code.
	unblock()
}
