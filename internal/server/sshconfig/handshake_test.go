package sshconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"golang.org/x/crypto/ssh"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Only SSH handshakes are performed. No session/channel or remote command is
// opened. NewClientConn itself does not use ClientConfig.Timeout: the fixture
// explicitly bounds the socket deadline, as production callers must also do.
func TestLoopbackPinnedHandshake(t *testing.T) {
	for _, kind := range []string{"password", "private_key"} {
		for _, scenario := range []string{"valid", "wrong_pin", "wrong_credential"} {
			t.Run(kind+"/"+scenario, func(t *testing.T) {
				_, hostKey, e := ed25519.GenerateKey(rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				hostSigner, e := ssh.NewSignerFromKey(hostKey)
				if e != nil {
					t.Fatal(e)
				}
				_, userKey, e := ed25519.GenerateKey(rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				userSigner, _ := ssh.NewSignerFromKey(userKey)
				var authCalls atomic.Int32
				server := &ssh.ServerConfig{}
				if kind == "password" {
					server.PasswordCallback = func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
						authCalls.Add(1)
						if c.User() == "synthetic" && string(p) == "synthetic-password" {
							return nil, nil
						}
						return nil, ErrInvalid
					}
				} else {
					server.PublicKeyCallback = func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
						authCalls.Add(1)
						if c.User() == "synthetic" && string(k.Marshal()) == string(userSigner.PublicKey().Marshal()) {
							return nil, nil
						}
						return nil, ErrInvalid
					}
				}
				server.AddHostKey(hostSigner)
				listener, e := net.Listen("tcp", "127.0.0.1:0")
				if e != nil {
					t.Fatal(e)
				}
				defer listener.Close()
				done := make(chan struct{})
				go func() {
					defer close(done)
					conn, e := listener.Accept()
					if e != nil {
						return
					}
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
					sc, _, _, e := ssh.NewServerConn(conn, server)
					if e == nil {
						sc.Close()
					}
				}()
				pin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey())))
				if scenario == "wrong_pin" {
					pin, _ = fixture(t)
				}
				credential := "synthetic-password"
				if kind == "private_key" {
					block, e := ssh.MarshalPrivateKey(userKey, "")
					if e != nil {
						t.Fatal(e)
					}
					credential = string(pem.EncodeToMemory(block))
				}
				if scenario == "wrong_credential" {
					if kind == "password" {
						credential = "incorrect"
					} else {
						_, credential = fixture(t)
					}
				}
				_, portString, _ := net.SplitHostPort(listener.Addr().String())
				port, _ := strconv.Atoi(portString)
				v, e := Validate("127.0.0.1", port, "synthetic", kind, pin, credential)
				if e != nil {
					t.Fatal(e)
				}
				config, e := ClientConfig(v, credential)
				if e != nil {
					t.Fatal(e)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				conn, e := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
				if e != nil {
					t.Fatal(e)
				}
				defer conn.Close()
				deadline, _ := ctx.Deadline()
				_ = conn.SetDeadline(deadline)
				client, _, _, e := ssh.NewClientConn(conn, listener.Addr().String(), config)
				if client != nil {
					client.Close()
				}
				if (e == nil) != (scenario == "valid") {
					t.Fatal("unexpected handshake", scenario, e)
				}
				select {
				case <-done:
				case <-time.After(4 * time.Second):
					t.Fatal("handshake leaked")
				}
				if scenario == "wrong_pin" && authCalls.Load() != 0 {
					t.Fatal("credentials sent before host pin acceptance")
				}
			})
		}
	}
}
func TestLoopbackHandshakeDeadlineAndCancelledDial(t *testing.T) {
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	done := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	go func() {
		defer close(done)
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		<-release
	}()
	pin, _ := fixture(t)
	v, e := Validate("127.0.0.1", 22, "synthetic", "password", pin, "synthetic")
	if e != nil {
		t.Fatal(e)
	}
	config, _ := ClientConfig(v, "synthetic")
	conn, e := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(100 * time.Millisecond))
	start := time.Now()
	if _, _, _, e = ssh.NewClientConn(conn, listener.Addr().String(), config); e == nil {
		t.Fatal("silent peer handshake succeeded")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("socket deadline not respected")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if c, e := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String()); e == nil {
		c.Close()
		t.Fatal("cancelled dial succeeded")
	}
}
