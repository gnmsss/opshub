package mariadbbackup

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const guardTestNonce = "0123456789abcdef0123456789abcdef"
const guardTestFence = "fedcba9876543210fedcba9876543210"

func TestMariaDBNativeRestoreGuardAcrossOwnedInMemoryPipe(t *testing.T) {
	guard := nativeRestoreGuardStatement("fixture_db", "fixture_user", guardTestNonce)
	fence := "SELECT '" + guardTestFence + "' AS opshub_probe, CONNECTION_ID() AS opshub_connection"
	reply := func(q, nonce, conn, tail string) string {
		return "<?xml version=\"1.0\"?>\n\n<resultset statement=\"" + nativeGuardEscaper.Replace(q) + "\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n  <row>\n\t<field name=\"opshub_probe\">" +
			nonce + "</field>\n\t<field name=\"opshub_connection\">" + conn + "</field>\n  </row>\n" + tail + "</resultset>\n"
	}
	for _, tc := range []struct {
		name, first, second string
		want                bool
	}{
		{"positive", reply(guard, guardTestNonce, "17", ""), reply(fence, guardTestFence, "17", ""), true},
		{"wrong connection", reply(guard, guardTestNonce, "17", ""), reply(fence, guardTestFence, "18", ""), false},
		{"forged echo", reply("SELECT 1", guardTestNonce, "17", ""), "", false},
		{"additional row", reply(guard, guardTestNonce, "17", "<row></row>\n"), "", false},
		{"excessive digits", reply(guard, guardTestNonce, strings.Repeat("9", 28), ""), "", false},
		{"wrong nonce", reply(guard, guardTestFence, "17", ""), "", false},
		{"trailing prior result before fence", reply(guard, guardTestNonce, "17", ""), reply(guard, guardTestNonce, "17", "") + reply(fence, guardTestFence, "17", ""), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			client, server := net.Pipe()
			defer client.Close()
			done := make(chan bool, 1)
			go func() {
				defer server.Close()
				read := bufio.NewReader(server)
				write := func(s string) error {
					for len(s) > 0 {
						k := 13
						if len(s) < k {
							k = len(s)
						}
						if _, err := io.WriteString(server, s[:k]); err != nil {
							return err
						}
						s = s[k:]
					}
					return nil
				}
				if line, err := read.ReadString('\n'); err != nil || line != guard+";\n" {
					done <- false
					return
				}
				if write(tc.first) != nil {
					done <- tc.second == ""
					return
				}
				if tc.second != "" {
					if line, err := read.ReadString('\n'); err != nil || line != fence+";\n" {
						done <- false
						return
					}
					_ = write(tc.second)
				}
				done <- true
			}()
			_, ok := qualifyNativeRestorePipes(ctx, client, client, "fixture_db", "fixture_user", guardTestNonce, guardTestFence)
			if ok != tc.want {
				t.Fatalf("unexpected guard result: %v", ok)
			}
			_ = client.Close()
			if !<-done {
				t.Fatal("owned pipe did not observe expected fixed prelude")
			}
		})
	}
}

func TestMariaDBNativeRestoreGuardCancelClosesStalledPipe(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	if _, ok := qualifyNativeRestorePipes(ctx, c, c, "fixture_db", "fixture_user", guardTestNonce, guardTestFence); ok || ctx.Err() == nil {
		t.Fatal("stalled pipe qualified")
	}
}
