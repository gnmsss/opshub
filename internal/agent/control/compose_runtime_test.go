package control

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestComposeRuntimeFixedOnlyEngineReadFailsClosed(t *testing.T) {
	const id = "ops:fixture-a"
	type fixture struct {
		status        int
		headers, body string
		fakeOK        bool
	}
	for name, tt := range map[string]fixture{
		"known":        {200, "", `{"Labels":["redacted-fixture"],"ID":"ops:fixture-a"}`, true},
		"other-engine": {200, "", `{"ID":"ops:fixture-b"}`, false},
		"duplicate":    {200, "", `{"ID":"ops:fixture-a","ID":"ops:fixture-a"}`, false},
		"case-alias":   {200, "", `{"ID":"ops:fixture-a","Id":"ops:fixture-a"}`, false},
		"nested":       {200, "", `{"Other":{"ID":"ops:fixture-a"}}`, false},
		"extra-object": {200, "", `{"ID":"ops:fixture-a"}{}`, false},
		"truncated":    {200, "", `{"ID":"ops:fixture-a"`, false},
		"unauthorized": {403, "", `{"ID":"ops:fixture-a"}`, false},
		"redirect":     {307, "Location: http://test.invalid/no\r\n", `{"ID":"ops:fixture-a"}`, false},
		"too-long":     {200, "", `{"ID":"ops:fixture-a","Other":"` + strings.Repeat("x", composeInfoLimit) + `"}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			dials := 0
			reply := make(chan error, 1)
			path := t.TempDir()
			c, err := pinnedDockerHTTPClient("/run/synthetic.sock", func(string) (os.FileInfo, error) { return os.Stat(path) },
				func(_ context.Context, network, address string) (net.Conn, error) {
					dials++
					if dials != 1 || network != "unix" || address != "/run/synthetic.sock" {
						return nil, errors.New("wrong dial")
					}
					a, b := net.Pipe()
					go func() {
						defer b.Close()
						_ = b.SetDeadline(time.Now().Add(time.Second))
						req, err := http.ReadRequest(bufio.NewReader(b))
						if err != nil {
							reply <- err
							return
						}
						defer req.Body.Close()
						body, err := io.ReadAll(req.Body)
						if err != nil || req.Method != http.MethodGet || req.URL.RequestURI() != "/info" ||
							req.Host != "docker" || len(body) != 0 || req.Header.Get("Authorization") != "" {
							reply <- errors.New("unexpected fixture request")
							return
						}
						reply <- nil
						_, _ = fmt.Fprintf(b, "HTTP/1.1 %d Test\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n%s", tt.status, tt.headers, len(tt.body), tt.body)
					}()
					return a, nil
				})
			if err != nil {
				t.Fatal(err)
			}
			if got := composeEngineIDMatches(ctx, c, id); got != tt.fakeOK {
				t.Fatal("unexpected engine receipt result")
			}
			if dials != 1 {
				t.Fatal("failed to use exactly one scoped dial")
			}
			select {
			case err := <-reply:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("did not observe fixed engine read")
			}
		})
	}
}

func TestComposeRuntimeInputsAndMandatoryEnv(t *testing.T) {
	checksum := strings.Repeat("a", 64)
	validID := "ops:known-ID_"
	for _, cfg := range []struct {
		checksum, id string
		env          map[string]string
	}{
		{checksum, validID, nil},
		{checksum, validID, map[string]string{pinnedDockerSocketEnv: ""}},
		{checksum, validID, map[string]string{pinnedDockerSocketEnv: "/run/synthetic.sock", "DOCKER_CONTEXT": "ambient"}},
		{strings.ToUpper(checksum), validID, nil},
		{strings.Repeat("j", 64), validID, nil},
		{checksum, "bad\n", nil},
		{checksum, strings.Repeat("a", 129), nil},
	} {
		if CheckComposeRuntime(t.Context(), func(k string) (string, bool) { v, ok := cfg.env[k]; return v, ok }, cfg.checksum, cfg.id, false) != ComposeRuntimeInputRejected {
			t.Fatal("invalid inputs reached runtime")
		}
	}
	if _, ok := composeRuntimeInputs(checksum, validID); !ok {
		t.Fatal("valid pinned identity rejected")
	}
}

// A successful earlier HTTP read and a stable-looking Engine ID must not
// permit a second HTTP request when the conn gate reports peer replacement.
func TestComposeRuntimeStablePeerRequiresBothVerifiedConnections(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		stopBefore, stopAfter, wrongAt int
		expected                       bool
		dials, reads                   int
	}{
		{"stable", 0, 0, 0, true, 2, 2},
		{"replacement-before-send", 2, 0, 0, false, 2, 1},
		{"death-after-first-read", 0, 1, 0, false, 1, 1},
		{"death-after-second-read", 0, 2, 0, false, 2, 2},
		{"second-engine-id-changed", 0, 0, 2, false, 2, 2},
		{"first-engine-id-changed", 0, 0, 1, false, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			dials := 0
			requests := make(chan bool, 2)
			got := observeTwoComposeConnections(ctx, "fixture-engine", func() (net.Conn, error) {
				dials++
				if dials == tc.stopBefore {
					return nil, errors.New("inert changed peer")
				}
				id := "fixture-engine"
				if dials == tc.wrongAt {
					id = "different-engine"
				}
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					_ = b.SetDeadline(time.Now().Add(time.Second))
					r, err := http.ReadRequest(bufio.NewReader(b))
					requests <- err == nil && r.Method == "GET" && r.URL.RequestURI() == "/info"
					if err != nil {
						return
					}
					_ = r.Body.Close()
					raw := fmt.Sprintf("{\"ID\":%q}", id)
					_, _ = fmt.Fprintf(b, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(raw), raw)
				}()
				return a, nil
			}, func(n int) bool { return n != tc.stopAfter })
			if got != tc.expected || dials != tc.dials || len(requests) != tc.reads {
				t.Fatal("stable-peer receipt admitted an unsafe read sequence")
			}
			for i := 0; i < tc.reads; i++ {
				if !<-requests {
					t.Fatal("unexpected request")
				}
			}
		})
	}
}
