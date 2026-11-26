package main

import (
	"strings"
	"testing"

	"opshub/internal/server/api"
)

func TestSSHLoopbackStartupExactGate(t *testing.T) {
	full := api.SSHLoopbackCheckPolicy{UserID: 1, Revision: 1, ServerID: "0123456789abcdef", Port: 22022, Pin: "SHA256:" + strings.Repeat("a", 42) + "A"}
	for _, tc := range []struct {
		name                              string
		policy                            api.SSHLoopbackCheckPolicy
		listen, origin, domain, cert, key string
		ok                                bool
	}{
		{"full", full, "127.0.0.1:28443", "https://panel.example.test:28443", "", "cert", "key", true},
		{"no deployment selectors", api.SSHLoopbackCheckPolicy{}, "127.0.0.1:28443", "https://panel.example.test:28443", "", "cert", "key", false},
		{"partial deployment", api.SSHLoopbackCheckPolicy{Port: 22022}, "127.0.0.1:28443", "https://panel.example.test:28443", "", "cert", "key", false},
		{"public listener", full, "0.0.0.0:28443", "https://panel.example.test:28443", "", "cert", "key", false},
		{"IPv6 listener", full, "[::1]:28443", "https://panel.example.test:28443", "", "cert", "key", false},
		{"same panel and SSH port", full, "127.0.0.1:22022", "https://panel.example.test:22022", "", "cert", "key", false},
		{"origin port mismatch", full, "127.0.0.1:28443", "https://panel.example.test:22022", "", "cert", "key", false},
		{"TLS proxy only", full, "127.0.0.1:28443", "https://panel.example.test:28443", "", "", "", false},
		{"automatic certificate", full, "127.0.0.1:28443", "https://panel.example.test:28443", "panel.example.test", "cert", "key", false},
		{"cleartext origin", full, "127.0.0.1:28443", "http://panel.example.test:28443", "", "cert", "key", false},
		{"extra origin path", full, "127.0.0.1:28443", "https://panel.example.test:28443/path", "", "cert", "key", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validateSSHLoopbackStartup(tc.policy, tc.listen, tc.origin, tc.domain, tc.cert, tc.key); got != tc.ok {
				t.Fatalf("trial startup gate %v, expected %v", got, tc.ok)
			}
		})
	}
}
