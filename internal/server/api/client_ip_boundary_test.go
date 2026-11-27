package api

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"
)

func TestClientIPRejectsAmbiguousRealIPAndDirectTLS(t *testing.T) {
	trusted, err := ParseTrustedProxies("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		real []string
		xff  string
		tls  bool
		want string
	}{
		{name: "single trusted fallback", real: []string{"8.8.8.8"}, want: "8.8.8.8"},
		{name: "duplicate real headers", real: []string{"1.1.1.1", "8.8.8.8"}, want: "127.0.0.1"},
		{name: "comma joined real headers", real: []string{"1.1.1.1, 8.8.8.8"}, want: "127.0.0.1"},
		{name: "XFF instead of ambiguous fallback", real: []string{"1.1.1.1", "8.8.8.8"}, xff: "9.9.9.9", want: "9.9.9.9"},
		{name: "TLS without client certificate ignores XFF", xff: "9.9.9.9", tls: true, want: "127.0.0.1"},
		{name: "TLS without client certificate ignores real IP", real: []string{"8.8.8.8"}, tls: true, want: "127.0.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "http://example.test/", nil)
			r.RemoteAddr = "127.0.0.1:1234"
			for _, ip := range tc.real {
				r.Header.Add("X-Real-IP", ip)
			}
			if tc.xff != "" {
				r.Header.Set("X-Forwarded-For", tc.xff)
			}
			if tc.tls {
				r.TLS = &tls.ConnectionState{HandshakeComplete: true}
			}
			if got := ClientIP(r, trusted); got != tc.want {
				t.Fatalf("got %s want %s", got, tc.want)
			}
		})
	}
}
