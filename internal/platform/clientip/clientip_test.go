package clientip

import "testing"

func TestSharedTrustedChain(t *testing.T) {
	trusted, err := ParseTrustedProxies("127.0.0.1,10.0.0.0/8,::1")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		remote     string
		xff        []string
		real, want string
	}{
		{"127.0.0.1:80", []string{"1.1.1.1", "8.8.8.8, 10.1.2.3"}, "", "8.8.8.8"},
		{"8.8.4.4:80", []string{"1.1.1.1"}, "9.9.9.9", "8.8.4.4"},
		{"[::1]:80", nil, "2606:4700:4700::1111", "2606:4700:4700::1111"},
		{"127.0.0.1:80", []string{"garbage"}, "1.1.1.1", "127.0.0.1"},
		{"127.0.0.1:80", nil, "garbage", "127.0.0.1"},
	} {
		if got := Resolve(tt.remote, tt.xff, tt.real, trusted); got != tt.want {
			t.Errorf("%+v got %s", tt, got)
		}
	}
	for _, raw := range []string{"bad", "127.0.0.1,", "999.0.0.1/32", "::ffff:10.0.0.1/80", "fe80::1%eth0"} {
		if _, err := ParseTrustedProxies(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}
