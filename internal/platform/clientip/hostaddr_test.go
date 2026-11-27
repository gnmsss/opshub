package clientip

import "testing"

func TestPublicHostIPStrictGlobalScope(t *testing.T) {
	for _, value := range []string{
		"127.0.0.1", "::ffff:127.0.0.1", "10.0.0.1", "100.64.0.1", "172.24.46.14", "192.168.0.3",
		"fc00::1", "fe80::1", "169.254.169.254", "::", "::1", "224.0.0.1", "ff02::1", "255.255.255.255",
		"192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.16", "2001:db8::1", "3fff::3",
		"8.8.8.8:80", "8.8.8.8/32", "8.8.8.8,1.1.1.1", "2000::1%nic", "8.8.8.8 ",
	} {
		if _, ok := PublicHostIP(value); ok {
			t.Errorf("accepted nonpublic %q", value)
		}
	}
	for raw, want := range map[string]string{
		"93.184.216.34": "93.184.216.34", "::ffff:8.8.8.8": "8.8.8.8", "2606:4700::1111": "2606:4700::1111",
	} {
		if got, ok := PublicHostIP(raw); !ok || got.String() != want {
			t.Errorf("%q => %s, %v", raw, got, ok)
		}
	}
}
