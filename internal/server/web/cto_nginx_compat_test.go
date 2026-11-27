package web

import (
	"strings"
	"testing"

	"opshub/internal/server/store"
)

func TestNginxForkVersionsAndHTTP2Syntax(t *testing.T) {
	for _, tc := range []struct {
		raw, version string
		modern       bool
	}{
		{"openresty/1.25.3.2", "1.25.3.2", true},
		{"OpenResty/1.27.1.2", "1.27.1.2", true},
		{"openresty/1.21.4.3", "1.21.4.3", false},
		{"Tengine/3.1.0 (nginx/1.24.0)", "1.24.0", false},
		{"NGINX/1.25.1", "1.25.1", true},
	} {
		got := nginxVersion(tc.raw)
		if got != tc.version {
			t.Fatal(tc.raw, got)
		}
		if nginxAtLeast(got, [3]int{1, 25, 1}) != tc.modern {
			t.Fatal(got)
		}
		env := ResolveEnv(&store.WebEnv{Mode: "native", HTTPPort: 80, HTTPSPort: 443, NginxVersion: got})
		site := &store.Site{Name: "compat.example", Domains: []string{"compat.example"}, Type: "proxy", Config: store.SiteConfig{Upstream: "http://127.0.0.1:9000"}, CertPEM: "fixture", KeyPEM: "fixture"}
		if actual := strings.Contains(Render(site, env), "http2 on;"); actual != tc.modern {
			t.Fatal(got, actual)
		}
	}
	if got := nginxVersion("Tengine/3.1.0"); got != "3.1.0" {
		t.Fatal(got)
	}
	if !nginxAtLeast("1.25.1-ubuntu1", [3]int{1, 25, 1}) {
		t.Fatal("packaging suffix broke version")
	}
}

func TestManagedWAFIncludeAllowsSafeBaseDirCharacters(t *testing.T) {
	for _, p := range []string{"/opt/opshub@prod+blue/nginx/opshub-waf/site-42.conf", "/opt/opshub@prod+blue/nginx/opshub-waf/site-42*.conf"} {
		if err := ValidateRawSiteConfig("server { include " + p + "; }"); err != nil {
			t.Fatal(p, err)
		}
	}
	for _, p := range []string{"/opt/../etc/nginx/opshub-waf/site-1.conf", "/opt/x;id/nginx/opshub-waf/site-1.conf", "/opt/x$HOME/nginx/opshub-waf/site-1.conf", "/opt/x/nginx/opshub-waf/private.conf"} {
		if isManagedWAFIncludePath(p) {
			t.Fatal("unsafe WAF whitelist", p)
		}
	}
}
