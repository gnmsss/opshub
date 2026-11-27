package domain

import (
	"reflect"
	"testing"
)

func TestNginxPathsRejectInjectionAndTraversal(t *testing.T) {
	for _, p := range []string{"nginx", "/", "/tmp/../etc", "/tmp/a..b", "/usr/bin/nginx -t", "/a\n/b", "/a;id", "/a$(id)", "/a`id`", "/a|b", "/a&b", "/a//b", "/a/./b", "/a/"} {
		if ValidNginxPath(p) {
			t.Errorf("accepted %q", p)
		}
	}
	for _, p := range []string{"/usr/sbin/nginx", "/www/server/nginx/sbin/nginx", "/usr/local/openresty/nginx/sbin/nginx", "/www/server/panel/vhost/nginx"} {
		if !ValidNginxPath(p) {
			t.Errorf("rejected %q", p)
		}
	}
}
func TestNginxBuildPathsAndRelativeIncludes(t *testing.T) {
	for _, tc := range []struct{ output, prefix, conf string }{
		{"nginx/1.28.0\nconfigure arguments: --prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf", "/usr/share/nginx", "/etc/nginx/nginx.conf"},
		{"openresty/1.27.1.2\nconfigure arguments: --prefix='/usr/local/openresty/nginx/'", "/usr/local/openresty/nginx", "/usr/local/openresty/nginx/conf/nginx.conf"},
		{`--prefix="/www/server/nginx" --conf-path=conf/nginx.conf`, "/www/server/nginx", "/www/server/nginx/conf/nginx.conf"},
		{"--prefix=/tmp/../unsafe --conf-path=/etc/nginx/nginx.conf;id", "", ""},
	} {
		p, c := NginxBuildPaths(tc.output)
		if p != tc.prefix || c != tc.conf {
			t.Fatalf("%s => %s %s", tc.output, p, c)
		}
	}
	raw := []byte("# include /ignored/*.conf;\nhttp { include conf.d/*.conf; include sites-enabled/*;\n include '/www/server/panel/vhost/nginx/*.conf'; # comment\n include /etc/nginx/conf.d/*.conf;\n include /etc/nginx/conf.d/one.conf;\n include ../escape/*.conf; }")
	want := []string{"/etc/nginx/conf.d", "/etc/nginx/sites-enabled", "/www/server/panel/vhost/nginx"}
	if got := NginxIncludeDirs(raw, "/etc/nginx/nginx.conf"); !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
}

func TestNginxIncludeDiscoveryDoesNotSelectModulesOrNestedServer(t *testing.T) {
	config := []byte(`include /etc/nginx/modules-enabled/*.conf;
http {
  log_format main 'misleading ; include /quoted/*.conf;';
  server { include /nested/*.conf; }
  include /etc/nginx/conf.d/*.conf;
  include sites-enabled/*;
}`)
	want := []string{"/etc/nginx/conf.d", "/etc/nginx/sites-enabled"}
	if got := NginxIncludeDirs(config, "/etc/nginx/nginx.conf"); !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
}
