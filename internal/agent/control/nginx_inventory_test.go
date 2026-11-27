//go:build unix

package control

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/modules/site/domain/nginxparser"
)

func inventoryTestRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func putInventoryFixture(t *testing.T, root, relative, text string) {
	t.Helper()
	p := filepath.Join(root, relative)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func inventoryFixtureHashes(t *testing.T, root string) map[string][32]byte {
	t.Helper()
	hashes := map[string][32]byte{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		hashes[path] = sha256.Sum256(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hashes
}

func TestNginxInventoryHTTPStreamFifteenFileFixture(t *testing.T) {
	root := inventoryTestRoot(t)
	files := map[string]string{
		"nginx.conf":                 "events {}\nhttp { map $http_upgrade $main_upgrade { default upgrade; \x27\x27 close; } include conf.d/*.conf; include sites-enabled/*; }\nstream { include stream-conf.d/*.conf; }\n",
		"conf.d/defaults.conf":       "http2 on;\nssl_certificate tls/leaf.pem;\n",
		"conf.d/upstreams.conf":      "upstream web_api { server 127.0.0.1:3000; server 127.0.0.1:3001 backup; }\n",
		"conf.d/other-redirect.conf": "server {listen 80; server_name other.example.test; return 301 https://other.example.test$request_uri; }\n",
		"conf.d/ops-main.conf": "map $http_upgrade $site_upgrade { default upgrade; \"\" close; }\nserver {\n listen 127.0.0.1:10443 ssl proxy_protocol; listen [::]:443 ssl http2; listen 443 quic;\n server_name ops.example.test www.ops.example.test;\n" +
			" ssl_certificate_key tls/privkey.pem;\n ssl_password_file tls/passwords;\n" +
			" location / { proxy_pass http://web_api; proxy_set_header Authorization 'Bearer FIXTURE_BEARER_121'; proxy_set_header Proxy-Authorization 'FIXTURE_PROXY_AUTH'; proxy_set_header X-API-Key 'FIXTURE_API_KEY'; }\n" +
			" location ~ \"^/api/(v1|v2)\" { include conf.d/extra.inc; }\n" +
			" location /rpc { grpc_pass grpc://web_api; }\n location /python { uwsgi_pass unix:/run/python.sock; }\n location /old { rewrite '^/old' /new redirect; }\n" +
			" location /credentials { proxy_pass https://user:FIXTURE_USERINFO@127.0.0.1:8111; }\n" +
			" auth_basic_user_file tls/.htpasswd; # FIXTURE_PRIVATE_COMMENT\n" +
			" set $opaque '-----BEGIN PRIVATE KEY----- FIXTURE_INLINE_KEY -----END PRIVATE KEY-----';\n}\n" +
			"server { listen 80 default_server; server_name www.ops.example.test OPS.EXAMPLE.TEST.; return 301 https://ops.example.test$request_uri; }\n" +
			"server { listen 80; server_name ops.example.test www.ops.example.test; location ^~ /.well-known/acme-challenge/ { root /var/lib/acme; } }\n",
		"conf.d/acme-only.conf":           "server { listen 80; server_name acme.example.test; location ^~ /.well-known/acme-challenge/ { root /var/lib/acme; } }\n",
		"conf.d/static.conf":              "server {listen 8080; server_name static.example.test; location /assets/ {alias /var/www/assets/;} }\n",
		"conf.d/php.conf":                 "server {listen 8081; server_name php.example.test; location ~ \\.php$ { fastcgi_pass unix:/run/php.sock; } }\n",
		"conf.d/extra.inc":                "proxy_pass http://127.0.0.1:7000;\n",
		"sites-available/custom":          "server {listen 8083; server_name custom.example.test; location / { root /var/www/custom; }}\n",
		"stream-conf.d/00-upstreams.conf": "upstream admin_tls { server 127.0.0.1:10443; }\n",
		"stream-conf.d/01-map.conf":       "map $ssl_preread_server_name $backend { hostnames; ops.example.test admin_tls; default 127.0.0.1:8443; }\n",
		"stream-conf.d/02-sni.conf":       "server { listen 443; ssl_preread on; proxy_pass $backend; }\n",
		"stream-conf.d/03-db.conf":        "server { listen 5432 proxy_protocol; proxy_pass 127.0.0.1:15432; }\n",
		"stream-conf.d/04-cache.conf":     "server { listen 6379 udp; proxy_pass 127.0.0.1:16379; }\n",
	}
	if len(files) != 15 {
		t.Fatal("incomplete discovery fixture")
	}
	for name, body := range files {
		putInventoryFixture(t, root, name, body)
	}
	if err := os.Mkdir(filepath.Join(root, "sites-enabled"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "sites-available/custom"), filepath.Join(root, "sites-enabled/custom")); err != nil {
		t.Fatal(err)
	}
	keyPub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"ops.example.test"}, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, keyPub, key)
	if err != nil {
		t.Fatal(err)
	}
	putInventoryFixture(t, root, "tls/leaf.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	putInventoryFixture(t, root, "tls/privkey.pem", "-----BEGIN PRIVATE KEY-----\nFIXTURE_KEY_123\n-----END PRIVATE KEY-----\n")
	putInventoryFixture(t, root, "tls/passwords", "FIXTURE_TLS_PASSWORD")
	putInventoryFixture(t, root, "tls/.htpasswd", "FIXTURE_HTPASSWD")

	before := inventoryFixtureHashes(t, root)
	keyPath := filepath.Join(root, "tls/privkey.pem")
	if err := os.Chmod(keyPath, 0); err != nil {
		t.Fatal(err)
	}
	view, err := nginxparser.Inspect(t.Context(), localNginxFS{}, filepath.Join(root, "nginx.conf"), []string{root})
	if err != nil || view.GetStatus() != "ready" || view.GetDiscoveryMode() != "static_fallback" {
		t.Fatalf("discovery result %v %v", view, err)
	}
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0 {
		t.Fatal("discovery touched the unreadable private key", err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if after := inventoryFixtureHashes(t, root); !reflect.DeepEqual(before, after) {
		t.Fatal("discovery wrote fixture files")
	}
	data, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"FIXTURE_BEARER", "Authorization", "FIXTURE_PROXY_AUTH", "FIXTURE_API_KEY", "X-API-Key", "FIXTURE_USERINFO", "FIXTURE_PRIVATE_COMMENT", "FIXTURE_INLINE_KEY", "FIXTURE_KEY", "FIXTURE_TLS_PASSWORD", "FIXTURE_HTPASSWD", "privkey.pem", "BEGIN PRIVATE KEY"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("private configuration escaped the agent: %q", secret)
		}
	}
	var ops, sni *agentv1.NginxInventoryEntry
	var db, cache, symlink bool
	for _, e := range view.Entries {
		switch {
		case e.Protocol == "http" && slices.Contains(e.Names, "ops.example.test"):
			if ops != nil {
				t.Fatal("duplicated HTTP site after combining listeners")
			}
			ops = e
		case e.Protocol == "http" && slices.Contains(e.Names, "custom.example.test"):
			symlink = strings.HasSuffix(e.Sources[0].Path, "/sites-enabled/custom") &&
				strings.HasSuffix(e.Sources[0].CanonicalPath, "/sites-available/custom")
		case e.Protocol == "stream":
			l := e.Listeners[0]
			switch l.Port {
			case 443:
				sni = e
			case 5432:
				db = l.ProxyProtocol && l.Transport == "tcp" && e.Routes[0].Target == "127.0.0.1:15432"
			case 6379:
				cache = l.Transport == "udp" && e.Routes[0].Target == "127.0.0.1:16379"
			}
		}
	}
	if ops == nil || sni == nil || !db || !cache || !symlink {
		t.Fatal("missed an HTTP group, symlink, or stream endpoint")
	}
	if !ops.HttpRedirectToHttps || len(ops.Sources) != 3 || ops.Sources[0].EndLine <= ops.Sources[0].Line || !slices.Contains(ops.Kinds, "acme_challenge") ||
		!slices.ContainsFunc(ops.Listeners, func(l *agentv1.NginxInventoryListener) bool {
			return l.Port == 10443 && l.Ssl && l.Http2 && l.ProxyProtocol && l.Address == "127.0.0.1"
		}) {
		t.Fatal("HTTP listener/source/ACME merge lost evidence", ops)
	}
	if !slices.ContainsFunc(ops.Routes, func(r *agentv1.NginxInventoryRoute) bool {
		return r.Location == "/" && r.Target == "http://web_api" && len(r.UpstreamMembers) == 2
	}) || !slices.ContainsFunc(ops.Routes, func(r *agentv1.NginxInventoryRoute) bool {
		return r.Location == "~ ^/api/(v1|v2)" && r.Target == "http://127.0.0.1:7000" &&
			strings.HasSuffix(r.Source.Path, "/conf.d/extra.inc") && r.Source.Line == 1
	}) {
		t.Fatal("distinct HTTP location targets missing", ops.Routes)
	}
	if !sni.TlsPassthrough || len(sni.Routes) != 2 || sni.Routes[0].Sni != "ops.example.test" ||
		!slices.Contains(sni.Routes[0].UpstreamMembers, "127.0.0.1:10443") || len(sni.Certificates) != 0 {
		t.Fatal("stream SNI association incorrect", sni)
	}
	if len(ops.Certificates) != 1 || ops.Certificates[0].NotAfterUnix != notAfter.Unix() || len(ops.Certificates[0].FingerprintSha256) != 64 {
		t.Fatal("disk leaf expiry missing", ops.Certificates)
	}
}

func TestNginxInventoryStaticIncludeBounds(t *testing.T) {
	root, outside := inventoryTestRoot(t), inventoryTestRoot(t)
	main := filepath.Join(root, "nginx.conf")
	putInventoryFixture(t, root, "nginx.conf", "events {}\nhttp { include conf.d/*.conf; }\n")
	putInventoryFixture(t, root, "conf.d/web.conf", "# configuration file /fake.conf:\nserver { listen 80; server_name visible.example.test; }\n")
	view, err := nginxparser.Inspect(t.Context(), localNginxFS{}, main, []string{root})
	if err != nil || view.GetStatus() != "ready" || len(view.GetWarnings()) != 0 || len(view.GetEntries()) != 1 {
		t.Fatalf("static inventory lost a valid station: %v %v", view, err)
	}

	putInventoryFixture(t, outside, "private.conf", "server { server_name not-visible.example.test; }")
	if err := os.Symlink(filepath.Join(outside, "private.conf"), filepath.Join(root, "conf.d/escape.conf")); err != nil {
		t.Fatal(err)
	}
	putInventoryFixture(t, root, "conf.d/loop.conf", "include conf.d/loop.conf;")
	view, err = nginxparser.Inspect(t.Context(), localNginxFS{}, main, []string{root})
	if err != nil || view.GetStatus() != "partial" || len(view.GetEntries()) != 1 ||
		!slices.Contains(view.Entries[0].Names, "visible.example.test") {
		t.Fatalf("loop or path escape mishandled: %v %v", view, err)
	}
}

func TestNginxInventoryBuildPathAndGroupWritableMount(t *testing.T) {
	root := inventoryTestRoot(t)
	customConf := filepath.Join(root, "custom/nonstandard.conf")
	putInventoryFixture(t, root, "custom/nonstandard.conf", "http { server { server_name custom.example.test; } }")
	bin := filepath.Join(root, "nginx")
	bind := filepath.Join(root, "managed", "conf.d")
	putInventoryFixture(t, root, "managed/conf.d/opshub-00-common.conf", "map $http_upgrade $upgrade { default upgrade; '' close; }")
	putInventoryFixture(t, root, "managed/conf.d/site.conf", "server { server_name mounted.example.test; }")
	if err := os.Chmod(bind, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(bind, "site.conf"), 0o664); err != nil {
		t.Fatal(err)
	}
	view, err := discoverNginxSites(t.Context(), &agentv1.DiscoverNginxSitesRequest{DockerManaged: true, NginxBin: bin, NginxConfDir: bind},
		func(_ context.Context, hint string) (string, string) {
			if hint != bin {
				t.Fatalf("wrong configured executable: %s", hint)
			}
			return bin, "configure arguments: --conf-path=" + customConf
		})
	if err != nil || view.GetStatus() != "ready" || len(view.GetWarnings()) != 0 || len(view.GetEntries()) != 2 ||
		!slices.Equal(view.Entries[0].Names, []string{"custom.example.test"}) || !slices.Equal(view.Entries[1].Names, []string{"mounted.example.test"}) {
		t.Fatalf("nonstandard build config or group-writable mount not found: %v (%v)", view, err)
	}
}

func TestNginxInventoryRealBuildInfoFixture(t *testing.T) {
	bin := os.Getenv("OPSHUB_TEST_LOCAL_NGINX_BIN")
	if bin == "" {
		t.Skip("requires the isolated Nginx container fixture")
	}
	trusted, output := probeNginxBuild(t.Context(), bin)
	if trusted != bin || !strings.Contains(output, "nginx version:") || !strings.Contains(output, "--conf-path=") {
		t.Fatalf("direct version probe did not return compiled paths for %s", bin)
	}
}
