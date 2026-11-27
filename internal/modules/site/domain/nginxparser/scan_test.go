package nginxparser

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
)

type inventoryFixture struct {
	files map[string]string
	dirs  map[string][]string
	links map[string]string
	calls map[string]int
}

func (f inventoryFixture) Canonical(_ context.Context, name string, canInspect func(string) bool) (string, error) {
	f.calls["Canonical "+name]++
	return ResolveLinks(name, canInspect, func(component string) (string, error) {
		f.calls["Identity "+component]++
		return f.links[component], nil
	})
}

func (f inventoryFixture) Read(_ context.Context, name string, _ int) ([]byte, fs.FileInfo, error) {
	f.calls["Read "+name]++
	if body, ok := f.files[name]; ok {
		return []byte(body), nil, nil
	}
	return nil, nil, fs.ErrPermission
}

func (f inventoryFixture) Names(_ context.Context, dir string) ([]string, error) {
	f.calls["ListDir "+dir]++
	return f.dirs[dir], nil
}

func (f inventoryFixture) assertNoLookup(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		for _, op := range []string{"Canonical", "Identity", "Read", "ListDir"} {
			if n := f.calls[op+" "+name]; n != 0 {
				t.Errorf("%s called %d times for %s", op, n, name)
			}
		}
	}
}

func TestInspectDebianModulesAndWebSocketMaps(t *testing.T) {
	const main = "/etc/nginx/nginx.conf"
	const modulesEnabled = "/etc/nginx/modules-enabled"
	const modulesAvailable = "/usr/share/nginx/modules-available/mod-http.conf"
	const modules = "/usr/share/nginx/modules/mod-stream.conf"
	const so = "/usr/share/nginx/modules/ngx_stream_module.so"
	fixture := inventoryFixture{
		files: map[string]string{
			main:             "include modules-enabled/*.conf;\nhttp { map $http_upgrade $upgrade { default upgrade; '' close; } include ./conf.d/site.conf; }",
			modulesAvailable: "load_module /usr/share/nginx/modules/ngx_http_module.so;",
			modules:          "load_module " + so + ";",
			"/etc/nginx/conf.d/site.conf": "map $http_upgrade $site_upgrade { default upgrade; \"\" close; } " +
				"server { server_name token.example.com; include ./snippets/site.conf; }",
			"/etc/nginx/snippets/site.conf": "location /oauth/token { proxy_pass http://127.0.0.1:9000; }",
			so:                              "unreadable binary fixture",
		},
		dirs: map[string][]string{modulesEnabled: {"50-http.conf", "50-stream.conf"}},
		links: map[string]string{
			modulesEnabled + "/50-http.conf":   modulesAvailable,
			modulesEnabled + "/50-stream.conf": modules,
		},
		calls: map[string]int{},
	}
	view, err := Inspect(t.Context(), fixture, main, ConfigRoots)
	if err != nil || view.GetStatus() != "ready" || len(view.GetWarnings()) != 0 || len(view.GetEntries()) != 1 {
		t.Fatalf("standard installation should be complete: %v %v", view, err)
	}
	entry := view.Entries[0]
	if !slices.Equal(entry.Names, []string{"token.example.com"}) || len(entry.Routes) != 1 ||
		entry.Routes[0].Location != "/oauth/token" || !strings.Contains(entry.Preview, "/oauth/token") {
		t.Fatalf("valid names or route were hidden: %v", entry)
	}
	for _, filename := range []string{modulesAvailable, modules, "/etc/nginx/snippets/site.conf"} {
		if fixture.calls["Read "+filename] != 1 {
			t.Errorf("missing approved include: %s", filename)
		}
	}
	fixture.assertNoLookup(t, so)

	fixture.files[main] += "\ninclude ./snippets/../escape.conf;"
	view, err = Inspect(t.Context(), fixture, main, ConfigRoots)
	if err != nil || view.GetStatus() != "partial" || len(view.GetEntries()) != 1 {
		t.Fatalf("traversal must not affect the admitted site: %v %v", view, err)
	}
	fixture.assertNoLookup(t, "/etc/nginx/escape.conf")
}

func TestInspectSensitiveDirectivesHaveNoFilesystemOperations(t *testing.T) {
	const main = "/etc/nginx/nginx.conf"
	const key = "/etc/nginx/tls/opaque.pem"
	const keyAlias = "/etc/nginx/tls/candidate.pem"
	const password = "/etc/nginx/tls/passfile"
	const users = "/etc/nginx/tls/users"
	const public = "/etc/ssl/custom/leaf.pem"
	fixture := inventoryFixture{
		files: map[string]string{
			main: "http { server { listen 443 ssl; server_name example.test; " +
				"ssl_certificate_key ./tls/opaque.pem; ssl_password_file tls/passfile; auth_basic_user_file tls/users; " +
				"ssl_certificate " + public + "; ssl_certificate " + key + "; ssl_certificate " + keyAlias + "; } }",
			public: fixtureLeaf(t),
			// An attempted read of the key, password or user file returns
			// ErrPermission, modeling unreadable mode-0000 files.
		},
		links: map[string]string{keyAlias: key},
		calls: map[string]int{},
	}
	view, err := Inspect(t.Context(), fixture, main, ConfigRoots)
	if err != nil || view.GetStatus() != "ready" || len(view.GetWarnings()) != 0 || len(view.GetEntries()) != 1 ||
		len(view.GetEntries()[0].GetCertificates()) != 3 || view.GetEntries()[0].GetCertificates()[0].Status != "observed" {
		t.Fatalf("private files affected discovery of a public leaf: %v %v", view, err)
	}
	fixture.assertNoLookup(t, key, password, users)
	if fixture.calls["ListDir /etc/nginx/tls"] != 0 {
		t.Fatal("looked up private siblings")
	}
	if fixture.calls["Canonical "+keyAlias] != 1 || fixture.calls["Read "+keyAlias] != 0 {
		t.Fatalf("alias wasn't checked without reading it: %#v", fixture.calls)
	}
	if strings.Contains(view.Entries[0].Preview, "opaque.pem") || strings.Contains(view.Entries[0].Preview, "passfile") {
		t.Fatal("private paths escaped into preview")
	}
}

func TestInspectPublicCertificateRootsAndPrivateNameRules(t *testing.T) {
	const main = "/etc/nginx/nginx.conf"
	valid := []string{"/etc/pki/tls/certs/leaf.crt", "/etc/ssl/custom/monkey.example.com.pem",
		"/etc/acme.sh/example/fullchain.cer", "/root/.acme.sh/example/token.example.com.pem"}
	blocked := []string{"/etc/ssl/private/leaf.pem", "/etc/ssl/custom/privkey2.pem", "/etc/ssl/custom/example-key.pem",
		"/etc/ssl/custom/example_key.pem", "/etc/ssl/custom/example.key", "/etc/ssl/custom/private.pem"}
	fixture := inventoryFixture{files: map[string]string{}, calls: map[string]int{}}
	leaf := fixtureLeaf(t)
	var body strings.Builder
	body.WriteString("http { server { listen 443 ssl; server_name token.example.com;")
	for _, filename := range append(slices.Clone(valid), blocked...) {
		fmt.Fprintf(&body, " ssl_certificate %s;", filename)
		fixture.files[filename] = leaf
	}
	body.WriteString(" } }")
	fixture.files[main] = body.String()
	view, err := Inspect(t.Context(), fixture, main, ConfigRoots)
	if err != nil || view.GetStatus() != "ready" || len(view.GetEntries()) != 1 {
		t.Fatalf("certificate inventory not available: %v %v", view, err)
	}
	certs := view.Entries[0].Certificates
	for _, filename := range valid {
		if fixture.calls["Read "+filename] != 1 || !slices.ContainsFunc(certs, func(cert *agentv1.NginxInventoryCertificate) bool {
			return cert.Path == filename && cert.Status == "observed"
		}) {
			t.Errorf("valid certificate missed: %s", filename)
		}
	}
	fixture.assertNoLookup(t, blocked...)
}

func fixtureLeaf(t *testing.T) string {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
