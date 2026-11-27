package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func TestACMEAccountKeyEncryptedInDBAndImportsLegacyFile(t *testing.T) {
	ctx := t.Context()
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "opshub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, err := secret.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Fresh directory: creates encrypted key in DB, never writes plaintext account.key.
	dirURL := "https://acme-fresh.example.test/directory"
	a1, err := NewACMEWithStore(dirURL, "", dataDir, st, box)
	if err != nil {
		t.Fatal(err)
	}
	k1, err := a1.accountKey(ctx, "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(filepath.Join(dataDir, "acme", "account.key")); !os.IsNotExist(statErr) {
		t.Fatalf("plaintext account.key should not be created on disk, stat err=%v", statErr)
	}
	acct, err := st.GetACMEAccount(ctx, "default", dirURL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(acct.AccountKeyEnc, "enc:bound:v1:") || strings.Contains(acct.AccountKeyEnc, "BEGIN") {
		t.Fatalf("account key was not AEAD-encrypted in DB: %q", acct.AccountKeyEnc)
	}

	// Reloading from a fresh ACME instance returns the exact same public key.
	a2, err := NewACMEWithStore(dirURL, "", dataDir, st, box)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := a2.accountKey(ctx, "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	pub1, _ := x509.MarshalPKIXPublicKey(k1.Public())
	pub2, _ := x509.MarshalPKIXPublicKey(k2.Public())
	if string(pub1) != string(pub2) {
		t.Fatal("reloaded ACME account key differed from persisted key")
	}

	// 2. Legacy plaintext account.key on disk is imported into encrypted DB and securely removed.
	legacyDir := t.TempDir()
	legacyKeyPath := filepath.Join(legacyDir, "acme", "account.key")
	if err := os.MkdirAll(filepath.Dir(legacyKeyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	legacyKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	legacyDER, _ := x509.MarshalECPrivateKey(legacyKey)
	if err := os.WriteFile(legacyKeyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: legacyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	legacyURL := "https://acme-legacy.example.test/directory"
	aLegacy, err := NewACMEWithStore(legacyURL, "", legacyDir, st, box)
	if err != nil {
		t.Fatal(err)
	}
	importedKey, err := aLegacy.accountKey(ctx, "legacy@example.com")
	if err != nil {
		t.Fatalf("import legacy account.key: %v", err)
	}
	wantPub, _ := x509.MarshalPKIXPublicKey(legacyKey.Public())
	gotPub, _ := x509.MarshalPKIXPublicKey(importedKey.Public())
	if string(wantPub) != string(gotPub) {
		t.Fatal("imported key does not match legacy account.key")
	}
	if _, statErr := os.Stat(legacyKeyPath); !os.IsNotExist(statErr) {
		t.Fatalf("legacy plaintext account.key was not removed after import: err=%v", statErr)
	}
	acctLegacy, err := st.GetACMEAccount(ctx, "default", legacyURL)
	if err != nil || !strings.HasPrefix(acctLegacy.AccountKeyEnc, "enc:bound:v1:") {
		t.Fatalf("legacy account key not encrypted in DB: %+v err=%v", acctLegacy, err)
	}

	// 3. Store without secret.Box must fail closed.
	aNoBox, err := NewACMEWithStore("https://acme-nobox.example.test/dir", "", dataDir, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aNoBox.accountKey(ctx, "x@example.com"); err == nil {
		t.Fatal("expected fail-closed error when store is set without secret.Box")
	}
}

func TestValidateExtraDirectivesRejectsDangerousConfig(t *testing.T) {
	dangerous := []struct {
		name  string
		extra string
	}{
		{"lua_package_path", "lua_package_path '/tmp/?.lua';"},
		{"content_by_lua_block", "location /x { content_by_lua_block { os.execute('id') } }"},
		{"access_by_lua_file", "access_by_lua_file /tmp/evil.lua;"},
		{"perl_modules", "perl_modules /tmp;"},
		{"perl_set", "perl_set $x 'sub { system(\"id\") }';"},
		{"perl_directive", "perl hello::handler;"},
		{"load_module", "load_module modules/ngx_http_evil.so;"},
		{"include_etc", "include /etc/passwd;"},
		{"include_etc_quoted", `include "/etc/nginx/nginx.conf";`},
		{"include_traversal", "include ../../etc/shadow;"},
		{"root_slash", "root /;"},
		{"root_etc", "root /etc;"},
		{"alias_etc", "alias /etc/nginx/;"},
		{"nul_byte", "add_header X-Test ok;\x00"},
		{"unbalanced_open_brace", "location /api { proxy_pass http://127.0.0.1:8080;"},
		{"unbalanced_close_brace_escape", "}\nserver { listen 80; }"},
		{"unclosed_quote", `add_header X-Test "unclosed;`},
		{"nested_server_block", "server { listen 8080; }"},
		{"js_content", "location /j { js_content main.hello; }"},
	}
	env := testEnv()
	for _, tc := range dangerous {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateExtraDirectives(tc.extra)
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("expected *ValidationError for %s, got %v", tc.name, err)
			}
			s := &store.Site{
				Domains: []string{"safe.example.com"},
				Type:    "static",
				Config:  store.SiteConfig{Extra: tc.extra},
			}
			if nerr := Normalize(s, env); !errors.As(nerr, &ve) {
				t.Fatalf("Normalize did not return *ValidationError for %s: %v", tc.name, nerr)
			}
		})
	}

	safe := []string{
		"",
		"# comment with { unbalanced brace and lua_code_cache\nadd_header X-Frame-Options SAMEORIGIN;",
		"location /api/ {\n    proxy_set_header X-Custom \"value\";\n    expires 7d;\n}",
		"rewrite ^/old/(.*)$ /new/$1 permanent;",
		"root /var/www/my-app/public;",
	}
	for i, extra := range safe {
		if err := ValidateExtraDirectives(extra); err != nil {
			t.Errorf("safe case %d rejected: %v\nextra:\n%s", i, err, extra)
		}
	}
}

func TestParseNginxTestErrorAndApplyReportsLineWithRollback(t *testing.T) {
	raw := "nginx: [emerg] unknown directive \"bogus_directive\" in /etc/nginx/conf.d/opshub-example.com.conf:27\nnginx: configuration file /etc/nginx/nginx.conf test failed\n"
	line, out := ParseNginxTestError(raw)
	if line != 27 {
		t.Fatalf("expected line 27, got %d", line)
	}
	if !strings.Contains(out, "bogus_directive") || !strings.Contains(out, "test failed") {
		t.Fatalf("unexpected sanitized output: %q", out)
	}

	// Non-nginx stderr lines must be stripped.
	if l, o := ParseNginxTestError("PRIVATE_FIXTURE_DIAGNOSTIC\n"); l != 0 || o != "" {
		t.Fatalf("expected non-nginx line stripped, got line=%d out=%q", l, o)
	}

	// Exercise applyLocked with realistic nginx -t failure and verify rollback + structured NginxError.
	env := ResolveEnv(&store.WebEnv{Mode: "native", HTTPPort: 80, HTTPSPort: 443})
	conf := env.ConfPath("example.com")
	prior := managedSiteConfig("# prior valid config\n")
	agent := &nginxErrorAgent{
		certificateAgent: certificateAgent{
			t:        t,
			files:    map[string]string{conf: prior},
			conf:     conf,
			certRoot: env.CertRoot,
		},
		nginxStderr: raw,
	}
	m := &Manager{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	site := &store.Site{
		ServerID: "srv-1",
		Domains:  []string{"example.com"},
		Type:     "proxy",
		Config:   store.SiteConfig{Upstream: "http://127.0.0.1:8080", Extra: "bogus_directive on;"},
	}
	err := m.applyLocked(t.Context(), env, agent, site, "")
	var ne *NginxError
	if !errors.As(err, &ne) {
		t.Fatalf("expected *NginxError, got %v", err)
	}
	if ne.Line != 27 || !ne.DiskRestored || !strings.Contains(ne.Output, "bogus_directive") {
		t.Fatalf("unexpected NginxError: %+v", ne)
	}
	if agent.files[conf] != prior {
		t.Fatalf("config was not rolled back to prior content: %q", agent.files[conf])
	}
}

type nginxErrorAgent struct {
	certificateAgent
	nginxStderr string
}

func (a *nginxErrorAgent) Exec(ctx context.Context, r *agentv1.ExecRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	if strings.Join(r.GetArgv(), " ") == "nginx -t" {
		return &setupExec{messages: []*agentv1.ExecResponse{
			{Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte(a.nginxStderr)}},
			{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: 1}},
		}}, nil
	}
	return a.certificateAgent.Exec(ctx, r, opts...)
}
