package apps

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWave5ACatalogAtLeast30TemplatesAndValid(t *testing.T) {
	list := List()
	if len(list) < 30 {
		t.Fatalf("expected >= 30 built-in app templates, got %d", len(list))
	}
	seen := map[string]bool{}
	for _, tpl := range list {
		if seen[tpl.ID] {
			t.Errorf("duplicate template id %q", tpl.ID)
		}
		seen[tpl.ID] = true
		if err := ValidateTemplate(tpl); err != nil {
			t.Errorf("built-in template %q failed validation: %v", tpl.ID, err)
		}
	}
}

func TestWave5ASafeDialerBlocksSSRF(t *testing.T) {
	blockedURLs := []string{
		"http://example.com/catalog.json",               // non-HTTPS
		"https://169.254.169.254/latest/meta-data/",     // AWS/GCP IMDS
		"https://100.100.100.200/latest/meta-data/",     // Alibaba IMDS
		"https://127.0.0.1/catalog.json",                // loopback IPv4
		"https://[::1]/catalog.json",                    // loopback IPv6
		"https://10.0.0.1/catalog.json",                 // RFC1918
		"https://192.168.1.1/catalog.json",              // RFC1918
		"https://localhost/catalog.json",                // localhost
		"https://metadata.google.internal/catalog.json", // GCP metadata host
		"https://user:pass@example.com/catalog.json",    // embedded creds
	}
	for _, u := range blockedURLs {
		if _, err := ValidateCatalogURL(u); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("ValidateCatalogURL(%q) = %v, want ErrSSRFBlocked", u, err)
		}
	}

	// DNS rebinding / resolved private IP must be blocked by SafeDialer.DialContext.
	sd := &SafeDialer{
		LookupIPAddr: func(_ context.Context, _ string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		},
	}
	if _, err := sd.DialContext(context.Background(), "tcp", "evil.example.com:443"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected SafeDialer to block resolved IMDS IP, got %v", err)
	}
}

func TestWave5ASyncCatalogValidatesSchemaAndRejectsMaliciousTemplates(t *testing.T) {
	t.Cleanup(ResetSyncedCatalog)

	// 1. Valid HTTPS catalog served over test TLS server with explicit test client.
	validSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write([]byte(`apps:
  - id: custom-echo
    name: Custom Echo
    category: 开发工具
    description: Test synced app
    website: https://example.com
    web_port: HTTP_PORT
    params:
      - {key: HTTP_PORT, label: Port, type: port, default: "8899"}
    compose: |
      services:
        echo:
          image: hashicorp/http-echo:1.0
          ports:
            - "${HTTP_PORT}:5678"
`))
	}))
	defer validSrv.Close()

	// Note: validSrv uses 127.0.0.1 so ValidateCatalogURL rejects loopback; verify SyncCatalog rejects it first.
	if _, err := SyncCatalog(context.Background(), validSrv.URL, validSrv.Client()); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected loopback TLS test server to be blocked by SSRF guard, got %v", err)
	}

	// 2. Malicious template (privileged container or /etc/shadow host mount) must be rejected by ValidateTemplate.
	malicious := []*Template{
		{
			ID:      "evil-priv",
			Name:    "Evil",
			Compose: "services:\n  a:\n    image: alpine\n    privileged: true\n",
		},
		{
			ID:      "evil-mount",
			Name:    "EvilMount",
			Compose: "services:\n  a:\n    image: alpine\n    volumes:\n      - /etc/shadow:/leak:ro\n",
		},
	}
	for _, tpl := range malicious {
		if err := ValidateTemplate(tpl); !errors.Is(err, ErrInvalidCatalog) {
			t.Errorf("ValidateTemplate(%s) = %v, want ErrInvalidCatalog", tpl.ID, err)
		}
	}
}
