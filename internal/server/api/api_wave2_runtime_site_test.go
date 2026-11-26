package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

func setupWave2ATestAPI(t *testing.T) (http.Handler, *store.Store, string, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "opshub.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	box, err := secret.Open(dir)
	if err != nil {
		t.Fatalf("open secret: %v", err)
	}
	st.SetSecretBox(box)

	ctx := context.Background()
	u, err := st.CreateUser(ctx, "admin", "hash")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	sessionTok, err := st.CreateSession(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	enrollTok, _, err := st.CreateEnrollToken(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatalf("create enroll token: %v", err)
	}
	srv, _, err := st.RegisterServer(ctx, enrollTok, store.HostInfo{Hostname: "prod-1"})
	if err != nil {
		t.Fatalf("register server: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, logger)
	issuer, _ := web.NewACMEWithStore(web.LetsEncrypt, "", dir, st, box)
	wm := web.NewManager(st, h, issuer, logger)
	a := New(Config{}, st, h, wm, nil, box, logger)
	return a.Handler(), st, sessionTok, srv.ID
}

func doWave2Req(t *testing.T, handler http.Handler, sessionTok, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionTok})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestWave2ARuntimeAndSiteHTTPAPI(t *testing.T) {
	handler, st, tok, srvID := setupWave2ATestAPI(t)

	// 1. Runtime catalog
	rec := doWave2Req(t, handler, tok, http.MethodGet, "/api/runtimes/catalog", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"compilation_free":true`) {
		t.Fatalf("catalog failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Install PHP 8.3 runtime on server & list + php.ini GET/PUT
	rec = doWave2Req(t, handler, tok, http.MethodPost, "/api/servers/"+srvID+"/runtimes/install", map[string]any{
		"language": "php",
		"version":  "8.3",
		"mode":     "docker",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("install runtime failed: %d %s", rec.Code, rec.Body.String())
	}
	var rtResp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &rtResp)
	if rtResp.ID == "" {
		t.Fatalf("missing runtime id: %s", rec.Body.String())
	}

	rec = doWave2Req(t, handler, tok, http.MethodPut, "/api/servers/"+srvID+"/runtimes/"+rtResp.ID+"/php-ini", map[string]any{
		"memory_limit":        "512M",
		"upload_max_filesize": "100M",
		"post_max_size":       "100M",
		"max_execution_time":  90,
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"memory_limit":"512M"`) {
		t.Fatalf("put php-ini failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doWave2Req(t, handler, tok, http.MethodGet, "/api/servers/"+srvID+"/runtimes/"+rtResp.ID+"/php-ini", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"max_execution_time":90`) {
		t.Fatalf("get php-ini failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Create app instance & verify env secret never leaks in GET response
	rec = doWave2Req(t, handler, tok, http.MethodPost, "/api/runtimes/instances", map[string]any{
		"server_id":       srvID,
		"name":            "api-node",
		"language":        "node",
		"runtime_version": "22",
		"mode":            "native",
		"root_dir":        "/www/wwwroot/api-node",
		"start_argv":      []string{"node", "index.js"},
		"port":            3001,
		"env":             map[string]string{"JWT_SECRET": "top-secret-jwt-value"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create instance failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "top-secret-jwt-value") {
		t.Fatalf("POST instance leaked plaintext env secret: %s", rec.Body.String())
	}
	var instResp struct {
		ID             string   `json:"id"`
		EnvKeys        []string `json:"env_keys"`
		UpstreamTarget string   `json:"upstream_target"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &instResp)
	if instResp.UpstreamTarget != "http://127.0.0.1:3001" || len(instResp.EnvKeys) != 1 || instResp.EnvKeys[0] != "JWT_SECRET" {
		t.Fatalf("unexpected instance response: %+v", instResp)
	}

	// Reject control character injection in start_argv via API
	rec = doWave2Req(t, handler, tok, http.MethodPost, "/api/runtimes/instances", map[string]any{
		"server_id":       srvID,
		"name":            "bad-app",
		"language":        "node",
		"runtime_version": "22",
		"mode":            "native",
		"root_dir":        "/www/wwwroot/bad-app",
		"start_argv":      []string{"node", "index.js\n--evil"},
		"port":            3002,
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for control char in start_argv, got %d %s", rec.Code, rec.Body.String())
	}

	// Filter instances by server_id & language
	rec = doWave2Req(t, handler, tok, http.MethodGet, "/api/runtimes/instances?server_id="+srvID+"&language=node", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), instResp.ID) || strings.Contains(rec.Body.String(), "top-secret-jwt-value") {
		t.Fatalf("list instances failed or leaked secret: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Rewrite presets endpoint
	rec = doWave2Req(t, handler, tok, http.MethodGet, "/api/sites/rewrite-presets", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("rewrite presets failed: %d", rec.Code)
	}
	for _, want := range []string{"wordpress", "thinkphp", "laravel", "vue-history", "typecho", "nextjs"} {
		if !strings.Contains(rec.Body.String(), `"`+want+`"`) {
			t.Errorf("rewrite presets missing %q", want)
		}
	}

	// 5. DNS credentials CRUD — NEVER return plaintext secrets in GET
	rec = doWave2Req(t, handler, tok, http.MethodPost, "/api/dns-credentials", map[string]any{
		"name":     "ali-prod",
		"provider": "aliyun",
		"credentials": map[string]string{
			"access_key_id":     "LTAI5tSecretID1234",
			"access_key_secret": "AliyunTopSecret999888",
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create dns credential failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "AliyunTopSecret999888") {
		t.Fatalf("POST dns-credentials leaked plaintext secret: %s", rec.Body.String())
	}
	var dnsResp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &dnsResp)

	rec = doWave2Req(t, handler, tok, http.MethodGet, "/api/dns-credentials", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), dnsResp.ID) {
		t.Fatalf("list dns credentials failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "AliyunTopSecret999888") || strings.Contains(rec.Body.String(), "LTAI5tSecretID1234") {
		t.Fatalf("GET dns-credentials leaked plaintext secret: %s", rec.Body.String())
	}

	// Patch DNS credential name
	rec = doWave2Req(t, handler, tok, http.MethodPatch, "/api/dns-credentials/"+dnsResp.ID, map[string]any{
		"name": "ali-prod-renamed",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ali-prod-renamed") {
		t.Fatalf("patch dns credential failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Site revisions list + cert/issue dns-01 validation
	ctx := context.Background()
	site := &store.Site{
		ServerID: srvID,
		Name:     "_wildcard.example.com",
		Domains:  []string{"*.example.com"},
		Type:     "proxy",
		Config:   store.SiteConfig{Upstream: "http://127.0.0.1:3001"},
	}
	if err := st.SaveSite(ctx, site); err != nil {
		t.Fatal(err)
	}

	// Missing dns_credential_id for dns-01 returns 422
	rec = doWave2Req(t, handler, tok, http.MethodPost, "/api/sites/1/cert/issue", map[string]any{
		"email":          "ops@example.com",
		"challenge_type": "dns-01",
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 when dns_credential_id missing for dns-01, got %d %s", rec.Code, rec.Body.String())
	}

	// HTTP-01 still rejects wildcard domain
	rec = doWave2Req(t, handler, tok, http.MethodPost, "/api/sites/1/cert/issue", map[string]any{
		"email":          "ops@example.com",
		"challenge_type": "http-01",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wildcard on http-01, got %d %s", rec.Code, rec.Body.String())
	}

	// List revisions returns empty array cleanly
	rec = doWave2Req(t, handler, tok, http.MethodGet, "/api/sites/1/revisions", nil)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("list site revisions failed: %d %s", rec.Code, rec.Body.String())
	}

	// Reject command wrappers, leading '-', and dot paths in start_argv[0] (NEW-05).
	badStartArgvs := [][]string{
		{"/usr/bin/env", "sh"},
		{"/usr/bin/env", "bash", "-c", "id"},
		{"--bad-flag"},
		{"."},
		{"sudo", "node", "app.js"},
	}
	for _, argv := range badStartArgvs {
		recBadArgv := doWave2Req(t, handler, tok, http.MethodPost, "/api/runtimes/instances", map[string]any{
			"server_id":       srvID,
			"name":            "bad-argv-app",
			"language":        "node",
			"runtime_version": "22",
			"mode":            "native",
			"root_dir":        "/www/wwwroot/bad-argv",
			"start_argv":      argv,
			"port":            3001,
		})
		if recBadArgv.Code != http.StatusUnprocessableEntity || !strings.Contains(recBadArgv.Body.String(), "VALIDATION_ERROR") {
			t.Fatalf("expected 422 VALIDATION_ERROR for start_argv %v, got %d %s", argv, recBadArgv.Code, recBadArgv.Body.String())
		}
	}

	// Valid runtime start_argv commands continue to pass cleanly (NEW-05).
	validStartArgvs := []struct {
		name string
		lang string
		ver  string
		port int
		argv []string
	}{
		{"valid-node-srv", "node", "22", 3002, []string{"node", "server.js"}},
		{"valid-java-app", "java", "21", 8081, []string{"/opt/opshub/runtimes/java/21/bin/java", "-jar", "app.jar"}},
		{"valid-py-uvicorn", "python", "3.12", 8001, []string{"python3", "-m", "uvicorn", "main:app"}},
	}
	for _, tc := range validStartArgvs {
		recValid := doWave2Req(t, handler, tok, http.MethodPost, "/api/runtimes/instances", map[string]any{
			"server_id":       srvID,
			"name":            tc.name,
			"language":        tc.lang,
			"runtime_version": tc.ver,
			"mode":            "native",
			"root_dir":        "/www/wwwroot/" + tc.name,
			"start_argv":      tc.argv,
			"port":            tc.port,
		})
		if recValid.Code != http.StatusCreated {
			t.Fatalf("expected 201 Created for valid start_argv %v, got %d %s", tc.argv, recValid.Code, recValid.Body.String())
		}
		var created struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(recValid.Body.Bytes(), &created); err != nil || created.ID == "" {
			t.Fatalf("decode created instance %s: %v body=%s", tc.name, err, recValid.Body.String())
		}
		if delRec := doWave2Req(t, handler, tok, http.MethodDelete, "/api/runtimes/instances/"+created.ID, nil); delRec.Code != http.StatusOK {
			t.Fatalf("cleanup valid instance %s failed: %d", tc.name, delRec.Code)
		}
	}

	// Reject unknown/SSRF endpoint field in DNS credentials (NEW-02).
	recSSRF := doWave2Req(t, handler, tok, http.MethodPost, "/api/dns-credentials", map[string]any{
		"name":     "ssrf-cf",
		"provider": "cloudflare",
		"credentials": map[string]string{
			"api_token": "cf_token_test",
			"endpoint":  "http://169.254.169.254/latest/meta-data/",
		},
	})
	if recSSRF.Code != http.StatusUnprocessableEntity || !strings.Contains(recSSRF.Body.String(), "VALIDATION_ERROR") {
		t.Fatalf("expected 422 VALIDATION_ERROR for custom DNS endpoint, got %d %s", recSSRF.Code, recSSRF.Body.String())
	}

	// Delete DNS credential & runtime instance & runtime installation
	if rec := doWave2Req(t, handler, tok, http.MethodDelete, "/api/dns-credentials/"+dnsResp.ID, nil); rec.Code != http.StatusOK {
		t.Fatalf("delete dns credential failed: %d", rec.Code)
	}
	if rec := doWave2Req(t, handler, tok, http.MethodDelete, "/api/runtimes/instances/"+instResp.ID, nil); rec.Code != http.StatusOK {
		t.Fatalf("delete runtime instance failed: %d", rec.Code)
	}
	if rec := doWave2Req(t, handler, tok, http.MethodDelete, "/api/servers/"+srvID+"/runtimes/"+rtResp.ID, nil); rec.Code != http.StatusOK {
		t.Fatalf("delete runtime installation failed: %d", rec.Code)
	}
}
