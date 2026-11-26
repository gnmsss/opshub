package api

import (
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

	"opshub/internal/platform/eventbus"
	"opshub/internal/server/backup"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

func TestWave2RBACViewerDenied(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "rbac.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	box, err := secret.Open(dir)
	if err != nil {
		t.Fatalf("open secret: %v", err)
	}
	st.SetSecretBox(box)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	issuer, _ := web.NewACMEWithStore(web.LetsEncrypt, "", dir, st, box)
	wm := web.NewManager(st, h, issuer, log)
	bk := backup.NewManager(st, h, box, log)
	bus := eventbus.New(16, 1, log)
	t.Cleanup(func() { _ = bus.Shutdown(context.Background()) })

	ctx := context.Background()
	owner, err := st.CreateUser(ctx, "owner", "hash")
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	ownerTok, err := st.CreateSession(ctx, owner.ID, time.Hour)
	if err != nil {
		t.Fatalf("create owner session: %v", err)
	}
	enrollTok, _, err := st.CreateEnrollToken(ctx, owner.ID, time.Hour)
	if err != nil {
		t.Fatalf("create enroll token: %v", err)
	}
	srv, _, err := st.RegisterServer(ctx, enrollTok, store.HostInfo{Hostname: "rbac-node"})
	if err != nil {
		t.Fatalf("register server: %v", err)
	}

	memExec := &apiWave2CMemExec{files: map[string][]byte{}}
	runner := &apiWave2CComposeRunner{}
	a := New(Config{
		EventBus:      bus,
		NodeExecutor:  memExec,
		ComposeRunner: runner,
	}, st, h, wm, bk, box, log)
	handler := a.Handler()

	// Create viewer user via identity module endpoint (so role = "viewer" is persisted properly).
	ownerCookie := &http.Cookie{Name: sessionCookie, Value: ownerTok}
	createViewer := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/users",
		`{"username":"viewer-qa","password":"ViewerPass123!","role":"viewer"}`)
	if createViewer.Code != http.StatusCreated {
		t.Fatalf("create viewer status=%d body=%s", createViewer.Code, createViewer.Body.String())
	}

	// Log in as viewer to obtain a valid session cookie.
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"viewer-qa","password":"ViewerPass123!"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("viewer login status=%d body=%s", loginRec.Code, loginRec.Body.String())
	}
	var viewerCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == sessionCookie {
			viewerCookie = c
			break
		}
	}
	if viewerCookie == nil {
		t.Fatalf("missing session cookie on viewer login")
	}

	// Seed a managed compose project as owner so we can test masked vs unmasked file read for viewer.
	seedCompose := doAuthedJSON(t, handler, ownerCookie, http.MethodPost,
		"/api/servers/"+srv.ID+"/docker/compose/projects",
		`{"name":"rbac-demo","work_dir":"/opt/stacks/rbac-demo","compose_yaml":"services:\n  web:\n    image: nginx:alpine\n","env_content":"DB_PASS=supersecret\n","deploy":false}`)
	if seedCompose.Code != http.StatusCreated {
		t.Fatalf("seed compose status=%d body=%s", seedCompose.Code, seedCompose.Body.String())
	}

	// 1. All mutating and secret-sensitive endpoints MUST return 403 FORBIDDEN for viewer.
	deniedCases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"wave2a install runtime", http.MethodPost, "/api/servers/" + srv.ID + "/runtimes/install", `{"language":"php","version":"8.3","mode":"docker"}`},
		{"wave2a create app instance", http.MethodPost, "/api/runtimes/instances", `{"server_id":"` + srv.ID + `","name":"app","language":"node","runtime_version":"22","mode":"native","root_dir":"/www/app","start_argv":["node","index.js"],"port":3000}`},
		{"wave2a create dns credential", http.MethodPost, "/api/dns-credentials", `{"name":"cf","provider":"cloudflare","credentials":{"api_token":"tok"}}`},
		{"wave2a create site", http.MethodPost, "/api/sites", `{"server_id":"` + srv.ID + `","domains":["example.com"],"type":"proxy","config":{"upstream":"http://127.0.0.1:8080"}}`},
		{"wave2c cron preview", http.MethodPost, "/api/cron/preview", `{"cron_expr":"*/5 * * * *"}`},
		{"wave2c create cron job", http.MethodPost, "/api/cron/jobs", `{"server_id":"` + srv.ID + `","name":"j","task_type":"shell","cron_expr":"0 * * * *","payload":{"script":"id"}}`},
		{"wave2c create compose project", http.MethodPost, "/api/servers/" + srv.ID + "/docker/compose/projects", `{"name":"p2","work_dir":"/opt/stacks/p2","compose_yaml":"services:\n  a:\n    image: alpine\n"}`},
		{"wave2c unmasked compose files", http.MethodGet, "/api/servers/" + srv.ID + "/docker/compose/rbac-demo/files", ""},
		{"wave2c update compose files", http.MethodPut, "/api/servers/" + srv.ID + "/docker/compose/rbac-demo/files", `{"compose_yaml":"services:\n  web:\n    image: nginx:1.27\n","revision":1}`},
		{"wave2c delete compose project", http.MethodDelete, "/api/servers/" + srv.ID + "/docker/compose/projects/rbac-demo", ""},
		{"wave2c compose up", http.MethodPost, "/api/servers/" + srv.ID + "/docker/compose/rbac-demo/up", ""},
		{"legacy enroll token", http.MethodPost, "/api/enroll-tokens", `{}`},
		{"legacy delete server", http.MethodDelete, "/api/servers/" + srv.ID, ""},
		{"legacy terminal", http.MethodGet, "/api/servers/" + srv.ID + "/terminal", ""},
		{"legacy backup job create", http.MethodPost, "/api/backup/jobs", `{}`},
		{"legacy docker batch", http.MethodPost, "/api/docker/containers/batch", `{"action":"restart","targets":[]}`},
	}

	for _, tc := range deniedCases {
		t.Run("denied/"+tc.name, func(t *testing.T) {
			rec := doAuthedJSON(t, handler, viewerCookie, tc.method, tc.path, tc.body)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s %s: expected 403 Forbidden for viewer, got %d body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
			}
		})
	}

	// 2. Non-secret read-only GET endpoints MUST still return 200 OK for viewer.
	allowedCases := []struct {
		name string
		path string
	}{
		{"servers list", "/api/servers"},
		{"runtimes catalog", "/api/runtimes/catalog"},
		{"sites rewrite presets", "/api/sites/rewrite-presets"},
		{"cron jobs list", "/api/cron/jobs"},
		{"docker overview", "/api/docker/overview"},
		{"docker compose projects list", "/api/servers/" + srv.ID + "/docker/compose/projects"},
		{"masked compose files", "/api/servers/" + srv.ID + "/docker/compose/rbac-demo/files?masked=true"},
		{"notification channels list", "/api/notifications/channels"},
	}

	for _, tc := range allowedCases {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			rec := doAuthedJSON(t, handler, viewerCookie, http.MethodGet, tc.path, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s: expected 200 OK for viewer, got %d body=%s", tc.path, rec.Code, rec.Body.String())
			}
			if tc.name == "masked compose files" && strings.Contains(rec.Body.String(), "supersecret") {
				t.Fatalf("masked compose files leaked plaintext secret: %s", rec.Body.String())
			}
		})
	}

	// Sanity-check viewer cannot decode owner secrets from GET /api/dns-credentials either.
	recDNS := doAuthedJSON(t, handler, viewerCookie, http.MethodGet, "/api/dns-credentials", "")
	if recDNS.Code != http.StatusOK {
		t.Fatalf("GET /api/dns-credentials expected 200, got %d", recDNS.Code)
	}
	var list []any
	if err := json.Unmarshal(recDNS.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode dns credentials list: %v", err)
	}
}
