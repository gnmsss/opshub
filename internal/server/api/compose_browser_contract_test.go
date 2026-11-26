//go:build darwin || linux

package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"opshub/internal/server/store"
)

func TestComposeBrowserFixtureOfflineContract(t *testing.T) {
	ui := fs.FS(fstest.MapFS{
		"index.html":        {Data: []byte(`<html><script src="/assets/fixture.js"></script></html>`)},
		"assets/fixture.js": {Data: []byte("/* synthetic asset */")},
	})
	if path := os.Getenv("OPSHUB_COMPOSE_QA_DIST"); path != "" {
		loaded, err := loadComposeBrowserAssets(path)
		if err != nil {
			t.Fatal(err)
		}
		ui = loaded
	}
	// Suppression is an in-memory boundary probe; it does not open a socket or
	// claim a browser actually lost a reply.
	host := "127.0.0.1:47123"
	dropCalls := 0
	healthEntered := make(chan struct{})
	handler, target, counters := makeComposeBrowserFixture(t, ui, host, func(w http.ResponseWriter) bool {
		dropCalls++
		w.WriteHeader(http.StatusGatewayTimeout)
		return true
	}, func(ctx context.Context) { close(healthEntered); <-ctx.Done() })
	var cookie *http.Cookie
	req := func(method, path, auth, origin, authority, source, ticket, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		r.Host, r.RemoteAddr = authority, source
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
		}
		if auth == "valid" && cookie != nil {
			r.AddCookie(cookie)
		}
		if ticket != "" {
			r.Header.Set(composeTicketHeader, ticket)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	local := func(method, path, auth, ticket, body string) *httptest.ResponseRecorder {
		return req(method, path, auth, "http://"+host, host, "127.0.0.1:54321", ticket, body)
	}
	const signIn = `{"username":"` + fixtureComposeUser + `","password":"` + fixtureComposePassword + `"}`
	for _, sample := range [][3]string{{"http://some.invalid", host, "127.0.0.1:1"},
		{"http://" + host, "unknown.invalid", "127.0.0.1:1"},
		{"http://" + host, host, "192.0.2.1:1"}} {
		w := req(http.MethodPost, "/api/auth/login", "", sample[0], sample[1], sample[2], "", signIn)
		if w.Code != http.StatusForbidden {
			t.Fatal("fixture accepted another origin, host or peer")
		}
	}
	index, err := fs.ReadFile(ui, "index.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range []string{"/login", "/docker?tab=compose"} {
		w := local(http.MethodGet, page, "", "", "")
		if w.Code != http.StatusOK || w.Body.String() != string(index) ||
			!strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self'") {
			t.Fatal("fixture did not serve selected frontend bytes with local-only policy")
		}
	}
	if w := local(http.MethodGet, "/assets/missing.js", "", "", ""); w.Code != http.StatusNotFound {
		t.Fatal("fixture served nonexistent asset")
	}
	for _, path := range []string{"/api/unknown-write", "/install.sh", "/download/file", "/api/notification-tests"} {
		if w := local(http.MethodGet, path, "", "", ""); w.Code != http.StatusNotFound {
			t.Fatal("fixture exposed unrelated product path")
		}
	}
	if w := local(http.MethodGet, "/__composeqa/counters", "", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatal("fixture trace reads do not require a real synthetic session")
	}
	if w := local(http.MethodPost, "/api/auth/login", "", "", `{"username":"compose_fixture","password":"wrong"}`); w.Code != http.StatusUnauthorized {
		t.Fatal("fixture bypassed normal authentication")
	}
	login := local(http.MethodPost, "/api/auth/login", "", "", signIn)
	if login.Code != http.StatusOK {
		t.Fatal("actual synthetic login failed")
	}
	for _, c := range login.Result().Cookies() {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("fixture did not use established session cookie")
	}
	health := "/api/servers/" + target + "/docker/compose-health/"
	if counters.HealthGet.Load() != 0 {
		t.Fatal("navigation dispatched health")
	}
	if w := local(http.MethodGet, health+fixtureComposeProject, "", "", ""); w.Code != 401 {
		t.Fatal("unauthenticated health")
	}
	for _, path := range []string{health + fixtureComposeDisabled, health + fixtureComposeProject + "?wrong=1", "/api/servers/0000000000000000/docker/compose-health/" + fixtureComposeProject} {
		if w := local(http.MethodGet, path, "valid", "", ""); w.Code != 404 {
			t.Fatal("unapproved health scope")
		}
	}
	if w := local(http.MethodHead, health+fixtureComposeProject, "valid", "", ""); w.Code != 405 {
		t.Fatal("HEAD dispatched health")
	}
	if w := local(http.MethodGet, health+fixtureComposeProject, "valid", "", ""); w.Code != 200 ||
		!strings.Contains(w.Body.String(), `"probe_disabled":1`) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("fixed synthetic health sample wasn't served")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, health+fixtureComposeProject, nil)
		r.Host, r.RemoteAddr = host, "127.0.0.1:54321"
		r.AddCookie(cookie)
		handler.ServeHTTP(httptest.NewRecorder(), r)
	}()
	select {
	case <-healthEntered:
		cancel()
	case <-ctx.Done():
		t.Fatal("delay control didn't hold the chosen request")
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("canceled health fixture didn't stop")
	}
	if counters.HealthGet.Load() != 2 || counters.HealthDenied.Load() != 3 ||
		counters.HealthDelayed.Load() != 1 || counters.HealthCanceled.Load() != 1 || counters.Dispatch.Load() != 0 {
		t.Fatal("unexpected delayed-health or mutation counters")
	}
	t.Log("synthetic health: GET=2, denied=3, delayed=1, canceled=1, dispatch=0")
	scope := "/api/servers/" + target + "/docker/compose/" + fixtureComposeProject + "/up"
	type response struct {
		Ticket string `json:"ticket"`
		store.ComposeTicketStatus
	}
	decode := func(w *httptest.ResponseRecorder, code int, phase string) response {
		t.Helper()
		var value response
		if w.Code != code || json.Unmarshal(w.Body.Bytes(), &value) != nil || value.Phase != phase {
			t.Fatalf("fixture expected %d/%s, got %d/%s", code, phase, w.Code, value.Phase)
		}
		return value
	}
	prepare := decode(local(http.MethodPost, scope+"/tickets", "valid", "", "{}"), http.StatusCreated, "prepared")
	if len(prepare.Ticket) != 32 {
		t.Fatal("fixture ticket missing")
	}
	lost := local(http.MethodPost, scope+"/tickets/attempt", "valid", prepare.Ticket, "{}")
	if lost.Code != http.StatusGatewayTimeout || lost.Body.Len() != 0 || dropCalls != 1 {
		t.Fatal("fixture did not suppress the actual committed response")
	}
	// Emulate a separate tab/reload using a fresh request and same cookie.
	for i := 0; i < 2; i++ {
		decode(local(http.MethodGet, scope+"/tickets/attempt", "valid", prepare.Ticket, ""), http.StatusOK, "completed")
	}
	decode(local(http.MethodPost, scope+"/tickets/attempt", "valid", prepare.Ticket, "{}"), http.StatusOK, "completed")
	report := local(http.MethodGet, "/__composeqa/counters", "valid", "", "")
	var out map[string]int
	if report.Code != http.StatusOK || json.Unmarshal(report.Body.Bytes(), &out) != nil || len(out) != 11 || out["health_get"] != 2 || out["health_denied"] != 3 || out["health_delayed"] != 1 || out["health_canceled"] != 1 ||
		out["issue"] != 1 || out["execute_post"] != 2 || out["status_get"] != 2 || out["dispatch"] != 1 ||
		out["committed"] != 1 || out["response_dropped"] != 1 || out["legacy_post"] != 0 || counters.Dispatch.Load() != 1 {
		t.Fatal("fixture counters do not prove the response boundary")
	}
	// This fixture never invokes a legacy runner, even when called directly.
	if w := local(http.MethodPost, scope, "valid", "", "{}"); w.Code != http.StatusConflict ||
		counters.Legacy.Load() != 1 || counters.Dispatch.Load() != 1 {
		t.Fatal("legacy path is not trapped")
	}
	if w := local(http.MethodPost, "/api/auth/logout", "valid", "", "{}"); w.Code != http.StatusOK {
		t.Fatal("fixture logout failed")
	}
	w := local(http.MethodGet, "/__composeqa/counters", "valid", "", "")
	if w.Code != http.StatusUnauthorized {
		t.Fatal("logout did not revoke fixture trace access: " + strconv.Itoa(w.Code))
	}
}

func TestComposeBrowserFixtureRejectsForeignAssetMembers(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	index := `<html><script src="/assets/example.js"></script></html>`
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(index), 0600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "private.txt")
	if err := os.WriteFile(outside, []byte("synthetic not served"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "assets", "example.js")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadComposeBrowserAssets(dir); err == nil {
		t.Fatal("accepted symlink in Vite bundle")
	}
	alias := filepath.Join(dir, "assets", "example.js")
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := loadComposeBrowserAssets(dir); err == nil {
		t.Fatal("accepted hardlink in Vite bundle")
	}
}

type composeMemoryConnWriter struct {
	http.ResponseWriter
	conn net.Conn
}

func (w composeMemoryConnWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, nil, nil
}

func TestComposeBrowserFixtureDropClosesWithoutHTTPBytes(t *testing.T) {
	server, client := net.Pipe() // no network listener or executable.
	defer server.Close()
	defer client.Close()
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if !dropFixtureConn(composeMemoryConnWriter{httptest.NewRecorder(), server}) {
		t.Fatal("in-memory response connection was not closed")
	}
	b := make([]byte, 1)
	if n, err := client.Read(b); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("bytes escaped after suppressed response")
	}
}
