//go:build darwin || linux

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/bcrypt"

	"opshub/internal/server/docker"
	"opshub/internal/server/store"
)

// Absolutely no production binary contains this fixture. The one fixed
// credential identifies a freshly created synthetic account only.
const fixtureComposeUser = "compose_fixture"
const fixtureComposePassword = "synthetic-compose-fixture-only"
const fixtureComposeProject = "synthetic-compose"
const fixtureComposeDisabled = "synthetic-disabled"

type fixtureComposeCounters struct {
	Issue, Post, Get, Dispatch, Completed, Lost, Legacy    atomic.Int32
	HealthGet, HealthDenied, HealthDelayed, HealthCanceled atomic.Int32
}

type fixtureComposeMarker struct{}
type fixtureComposeRequest struct{ ran bool }

func makeComposeBrowserFixture(t *testing.T, ui fs.FS, host string, drop func(http.ResponseWriter) bool, healthDelay func(context.Context)) (http.Handler, string, *fixtureComposeCounters) {
	t.Helper()
	ledger, err := store.Open(filepath.Join(t.TempDir(), "compose-qa.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	hash, err := bcrypt.GenerateFromPassword([]byte(fixtureComposePassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	viewer, err := ledger.CreateUser(t.Context(), fixtureComposeUser, string(hash))
	if err != nil {
		t.Fatal(err)
	}
	enroll, _, err := ledger.CreateEnrollToken(t.Context(), viewer.ID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	target, _, err := ledger.RegisterServer(t.Context(), enroll, store.HostInfo{Hostname: "synthetic-compose-host"})
	if err != nil {
		t.Fatal(err)
	}
	a := New(Config{WebFS: ui, ComposeTicketPreview: true}, ledger, nil, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	m := http.NewServeMux()
	c := &fixtureComposeCounters{}
	m.HandleFunc("POST /api/auth/login", a.login)
	m.HandleFunc("POST /api/auth/logout", a.logout)
	m.Handle("GET /api/auth/me", a.authed(a.me))
	m.Handle("GET /api/docker/compose/ticket-capability", a.authed(a.composeTicketCapability))
	m.Handle("GET /api/servers", a.authed(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, []any{}) }))
	m.Handle("GET /api/ssh-servers", a.authed(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, []any{}) }))
	m.Handle("GET /api/docker/containers", a.authed(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"servers": []serverDocker{{ID: target.ID, Name: "合成测试服务器", Online: true, Docker: true}}, "containers": []containerView{{
			Container: docker.Container{ID: "synthetic-container", Name: "synthetic", State: "running", Project: fixtureComposeProject,
				Service: "sample", Labels: map[string]string{}},
			ServerID: target.ID, ServerName: "合成测试服务器",
		}, {
			Container: docker.Container{ID: "synthetic-disabled-container", Name: "synthetic-disabled", State: "running",
				Project: fixtureComposeDisabled, Service: "sample", Labels: map[string]string{}},
			ServerID: target.ID, ServerName: "合成测试服务器",
		}}})
	}))
	m.Handle("GET /api/servers/{id}/docker/compose-health/{project}", a.authed(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		u := userFrom(r.Context())
		if u == nil || u.ID != viewer.ID || r.PathValue("id") != target.ID || r.PathValue("project") != fixtureComposeProject ||
			r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			c.HealthDenied.Add(1)
			writeErr(w, http.StatusNotFound, "synthetic health not available")
			return
		}
		if c.HealthGet.Add(1) == 2 && healthDelay != nil {
			c.HealthDelayed.Add(1)
			healthDelay(r.Context())
			if r.Context().Err() != nil {
				c.HealthCanceled.Add(1)
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"observed": 2, "healthy": 1, "unhealthy": 0, "starting": 0,
			"not_running": 0, "probe_disabled": 1, "unknown": 1, "excluded": 2,
			"fixture_field_not_for_panels": "synthetic-health-redaction-marker"})
	}))
	m.Handle(store.ComposeActionAuditPattern, a.authed(func(w http.ResponseWriter, r *http.Request) {
		c.Legacy.Add(1)
		writeErr(w, http.StatusConflict, "fixture forbids legacy writes")
	}))
	m.Handle("GET /__composeqa/counters", a.authed(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, 200, map[string]int32{
			"issue": c.Issue.Load(), "execute_post": c.Post.Load(), "status_get": c.Get.Load(),
			"dispatch": c.Dispatch.Load(), "committed": c.Completed.Load(), "response_dropped": c.Lost.Load(), "legacy_post": c.Legacy.Load(),
			"health_get": c.HealthGet.Load(), "health_denied": c.HealthDenied.Load(),
			"health_delayed": c.HealthDelayed.Load(), "health_canceled": c.HealthCanceled.Load(),
		})
	}))
	a.registerComposeTicketRoutes(m, func(_ http.ResponseWriter, r *http.Request) (func(context.Context) error, bool) {
		if r.PathValue("id") != target.ID || r.PathValue("project") != fixtureComposeProject || r.PathValue("action") != "up" {
			return nil, false
		}
		trace, _ := r.Context().Value(fixtureComposeMarker{}).(*fixtureComposeRequest)
		if trace == nil {
			return nil, false
		}
		return func(context.Context) error {
			trace.ran = true
			c.Dispatch.Add(1)
			return nil
		}, true
	})
	spa := a.spa()
	for _, route := range []string{"GET /{$}", "GET /login", "GET /servers", "GET /docker"} {
		m.Handle(route, spa)
	}
	m.HandleFunc("GET /assets/{asset}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("asset")
		if !composeBrowserAsset.MatchString(name) {
			http.NotFound(w, r)
			return
		}
		if _, err := fs.Stat(ui, "assets/"+name); err != nil {
			http.NotFound(w, r)
			return
		}
		spa.ServeHTTP(w, r)
	})
	var droppedOnce atomic.Bool
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source, _, err := net.SplitHostPort(r.RemoteAddr)
		origins := r.Header.Values("Origin")
		if err != nil || source != "127.0.0.1" || r.Host != host || r.URL.IsAbs() ||
			(r.Method == http.MethodPost && (len(origins) != 1 || origins[0] != "http://"+host)) {
			http.Error(w, "fixture loopback origin required", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		_, pattern := m.Handler(r)
		switch pattern {
		case store.ComposeTicketIssuePattern:
			c.Issue.Add(1)
		case store.ComposeTicketReadPattern:
			c.Get.Add(1)
		case store.ComposeTicketRunPattern:
			c.Post.Add(1)
			marker := &fixtureComposeRequest{}
			buffered := httptest.NewRecorder()
			m.ServeHTTP(buffered, r.WithContext(context.WithValue(r.Context(), fixtureComposeMarker{}, marker)))
			var evidence store.ComposeTicketStatus
			if marker.ran && buffered.Code == http.StatusOK &&
				json.Unmarshal(buffered.Body.Bytes(), &evidence) == nil && evidence.Phase == "completed" {
				c.Completed.Add(1)
				// The actual persisted completion has already returned to the handler.
				// Suppress only the first response for a request that really dispatched.
				if droppedOnce.CompareAndSwap(false, true) && drop(w) {
					c.Lost.Add(1)
					return
				}
			}
			for k, v := range buffered.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(buffered.Code)
			_, _ = w.Write(buffered.Body.Bytes())
			return
		}
		m.ServeHTTP(w, r)
	}), target.ID, c
}

var composeBrowserAsset = regexp.MustCompile(`^[A-Za-z0-9_-]{1,140}\.(js|css|svg|png|woff2?)$`)

// Only explicitly selected Vite output is read into memory; no repo, symlink,
// regular-user data, filesystem aliases, or arbitrary file paths are served.
func loadComposeBrowserAssets(dir string) (fs.FS, error) {
	own, err := filepath.EvalSymlinks(dir)
	if err != nil || !filepath.IsAbs(dir) || own != dir {
		return nil, errors.New("canonical absolute fixture dist required")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	owned := func(fi fs.FileInfo) bool {
		meta, ok := fi.Sys().(*syscall.Stat_t)
		return ok && int(meta.Uid) == os.Geteuid() && fi.Mode().Perm()&0o022 == 0 &&
			(fi.IsDir() || fi.Mode().IsRegular() && meta.Nlink == 1)
	}
	dirInfo, err := root.Stat(".")
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode().Perm() != 0700 || !owned(dirInfo) {
		return nil, errors.New("fixture dist must be a private directory owned by the current user")
	}
	top, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, err
	}
	if len(top) != 2 || top[0].Name() != "assets" || !top[0].IsDir() ||
		top[1].Name() != "index.html" || !top[1].Type().IsRegular() {
		return nil, errors.New("expected fresh Vite dist/index.html and dist/assets only")
	}
	dirEntry, err := root.Lstat("assets")
	if err != nil || !dirEntry.IsDir() || !owned(dirEntry) {
		return nil, errors.New("untrusted assets directory")
	}
	assetRoot, err := root.OpenRoot("assets")
	if err != nil {
		return nil, err
	}
	defer assetRoot.Close()
	openedDir, err := assetRoot.Stat(".")
	if err != nil || !os.SameFile(dirEntry, openedDir) || !owned(openedDir) {
		return nil, errors.New("assets directory changed")
	}
	members, err := fs.ReadDir(assetRoot.FS(), ".")
	if err != nil {
		return nil, err
	}
	if len(members) < 1 || len(members) > 128 {
		return nil, errors.New("unexpected Vite asset count")
	}
	output := fstest.MapFS{}
	count := int64(0)
	copyAsset := func(parent *os.Root, name, outputName string, limit int64) error {
		entry, err := parent.Lstat(name)
		if err != nil || !entry.Mode().IsRegular() || !owned(entry) {
			return errors.New("unexpected named asset")
		}
		file, err := parent.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || !owned(info) || !os.SameFile(entry, info) ||
			info.Size() <= 0 || info.Size() > limit {
			return errors.New("unexpected asset metadata")
		}
		raw, err := io.ReadAll(io.LimitReader(file, limit+1))
		after, pathErr := parent.Lstat(name)
		if err != nil || int64(len(raw)) != info.Size() || pathErr != nil ||
			!owned(after) || !os.SameFile(info, after) || !after.ModTime().Equal(info.ModTime()) || after.Size() != info.Size() {
			return errors.New("unexpected asset bytes")
		}
		count += int64(len(raw))
		if count > 32<<20 {
			return errors.New("fixture bundle too large")
		}
		output[outputName] = &fstest.MapFile{Data: raw}
		return nil
	}
	if err := copyAsset(root, "index.html", "index.html", 64<<10); err != nil {
		return nil, err
	}
	if !bytes.Contains(output["index.html"].Data, []byte(`src="/assets/`)) ||
		bytes.Contains(output["index.html"].Data, []byte(`src="/src/`)) {
		return nil, errors.New("index is not built output")
	}
	for _, e := range members {
		if !e.Type().IsRegular() || !composeBrowserAsset.MatchString(e.Name()) {
			return nil, errors.New("unexpected asset member")
		}
		if err := copyAsset(assetRoot, e.Name(), "assets/"+e.Name(), 8<<20); err != nil {
			return nil, err
		}
	}
	return output, nil
}

func dropFixtureConn(w http.ResponseWriter) bool {
	h, ok := w.(http.Hijacker)
	if !ok {
		return false
	}
	c, _, err := h.Hijack()
	if err != nil {
		return false
	}
	_ = c.Close() // no bytes of the already committed response reach this client
	return true
}

func TestComposeBrowserFixtureServe(t *testing.T) {
	if os.Getenv("OPSHUB_COMPOSE_QA_SERVE") != "1" {
		t.Skip("isolated browser fixture listener requires explicit opt-in")
	}
	if os.Geteuid() == 0 {
		t.Fatal("isolated browser fixture requires an ordinary user")
	}
	ui, err := loadComposeBrowserAssets(os.Getenv("OPSHUB_COMPOSE_QA_DIST"))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	host := listener.Addr().String()
	handler, _, _ := makeComposeBrowserFixture(t, ui, host, dropFixtureConn, func(ctx context.Context) {
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 16384}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	fmt.Printf("Disposable Compose fixture (6 min): http://%s/login; then /docker?tab=compose\n", host)
	lifecycle, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatal(err)
		}
	case <-lifecycle.Done():
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Fatal(err)
		}
	}
}
