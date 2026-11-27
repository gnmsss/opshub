package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"

	agentv1 "opshub/gen/opshub/agent/v1"
	identitydomain "opshub/internal/modules/identity/domain"
	"opshub/internal/platform/extension"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

type discoveryFixtureControl struct {
	agentv1.AgentControlServiceClient
	scans atomic.Int32
	start chan struct{}
	ready chan struct{}
}

func (f *discoveryFixtureControl) DiscoverNginxSites(ctx context.Context, req *agentv1.DiscoverNginxSitesRequest, _ ...grpc.CallOption) (*agentv1.DiscoverNginxSitesResponse, error) {
	if req.GetNginxBin() != "/usr/sbin/nginx" {
		return &agentv1.DiscoverNginxSitesResponse{Status: "unavailable"}, nil
	}
	if f.scans.Add(1) == 1 {
		close(f.start)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-f.ready:
	}
	return &agentv1.DiscoverNginxSitesResponse{Status: "ready", DiscoveryMode: "static_fallback", Entries: []*agentv1.NginxInventoryEntry{
		{Id: strings.Repeat("a", 32), Protocol: "stream", Names: []string{"ops.example.test"}, Preview: "SNI fixture redacted preview"},
	}}, nil
}

type discoveryFixtureRouter struct{ c *discoveryFixtureControl }

type discoverySiteAuthorizer struct{ *identitydomain.CEAuthorizer }

func (d discoverySiteAuthorizer) Authorize(ctx context.Context, actor identitydomain.Actor, perm identitydomain.Permission) error {
	if actor.Username == "no-site-read" && perm.Resource == "sites" && perm.Action == "read" {
		return identitydomain.ErrForbidden
	}
	return d.CEAuthorizer.Authorize(ctx, actor, perm)
}

func (r discoveryFixtureRouter) HostStatus(string) hub.Status { return hub.Status{Online: true} }
func (r discoveryFixtureRouter) Disconnect(string)            {}
func (r discoveryFixtureRouter) DialControl(context.Context, string) (agentv1.AgentControlServiceClient, error) {
	return r.c, nil
}
func (r discoveryFixtureRouter) DialVerifiedControl(ctx context.Context, _ string) (agentv1.AgentControlServiceClient, context.Context, error) {
	return r.c, ctx, nil
}

func TestNginxDiscoveryAPIScopePreviewAndRefresh(t *testing.T) {
	a, user := auditFixture(t)
	ctx := t.Context()
	reg := extension.NewRegistry()
	reg.SetAuthorizer(discoverySiteAuthorizer{identitydomain.NewCEAuthorizer()})
	a.cfg.Extensions = reg
	pdb := a.store.PlatformDB()
	now := time.Now().Unix()
	if _, err := pdb.ExecContext(ctx, "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES ('other','other','other',?,?)", now, now); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ id, org string }{{"first", "default"}, {"foreign", "other"}} {
		if _, err := pdb.ExecContext(ctx, "INSERT INTO servers (id, name, org_id, secret_hash, created_at, mode) VALUES (?,?,?,?,?,'agent')", x.id, x.id, x.org, "fixture", now); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.store.SaveWebEnv(ctx, &store.WebEnv{ServerID: "first", Mode: "native", NginxBin: "/usr/sbin/nginx", HTTPPort: 80, HTTPSPort: 443}); err != nil {
		t.Fatal(err)
	}
	token, err := a.store.CreateSession(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	client := &discoveryFixtureControl{start: make(chan struct{}), ready: make(chan struct{})}
	router := discoveryFixtureRouter{client}
	a.cfg.AgentRouter = router
	a.web = web.NewManager(a.store, nil, nil, a.log)
	a.web.SetAgentDialer(router)
	handler := a.Handler()

	const fleet = "/api/sites/discovered"
	const first = fleet + "?server_id=first"
	const foreign = fleet + "?server_id=foreign"
	const missing = fleet + "?server_id=missing"
	denied, err := a.store.CreateUser(ctx, "no-site-read", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	deniedToken, err := a.store.CreateSession(ctx, denied.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{first, missing} {
		if res := doWave2Req(t, handler, deniedToken, http.MethodGet, endpoint, nil); res.Code != http.StatusForbidden {
			t.Fatalf("denied reader learned whether %s exists: %d", endpoint, res.Code)
		}
	}
	if res := doWave2Req(t, handler, token, http.MethodGet, missing, nil); res.Code != http.StatusNotFound {
		t.Fatalf("authorized missing host returned %d", res.Code)
	}
	for _, path := range []string{foreign, foreign + "&refresh=1"} {
		res := doWave2Req(t, handler, token, "GET", path, nil)
		if res.Code != http.StatusForbidden || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("foreign discovery returned %d at %s", res.Code, path)
		}
	}
	res := doWave2Req(t, handler, token, "GET", fleet, nil)
	if res.Code != http.StatusOK || strings.Contains(res.Body.String(), "foreign") || !strings.Contains(res.Body.String(), "pending") {
		t.Fatalf("fleet request did not return only an authorized cached snapshot: %d %s", res.Code, res.Body.String())
	}
	select {
	case <-client.start:
	case <-time.After(2 * time.Second):
		t.Fatal("authorized GET did not schedule discovery")
	}
	for range 3 {
		res = doWave2Req(t, handler, token, "GET", first+"&refresh=1", nil)
		if res.Code != http.StatusOK || client.scans.Load() != 1 {
			t.Fatal("refresh did not preserve a single flight", res.Code, res.Body.String())
		}
	}
	close(client.ready)

	var views []web.NginxDiscovery
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		res = doWave2Req(t, handler, token, "GET", first, nil)
		if err := json.Unmarshal(res.Body.Bytes(), &views); err != nil {
			t.Fatal(err)
		}
		if len(views) == 1 && views[0].Status == "ready" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(views) != 1 || views[0].Status != "ready" || len(views[0].Entries) != 1 ||
		!strings.Contains(res.Body.String(), "SNI fixture redacted preview") || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("scoped inventory did not include a sanitized preview: %d %s", res.Code, res.Body.String())
	}
	res = doWave2Req(t, handler, token, "GET", first+"&refresh=other", nil)
	if res.Code != http.StatusUnprocessableEntity || client.scans.Load() != 1 {
		t.Fatal("invalid refresh accepted or unexpected scan", res.Code)
	}
	res = doWave2Req(t, handler, token, "GET", first+"&refresh=1", nil)
	if res.Code != http.StatusOK || client.scans.Load() != 1 {
		t.Fatal("refresh cooldown did not retain the completed cache", res.Code)
	}
}
