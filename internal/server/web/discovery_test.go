package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/modules/site/domain/nginxparser"
	"opshub/internal/server/store"
)

func TestDiscoveryParsesInstalledCommonConf(t *testing.T) {
	const file = "/etc/nginx/conf.d/opshub-00-common.conf"
	parsed, err := nginxparser.Parse(file, file, CommonConf)
	if err != nil || len(parsed.Nodes) != 1 || len(parsed.Nodes[0].Children) != 2 ||
		!slices.Equal(parsed.Nodes[0].Children[1].Args, []string{"close"}) {
		t.Fatalf("installed CommonConf was not parsed: %v %v", parsed, err)
	}
}

func TestDiscoveryWarningsDeduplicatedAndCleanHTTPSIsQuiet(t *testing.T) {
	response := &agentv1.DiscoverNginxSitesResponse{Status: "ready", DiscoveryMode: "static_fallback"}
	if view := discoveryObservation(response, nil); len(view.Warnings) != 0 {
		t.Fatal("successful static discovery showed a warning", view.Warnings)
	}
	response.Status, response.Truncated = "partial", true
	response.Warnings = []string{"部分配置文件无法完成扫描。", "  部分配置文件无法完成扫描。 ", "发现结果达到大小限制。", ""}
	view := discoveryObservation(response, nil)
	if want := []string{"部分配置文件无法完成扫描。", "发现结果达到大小限制。"}; !slices.Equal(view.Warnings, want) {
		t.Fatalf("unexpected forwarded warnings: %v", view.Warnings)
	}
}

func TestNginxDiscoveryExternalDedupeAndPreviewBoundary(t *testing.T) {
	env := ResolveEnv(&store.WebEnv{Mode: "native"})
	cfg := env.ConfPath("demo.example")
	domain := "demo.example"
	entries := []*agentv1.NginxInventoryEntry{
		{Id: strings.Repeat("1", 32), Protocol: "http", Names: []string{domain}, Sources: []*agentv1.NginxInventorySource{{Path: cfg, CanonicalPath: cfg, ManagedHeader: true}}, Preview: "managed fixture"},
		{Id: strings.Repeat("2", 32), Protocol: "http", Names: []string{domain}, Sources: []*agentv1.NginxInventorySource{{Path: "/etc/nginx/conf.d/external.conf", CanonicalPath: "/etc/nginx/conf.d/external.conf"}}, Preview: "sanitized fixture"},
		{Id: strings.Repeat("3", 32), Protocol: "stream", Names: []string{domain}, Sources: []*agentv1.NginxInventorySource{{Path: "/etc/nginx/sni.conf", CanonicalPath: "/etc/nginx/sni.conf"}}},
	}
	view := discoveryObservation(&agentv1.DiscoverNginxSitesResponse{Entries: entries, Status: "ready", DiscoveryMode: "static_fallback"}, nil)
	view.Entries = externalNginxEntries(view.Entries, env, "default", []*store.Site{{OrgID: "default", Name: domain, Domains: []string{domain}}})
	if len(view.Entries) != 2 || !view.Entries[0].Conflict || !view.Entries[1].Conflict || view.Entries[1].Protocol != "stream" {
		t.Fatal("lost the external config or conflict evidence", view)
	}
	body, err := json.Marshal(view)
	if err != nil || !strings.Contains(string(body), "sanitized fixture") || strings.Contains(string(body), "managed fixture") {
		t.Fatalf("visible previews do not match the external rows: %s, %v", body, err)
	}
}

func TestExternalNginxOwnershipGuards(t *testing.T) {
	st, manager, e := setupFixture(t)
	env := ResolveEnv(e)
	const foreign = "server { listen 10443 ssl proxy_protocol; server_name manual.example; }\n"
	s := &store.Site{ServerID: e.ServerID, Name: "manual.example", Domains: []string{"manual.example"},
		Type: "proxy", Config: store.SiteConfig{Upstream: "http://127.0.0.1:8088"}}
	conf := env.ConfPath(s.Name)
	if err := st.SaveSite(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	f := &certificateAgent{t: t, files: map[string]string{conf: foreign}, conf: conf, certRoot: env.CertRoot}
	manager.SetAgentDialer(nativePathDialer{f})
	for _, operation := range []func() error{
		func() error { return manager.Apply(t.Context(), s, "") },
		func() error { return manager.ApplyRawConfig(t.Context(), s, "server { listen 80; }") },
		func() error { return manager.Remove(t.Context(), s, false) },
	} {
		if err := operation(); !errors.Is(err, ErrSiteConfigOwnership) || f.files[conf] != foreign {
			t.Fatalf("external file accepted or modified: %v", err)
		}
	}
	for _, call := range f.calls {
		if !strings.HasPrefix(call, "read ") {
			t.Fatal("sent mutation to existing external config", f.calls)
		}
	}
	common := path.Join(env.ConfDir, "opshub-00-common.conf")
	setup := &diagnosticAgent{setupAgent: &setupAgent{t: t, st: st, id: e.ServerID, conf: "http { include /etc/nginx/conf.d/*.conf; }"},
		files: map[string]string{common: foreign}}
	if err := manager.setupEnvWithControl(context.Background(), e, setup, func(string) {}); err == nil ||
		setup.writes != 0 || setup.files[common] != foreign || slices.Contains(setup.calls, "nginx -s reload") {
		t.Fatalf("setup rewrote or reloaded external common file: %v %v", err, setup.calls)
	}
}

func TestLegacyHeaderlessRevisionCanBeEditedRolledBackAndRemoved(t *testing.T) {
	st, manager, e := setupFixture(t)
	s := &store.Site{ServerID: e.ServerID, Name: "legacy.example", Domains: []string{"legacy.example"},
		Type: "proxy", Config: store.SiteConfig{Upstream: "http://127.0.0.1:8088"}}
	if err := st.SaveSite(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	const legacy = "server { listen 80; server_name legacy.example; }\n"
	if _, err := st.PlatformDB().ExecContext(t.Context(), `INSERT INTO site_config_revisions
		(id, org_id, site_id, config_text, comment, actor, created_at) VALUES ('legacy-applied', ?, ?, ?, 'rollback to prior', 'owner', 1)`,
		s.OrgID, s.ID, legacy); err != nil {
		t.Fatal(err)
	}
	env := ResolveEnv(e)
	conf := env.ConfPath(s.Name)
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"edit", func() error { return manager.Apply(t.Context(), s, "") }},
		{"raw rollback", func() error { return manager.ApplyRawConfig(t.Context(), s, legacy) }},
		{"remove", func() error { return manager.Remove(t.Context(), s, false) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &certificateAgent{t: t, files: map[string]string{conf: legacy}, conf: conf, certRoot: env.CertRoot}
			manager.SetAgentDialer(nativePathDialer{f})
			if err := tc.run(); err != nil {
				t.Fatal(err)
			}
			body, exists := f.files[conf]
			if tc.name == "remove" && exists || tc.name != "remove" && !nginxparser.HasHeader(body, nginxparser.ManagedSiteHeader) {
				t.Fatalf("unexpected state after %s", tc.name)
			}
		})
	}
	// A path with identical bytes does not confer authority on a different site.
	orphan := *s
	orphan.ID, orphan.Name = 0, "unregistered.example"
	orphanPath := env.ConfPath(orphan.Name)
	f := &certificateAgent{t: t, files: map[string]string{orphanPath: legacy}, conf: orphanPath, certRoot: env.CertRoot}
	manager.SetAgentDialer(nativePathDialer{f})
	if err := manager.Remove(t.Context(), &orphan, false); !errors.Is(err, ErrSiteConfigOwnership) || f.files[orphanPath] != legacy {
		t.Fatalf("unregistered file was accepted: %v", err)
	}
}

type queuedDiscoveryControl struct {
	agentv1.AgentControlServiceClient
	started chan struct{}
	release chan struct{}
}

func (c *queuedDiscoveryControl) DiscoverNginxSites(ctx context.Context, _ *agentv1.DiscoverNginxSitesRequest, _ ...grpc.CallOption) (*agentv1.DiscoverNginxSitesResponse, error) {
	c.started <- struct{}{}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.release:
		return &agentv1.DiscoverNginxSitesResponse{Status: "ready"}, nil
	}
}

func TestNginxDiscoveryFleetQueuesBeyondFourAndSkipsOffline(t *testing.T) {
	st, manager, _ := setupFixture(t)
	fixture := &queuedDiscoveryControl{started: make(chan struct{}, 6), release: make(chan struct{})}
	defer close(fixture.release)
	manager.SetAgentDialer(nativePathDialer{fixture})
	servers := make([]*store.Server, 0, 6)
	for i := range 6 {
		id := fmt.Sprintf("inventory-%d", i)
		if _, err := st.PlatformDB().ExecContext(t.Context(), "INSERT INTO servers(id,name,secret_hash,created_at,mode) VALUES(?,?,?,1,'agent')", id, id, "fixture"); err != nil {
			t.Fatal(err)
		}
		server, err := st.GetServer(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		servers = append(servers, server)
		view, err := manager.NginxDiscovery(t.Context(), server, i != 5, true)
		if err != nil || (i == 5 && (view.Status != "offline" || view.Refreshing)) || (i < 5 && !view.Refreshing) {
			t.Fatalf("unexpected host scan scheduling: %v %+v", err, view)
		}
	}

	const maxWait = 2 * time.Second
	for range 4 {
		select {
		case <-fixture.started:
		case <-time.After(maxWait):
			t.Fatal("four workers did not start")
		}
	}
	select {
	case <-fixture.started:
		t.Fatal("a fifth worker started before another scan completed")
	default:
	}
	fixture.release <- struct{}{}
	select {
	case <-fixture.started:
	case <-time.After(maxWait):
		t.Fatal("the next queued host was not scheduled")
	}
	for range 4 {
		fixture.release <- struct{}{}
	}
	deadline := time.Now().Add(maxWait)
	for _, server := range servers[:5] {
		for {
			view, err := manager.NginxDiscovery(t.Context(), server, true, false)
			if err != nil {
				t.Fatal(err)
			}
			if view.Status == "ready" && !view.Refreshing {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s was not cached", server.ID)
			}
			time.Sleep(time.Millisecond)
		}
	}
}
