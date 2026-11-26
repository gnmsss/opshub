package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opshub/deploy"
	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	telemetrydomain "opshub/internal/modules/telemetry/domain"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
)

func wave1NodeFixture(t *testing.T, agentDir string) (*API, http.Handler, *store.User, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "wave1.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	u, err := st.CreateUser(ctx, "admin", "hash")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	sess, err := st.CreateSession(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	adapter := entitlementinfra.NewStoreAdapter(st)
	entSvc := entitlementapp.NewService(entitlementapp.Config{Version: "1.0.0-test"}, nil, adapter, adapter)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	a := New(Config{AgentDir: agentDir, Entitlement: entSvc}, st, h, nil, nil, nil, log)
	return a, a.Handler(), u, sess
}

func registerTestHost(t *testing.T, st *store.Store, userID int64, hostname string, caps []string) *store.Server {
	t.Helper()
	ctx := context.Background()
	tok, _, err := st.CreateEnrollToken(ctx, userID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv, _, err := st.RegisterServer(ctx, tok, store.HostInfo{
		Hostname:     hostname,
		IPAddrs:      []string{"10.0.0.10"},
		Capabilities: caps,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func TestServerGroupsCRUDAndFilteredServerList(t *testing.T) {
	a, handler, u, sess := wave1NodeFixture(t, "")
	ctx := context.Background()

	s1 := registerTestHost(t, a.store, u.ID, "prod-api-1", []string{"mtls"})
	s2 := registerTestHost(t, a.store, u.ID, "staging-db-1", []string{"mtls"})
	s3 := registerTestHost(t, a.store, u.ID, "orphan-node", nil)

	// 1. Create two server groups
	rec := doJSON(handler, http.MethodPost, "/api/server-groups", sess, `{"name":"Production","color":"#22c55e","description":"Prod cluster","sort_order":1}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create group status=%d body=%s", rec.Code, rec.Body.String())
	}
	var prodGroup struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &prodGroup); err != nil || prodGroup.ID == "" {
		t.Fatalf("parse created group: %v body=%s", err, rec.Body.String())
	}

	// Duplicate name returns 409 Conflict
	dupRec := doJSON(handler, http.MethodPost, "/api/server-groups", sess, `{"name":"Production"}`)
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate group name, got %d body=%s", dupRec.Code, dupRec.Body.String())
	}

	// Update group
	updRec := doJSON(handler, http.MethodPatch, "/api/server-groups/"+prodGroup.ID, sess, `{"name":"Prod-Core","description":"Updated"}`)
	if updRec.Code != http.StatusOK {
		t.Fatalf("patch group status=%d body=%s", updRec.Code, updRec.Body.String())
	}

	// 2. Patch servers with name, group_id, tags, note
	patchBody := fmt.Sprintf(`{"name":"api-primary","group_id":%q,"tags":["web","tier1"],"note":"primary ingress"}`, prodGroup.ID)
	patchRec := doJSON(handler, http.MethodPatch, "/api/servers/"+s1.ID, sess, patchBody)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("patch server s1 status=%d body=%s", patchRec.Code, patchRec.Body.String())
	}
	patchRec2 := doJSON(handler, http.MethodPatch, "/api/servers/"+s2.ID, sess, `{"tags":["db"],"note":"postgres staging"}`)
	if patchRec2.Code != http.StatusOK {
		t.Fatalf("patch server s2 status=%d body=%s", patchRec2.Code, patchRec2.Body.String())
	}

	// 3. List groups confirms host_count = 1
	listGrpRec := doJSON(handler, http.MethodGet, "/api/server-groups", sess, "")
	if listGrpRec.Code != http.StatusOK {
		t.Fatalf("list groups status=%d", listGrpRec.Code)
	}
	var groups []map[string]any
	if err := json.Unmarshal(listGrpRec.Body.Bytes(), &groups); err != nil || len(groups) != 1 || groups[0]["name"] != "Prod-Core" || groups[0]["host_count"] != float64(1) {
		t.Fatalf("unexpected groups payload: %s", listGrpRec.Body.String())
	}

	// 4. Filter GET /api/servers by group_id, tag, status, q
	checkIDs := func(query string, wantIDs ...string) {
		t.Helper()
		r := doJSON(handler, http.MethodGet, "/api/servers"+query, sess, "")
		if r.Code != http.StatusOK {
			t.Fatalf("GET /api/servers%s status=%d body=%s", query, r.Code, r.Body.String())
		}
		var rows []map[string]any
		if err := json.Unmarshal(r.Body.Bytes(), &rows); err != nil {
			t.Fatalf("unmarshal servers: %v", err)
		}
		if len(rows) != len(wantIDs) {
			t.Fatalf("query %q: got %d servers, want %d (%s)", query, len(rows), len(wantIDs), r.Body.String())
		}
		got := map[string]bool{}
		for _, row := range rows {
			got[row["id"].(string)] = true
		}
		for _, want := range wantIDs {
			if !got[want] {
				t.Fatalf("query %q: missing expected server %s in %v", query, want, got)
			}
		}
	}

	checkIDs("?group_id="+prodGroup.ID, s1.ID)
	checkIDs("?group_id=ungrouped", s2.ID, s3.ID)
	checkIDs("?tag=tier1", s1.ID)
	checkIDs("?tag=db", s2.ID)
	checkIDs("?status=offline", s1.ID, s2.ID, s3.ID)
	checkIDs("?status=online")
	checkIDs("?q=ingress", s1.ID)
	checkIDs("?q=postgres", s2.ID)
	checkIDs("?group_id="+prodGroup.ID+"&tag=web&q=primary", s1.ID)

	// Verify enriched fields on s1
	allRec := doJSON(handler, http.MethodGet, "/api/servers?group_id="+prodGroup.ID, sess, "")
	var enriched []struct {
		ID           string   `json:"id"`
		Name         string   `json:"name"`
		GroupID      string   `json:"group_id"`
		GroupName    string   `json:"group_name"`
		Tags         []string `json:"tags"`
		MTLSEnabled  bool     `json:"mtls_enabled"`
		Capabilities []string `json:"capabilities"`
		Note         string   `json:"note"`
	}
	if err := json.Unmarshal(allRec.Body.Bytes(), &enriched); err != nil || len(enriched) != 1 {
		t.Fatalf("parse enriched server: %v body=%s", err, allRec.Body.String())
	}
	if enriched[0].Name != "api-primary" || enriched[0].GroupName != "Prod-Core" || len(enriched[0].Tags) != 2 || len(enriched[0].Capabilities) != 1 || enriched[0].Capabilities[0] != "mtls" || enriched[0].Note != "primary ingress" {
		t.Fatalf("unexpected enriched fields: %+v", enriched[0])
	}

	// 5. Deleting a group unassigns its hosts cleanly without deleting hosts.
	delRec := doJSON(handler, http.MethodDelete, "/api/server-groups/"+prodGroup.ID, sess, "")
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete group status=%d body=%s", delRec.Code, delRec.Body.String())
	}
	stillThere, err := a.store.GetServer(ctx, s1.ID)
	if err != nil {
		t.Fatalf("server s1 must survive group deletion: %v", err)
	}
	if stillThere.GroupID != "" {
		t.Fatalf("expected s1.GroupID to be cleared after group delete, got %q", stillThere.GroupID)
	}
}

func TestDownloadAgentSHA256AndInstallScriptVerification(t *testing.T) {
	agentDir := t.TempDir()
	binaryContent := []byte("#!/bin/sh\necho fake-opshub-agent-binary\n")
	binName := "opshub-agent-linux-amd64"
	if err := os.WriteFile(filepath.Join(agentDir, binName), binaryContent, 0o755); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(binaryContent)
	wantHex := hex.EncodeToString(wantSum[:])

	_, handler, _, _ := wave1NodeFixture(t, agentDir)

	// 1. GET /download/{file}.sha256 returns exact digest
	rec := doJSON(handler, http.MethodGet, "/download/"+binName+".sha256", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("sha256 endpoint status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := strings.TrimSpace(rec.Body.String()); got != wantHex+"  "+binName {
		t.Fatalf("unexpected sha256 body: %q, want %q", got, wantHex+"  "+binName)
	}

	// Invalid artifact names rejected with 404
	for _, bad := range []string{"/download/opshub-agent-freebsd-amd64.sha256", "/download/secret.key.sha256"} {
		badRec := doJSON(handler, http.MethodGet, bad, "", "")
		if badRec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for invalid artifact %q, got %d", bad, badRec.Code)
		}
	}

	// 2. Verify deploy/install.sh contains SHA-256 verification and rejects tampered downloads!
	script := string(deploy.InstallScript)
	if !strings.Contains(script, ".sha256") || !strings.Contains(script, "sha256sum") || !strings.Contains(script, "shasum -a 256") {
		t.Fatalf("deploy/install.sh missing SHA-256 verification logic")
	}

	// Test the exact shell verification logic against an httptest server (both valid match and tampered mismatch).
	srv := httptest.NewServer(handler)
	defer srv.Close()

	verifyShell := func(overrideExpected string) error {
		cmd := exec.Command("bash", "-c", fmt.Sprintf(`
set -euo pipefail
tmp="$(mktemp)"
tmp_sha="$(mktemp)"
trap 'rm -f "$tmp" "$tmp_sha"' EXIT
curl -fsSL "%s/download/%s" -o "$tmp"
if [ -n "%s" ]; then
  expected="%s"
else
  curl -fsSL "%s/download/%s.sha256" -o "$tmp_sha"
  expected="$(awk '{print tolower($1); exit}' "$tmp_sha")"
fi
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$tmp" | awk '{print tolower($1)}')"
else
  actual="$(shasum -a 256 "$tmp" | awk '{print tolower($1)}')"
fi
[ "$actual" = "$expected" ]
`, srv.URL, binName, overrideExpected, overrideExpected, srv.URL, binName))
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	if err := verifyShell(""); err != nil {
		t.Fatalf("shell SHA-256 verification failed: %v", err)
	}
	if err := verifyShell(strings.Repeat("0", 64)); err == nil {
		t.Fatalf("expected tampered SHA-256 checksum to fail verification")
	}
}

func TestDashboardOverviewAggregation(t *testing.T) {
	a, handler, u, sess := wave1NodeFixture(t, "")
	ctx := context.Background()
	now := time.Now().UTC()

	// Create 7 hosts with metrics to verify top-5 truncation and descending order.
	hosts := make([]*store.Server, 7)
	for i := 0; i < 7; i++ {
		hosts[i] = registerTestHost(t, a.store, u.ID, fmt.Sprintf("host-%02d", i+1), []string{"mtls"})
		if err := a.store.InsertMetric(ctx, hosts[i].ID, store.MetricPoint{
			TS:            now.Truncate(time.Minute).Unix(),
			CPUStatus:     "valid",
			CPU:           float64((i + 1) * 10), // 10..70
			MemoryStatus:  "valid",
			MemUsed:       float64((i + 1) * 100),
			MemTotal:      1000, // 10%..70%
			DiskStatus:    "valid",
			DiskUsed:      float64((7 - i) * 100),
			DiskTotal:     1000, // 70%..10%
			NetworkStatus: "valid",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Add 2 sites: one expiring in 3 days (warning), one already expired (critical), one healthy (30d).
	for _, s := range []*store.Site{
		{ServerID: hosts[0].ID, Name: "expiring.example.com", Domains: []string{"expiring.example.com"}, Type: "static", CertNotAfter: now.Add(3 * 24 * time.Hour).Unix()},
		{ServerID: hosts[1].ID, Name: "expired.example.com", Domains: []string{"expired.example.com"}, Type: "static", CertNotAfter: now.Add(-2 * time.Hour).Unix()},
		{ServerID: hosts[2].ID, Name: "healthy.example.com", Domains: []string{"healthy.example.com"}, Type: "static", CertNotAfter: now.Add(30 * 24 * time.Hour).Unix()},
	} {
		if err := a.store.SaveSite(ctx, s); err != nil {
			t.Fatal(err)
		}
	}

	// Add 1 DB instance.
	if err := a.store.SaveDBInstance(ctx, &store.DBInstance{
		ServerID: hosts[0].ID, Name: "main-pg", Type: "postgres", Mode: "container", Container: "pg",
	}); err != nil {
		t.Fatal(err)
	}

	// Add 2 backup records: 1 failed within 24h, 1 failed 48h ago (should NOT count in 24h), 1 success.
	storages, err := a.store.ListStorages(ctx)
	if err != nil || len(storages) == 0 {
		t.Fatalf("ListStorages: %v", err)
	}
	for _, r := range []*store.BackupRecord{
		{ServerID: hosts[0].ID, Kind: "dir", Label: "recent-fail", StorageID: storages[0].ID, Status: "failed", Error: "disk full", StartedAt: now.Add(-2 * time.Hour).Unix(), FinishedAt: now.Add(-2 * time.Hour).Unix()},
		{ServerID: hosts[0].ID, Kind: "dir", Label: "old-fail", StorageID: storages[0].ID, Status: "failed", Error: "old", StartedAt: now.Add(-48 * time.Hour).Unix(), FinishedAt: now.Add(-48 * time.Hour).Unix()},
		{ServerID: hosts[0].ID, Kind: "dir", Label: "recent-ok", StorageID: storages[0].ID, Status: "success", StartedAt: now.Add(-1 * time.Hour).Unix(), FinishedAt: now.Add(-1 * time.Hour).Unix()},
	} {
		if err := a.store.SaveRecord(ctx, r); err != nil {
			t.Fatal(err)
		}
	}

	// Add 12 audit entries to confirm recent_audits is capped at latest 10.
	for i := 0; i < 12; i++ {
		id, err := a.store.StartAuditEntry(ctx, u, "POST /api/test", fmt.Sprintf("target-%02d", i))
		if err != nil {
			t.Fatal(err)
		}
		if err := a.store.FinishAuditEntry(ctx, id, 200); err != nil {
			t.Fatal(err)
		}
	}

	// Unauthenticated request must return 401.
	if unauth := doJSON(handler, http.MethodGet, "/api/dashboard/overview", "", ""); unauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauth overview, got %d", unauth.Code)
	}

	// Authenticated request returns full aggregated DashboardOverview.
	rec := doJSON(handler, http.MethodGet, "/api/dashboard/overview", sess, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("overview status=%d body=%s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}

	var ov telemetrydomain.DashboardOverview
	if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("unmarshal overview: %v body=%s", err, rec.Body.String())
	}

	if ov.Hosts.Total != 7 || ov.Hosts.Online != 0 || ov.Hosts.Offline != 7 || ov.Hosts.QuotaUsed != 7 || ov.Hosts.QuotaLimit != 3 {
		t.Fatalf("unexpected hosts summary: %+v", ov.Hosts)
	}
	if ov.Workloads.Sites != 3 || ov.Workloads.Databases != 1 {
		t.Fatalf("unexpected workloads summary: %+v", ov.Workloads)
	}
	if ov.Health.ExpiringCerts7d != 2 || ov.Health.FailedBackups24h != 1 {
		t.Fatalf("unexpected health summary: %+v", ov.Health)
	}
	// Anomalies: 7 offline hosts (critical) + 1 expired cert (critical) + 1 expiring cert (warning) + 1 failed backup (warning) = 10
	if len(ov.Anomalies) != 10 {
		t.Fatalf("expected 10 anomalies, got %d: %+v", len(ov.Anomalies), ov.Anomalies)
	}
	if ov.Anomalies[0].Severity != "critical" || ov.Anomalies[0].Type != "host_offline" || !strings.HasPrefix(ov.Anomalies[0].ActionPath, "/servers/") {
		t.Fatalf("expected highest priority anomaly to be critical host_offline, got %+v", ov.Anomalies[0])
	}
	lastAnomaly := ov.Anomalies[len(ov.Anomalies)-1]
	if lastAnomaly.Severity != "warning" || lastAnomaly.Type != "backup_failed" || lastAnomaly.ActionPath != "/backups" {
		t.Fatalf("expected last anomaly to be warning backup_failed, got %+v", lastAnomaly)
	}

	// Top hosts: max 5 per dimension, sorted descending.
	if len(ov.TopHosts.CPU) != 5 || len(ov.TopHosts.Memory) != 5 || len(ov.TopHosts.Disk) != 5 {
		t.Fatalf("expected top 5 hosts per dimension, got cpu=%d mem=%d disk=%d", len(ov.TopHosts.CPU), len(ov.TopHosts.Memory), len(ov.TopHosts.Disk))
	}
	if ov.TopHosts.CPU[0].Name != "host-07" || ov.TopHosts.CPU[0].Value != 70 {
		t.Fatalf("expected host-07 (70%%) top CPU, got %+v", ov.TopHosts.CPU[0])
	}
	if ov.TopHosts.Disk[0].Name != "host-01" || ov.TopHosts.Disk[0].Value != 70 {
		t.Fatalf("expected host-01 (70%%) top Disk, got %+v", ov.TopHosts.Disk[0])
	}

	// Recent audits: capped at latest 10, newest first.
	if len(ov.RecentAudits) != 10 || ov.RecentAudits[0].Target != "target-11" {
		t.Fatalf("expected 10 recent audits starting at target-11, got len=%d first=%+v", len(ov.RecentAudits), ov.RecentAudits[0])
	}
}
