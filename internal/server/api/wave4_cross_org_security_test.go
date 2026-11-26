package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/api"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

// TestWave4P02CrossOrgIDORAndP12OrgHeaderSwitching reproduces QA's exact P0-2 and P1-2 attacks:
//  1. org-a member sees ZERO org-b servers, dashboard totals, sites, DB instances, backup storages/jobs/records,
//     Docker overview entries, or SSH connections.
//  2. org-a member attempting direct IDOR GET/DELETE on org-b site config, DB instance, backup storage/record
//     receives 404/403 fail-closed BEFORE touching Agent or DB, leaving org-b records 100% intact.
//  3. [P1-2] Single-org member forging X-OpsHub-Org-Id: org-b receives 403 FORBIDDEN; platform default-org
//     owner switching X-OpsHub-Org-Id: org-b succeeds and sees org-b assets.
func TestWave4P02CrossOrgIDORAndP12OrgHeaderSwitching(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "cross_org.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	box, err := secret.Open(dir)
	if err != nil {
		t.Fatalf("secret.Open: %v", err)
	}
	st.SetSecretBox(box)

	pdb := st.PlatformDB()
	now := time.Now().UTC().Unix()

	// Seed org-a and org-b in organizations.
	for _, org := range []struct{ id, slug, name string }{
		{"org-a", "org-a", "Org A"},
		{"org-b", "org-b", "Org B"},
	} {
		if _, err := pdb.ExecContext(ctx, `
			INSERT INTO organizations (id, name, slug, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?)`,
			org.id, org.name, org.slug, now, now,
		); err != nil {
			t.Fatalf("insert org %s: %v", org.id, err)
		}
	}

	// Users: platformOwner (default/owner), aliceA (org-a/admin), bobB (org-b/admin).
	platformOwner, err := st.CreateUser(ctx, "platform_owner", "hash")
	if err != nil {
		t.Fatalf("CreateUser platform_owner: %v", err)
	}
	aliceA, err := st.CreateUser(ctx, "alice_a", "hash")
	if err != nil {
		t.Fatalf("CreateUser alice_a: %v", err)
	}
	bobB, err := st.CreateUser(ctx, "bob_b", "hash")
	if err != nil {
		t.Fatalf("CreateUser bob_b: %v", err)
	}
	_, _ = pdb.ExecContext(ctx, `UPDATE users SET org_id = 'org-a', role = 'admin' WHERE id = ?`, aliceA.ID)
	_, _ = pdb.ExecContext(ctx, `UPDATE users SET org_id = 'org-b', role = 'admin' WHERE id = ?`, bobB.ID)

	ownerTok, _ := st.CreateSession(ctx, platformOwner.ID, time.Hour)
	aliceTok, _ := st.CreateSession(ctx, aliceA.ID, time.Hour)

	// Seed servers in org-a and org-b.
	if _, err := pdb.ExecContext(ctx, `INSERT INTO servers (id, org_id, name, secret_hash, created_at, mode) VALUES ('srv-a-1', 'org-a', 'org-a-web', 'h1', ?, 'agent')`, now); err != nil {
		t.Fatalf("insert srv-a-1: %v", err)
	}
	if _, err := pdb.ExecContext(ctx, `INSERT INTO servers (id, org_id, name, secret_hash, created_at, mode) VALUES ('srv-b-secret', 'org-b', 'org-b-secret', 'h2', ?, 'agent')`, now); err != nil {
		t.Fatalf("insert srv-b-secret: %v", err)
	}

	// Seed sites in org-a and org-b.
	siteA := &store.Site{OrgID: "org-a", ServerID: "srv-a-1", Name: "a-app", Domains: []string{"a.example.com"}, Type: "static", Config: store.SiteConfig{Root: "/var/www/a"}}
	siteB := &store.Site{OrgID: "org-b", ServerID: "srv-b-secret", Name: "b-secret", Domains: []string{"b-secret.example.com"}, Type: "static", Config: store.SiteConfig{Root: "/var/www/b"}}
	if err := st.SaveSite(ctx, siteA); err != nil {
		t.Fatalf("SaveSite A: %v", err)
	}
	if err := st.SaveSite(ctx, siteB); err != nil {
		t.Fatalf("SaveSite B: %v", err)
	}

	// Seed DB instances in org-a and org-b.
	dbA := &store.DBInstance{OrgID: "org-a", ServerID: "srv-a-1", Name: "db-a", Type: "postgres", Mode: "host", Host: "127.0.0.1", Port: 5432, Username: "u"}
	dbB := &store.DBInstance{OrgID: "org-b", ServerID: "srv-b-secret", Name: "db-b-secret", Type: "postgres", Mode: "host", Host: "127.0.0.1", Port: 5432, Username: "u"}
	if err := st.SaveDBInstance(ctx, dbA); err != nil {
		t.Fatalf("SaveDBInstance A: %v", err)
	}
	if err := st.SaveDBInstance(ctx, dbB); err != nil {
		t.Fatalf("SaveDBInstance B: %v", err)
	}

	// Seed backup storages, jobs, and records in org-a and org-b.
	storA := &store.Storage{OrgID: "org-a", Name: "stor-a", Type: "server", Config: store.StorageConfig{Dir: "/backups/a"}}
	storB := &store.Storage{OrgID: "org-b", Name: "stor-b-secret", Type: "server", Config: store.StorageConfig{Dir: "/backups/b"}}
	if err := st.SaveStorage(ctx, storA); err != nil {
		t.Fatalf("SaveStorage A: %v", err)
	}
	if err := st.SaveStorage(ctx, storB); err != nil {
		t.Fatalf("SaveStorage B: %v", err)
	}
	recA := &store.BackupRecord{OrgID: "org-a", ServerID: "srv-a-1", Kind: "dir", Label: "bk-a", StorageID: storA.ID, Status: "success", StartedAt: now, FinishedAt: now}
	recB := &store.BackupRecord{OrgID: "org-b", ServerID: "srv-b-secret", Kind: "dir", Label: "bk-b-secret", StorageID: storB.ID, Status: "success", StartedAt: now, FinishedAt: now}
	if err := st.SaveRecord(ctx, recA); err != nil {
		t.Fatalf("SaveRecord A: %v", err)
	}
	if err := st.SaveRecord(ctx, recB); err != nil {
		t.Fatalf("SaveRecord B: %v", err)
	}

	a := api.New(api.Config{}, st, nil, nil, nil, box, nil)
	handler := a.Handler()

	doReq := func(tok, method, path string, orgHeader string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if orgHeader != "" {
			req.Header.Set("X-OpsHub-Org-Id", orgHeader)
		}
		req.AddCookie(&http.Cookie{Name: "opshub_session", Value: tok})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. List endpoints for aliceA MUST contain ZERO org-b strings!
	listChecks := []string{
		"/api/servers",
		"/api/dashboard/overview",
		"/api/sites",
		"/api/db/instances",
		"/api/backup/storages",
		"/api/backup/jobs",
		"/api/backup/records",
		"/api/docker/overview",
		"/api/ssh-servers",
	}
	for _, path := range listChecks {
		rec := doReq(aliceTok, http.MethodGet, path, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("alice GET %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		bodyStr := rec.Body.String()
		for _, secretToken := range []string{"srv-b-secret", "b-secret.example.com", "db-b-secret", "stor-b-secret", "bk-b-secret"} {
			if strings.Contains(bodyStr, secretToken) {
				t.Fatalf("[P0-2] cross-org leak on GET %s: found %q in %s", path, secretToken, bodyStr)
			}
		}
	}

	// Verify dashboard overview host/site counts strictly reflect org-a (1 host, 1 site, 1 db).
	dashRec := doReq(aliceTok, http.MethodGet, "/api/dashboard/overview", "", nil)
	var dash struct {
		Hosts struct {
			Total int `json:"total"`
		} `json:"hosts"`
		Workloads struct {
			Sites int `json:"sites"`
		} `json:"workloads"`
	}
	_ = json.Unmarshal(dashRec.Body.Bytes(), &dash)
	if dash.Hosts.Total != 1 || dash.Workloads.Sites != 1 {
		t.Fatalf("[P0-2] dashboard overview leaked cross-org counts: hosts=%d sites=%d body=%s", dash.Hosts.Total, dash.Workloads.Sites, dashRec.Body.String())
	}

	// 2. Direct IDOR reads & deletes against org-b MUST fail closed (404/403) and leave DB intact!
	idorCases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/sites/" + itoa64(siteB.ID) + "/config"},
		{http.MethodDelete, "/api/sites/" + itoa64(siteB.ID)},
		{http.MethodDelete, "/api/db/instances/" + itoa64(dbB.ID)},
		{http.MethodDelete, "/api/backup/storages/" + itoa64(storB.ID)},
		{http.MethodDelete, "/api/backup/records/" + itoa64(recB.ID)},
	}
	for _, tc := range idorCases {
		rec := doReq(aliceTok, tc.method, tc.path, "", nil)
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden {
			t.Fatalf("[P0-2] IDOR %s %s returned status=%d want 404/403 body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Confirm org-b DB instance, site, storage, and backup record are 100% intact!
	if _, err := st.GetDBInstance(ctx, dbB.ID); err != nil {
		t.Fatalf("[P0-2] org-b DB instance was deleted by org-a IDOR: %v", err)
	}
	if _, err := st.GetSite(ctx, siteB.ID); err != nil {
		t.Fatalf("[P0-2] org-b site was deleted by org-a IDOR: %v", err)
	}
	if _, err := st.GetStorage(ctx, storB.ID); err != nil {
		t.Fatalf("[P0-2] org-b storage was deleted by org-a IDOR: %v", err)
	}
	if _, err := st.GetRecord(ctx, recB.ID); err != nil {
		t.Fatalf("[P0-2] org-b record was deleted by org-a IDOR: %v", err)
	}

	// 3. [P1-2] Single-org member aliceA forging X-OpsHub-Org-Id: org-b MUST get 403 FORBIDDEN!
	forgeRec := doReq(aliceTok, http.MethodGet, "/api/servers", "org-b", nil)
	if forgeRec.Code != http.StatusForbidden {
		t.Fatalf("[P1-2] forged X-OpsHub-Org-Id by single-org member status=%d want 403 body=%s", forgeRec.Code, forgeRec.Body.String())
	}

	// 4. [P1-2] Platform default-org owner switching X-OpsHub-Org-Id: org-b MUST succeed and see org-b servers!
	ownerSwitchRec := doReq(ownerTok, http.MethodGet, "/api/servers", "org-b", nil)
	if ownerSwitchRec.Code != http.StatusOK || !strings.Contains(ownerSwitchRec.Body.String(), "srv-b-secret") || strings.Contains(ownerSwitchRec.Body.String(), "srv-a-1") {
		t.Fatalf("[P1-2] platform owner X-OpsHub-Org-Id: org-b failed: status=%d body=%s", ownerSwitchRec.Code, ownerSwitchRec.Body.String())
	}

	// 5. [Round 3 P1] GET /api/dashboard/overview MUST strictly scope active alert counts to the caller's org!
	seedAlert := func(id, orgID, severity string) {
		t.Helper()
		_, err := st.PlatformDB().ExecContext(ctx, `
			INSERT INTO alert_events (id, org_id, rule_id, rule_name, server_id, server_name, target_ref, severity, state, current_value, threshold_value, message, fired_at)
			VALUES (?, ?, 'rule-test', 'Test Rule', 'srv-x', 'srv-x', 'cpu', ?, 'firing', 95, 80, 'high cpu', ?)`,
			id, orgID, severity, time.Now().UTC().Unix(),
		)
		if err != nil {
			t.Fatalf("seed alert_event %s/%s: %v", id, orgID, err)
		}
	}
	seedAlert("ae-def-1", "default", "critical")
	seedAlert("ae-def-2", "default", "critical")
	seedAlert("ae-a-1", "org-a", "warning")
	seedAlert("ae-b-1", "org-b", "critical")
	seedAlert("ae-b-2", "org-b", "critical")
	seedAlert("ae-b-3", "org-b", "warning")

	type overviewResp struct {
		Alerts struct {
			ActiveTotal int `json:"active_total"`
			Critical    int `json:"critical"`
			Warning     int `json:"warning"`
		} `json:"alerts"`
	}
	ovA := doReq(aliceTok, http.MethodGet, "/api/dashboard/overview", "", nil)
	if ovA.Code != http.StatusOK {
		t.Fatalf("[Round 3 P1] GET /api/dashboard/overview (org-a) status=%d body=%s", ovA.Code, ovA.Body.String())
	}
	var parsedA overviewResp
	if err := json.Unmarshal(ovA.Body.Bytes(), &parsedA); err != nil {
		t.Fatalf("parse dashboard overview (org-a): %v body=%s", err, ovA.Body.String())
	}
	if parsedA.Alerts.ActiveTotal != 1 || parsedA.Alerts.Warning != 1 || parsedA.Alerts.Critical != 0 {
		t.Fatalf("[Round 3 P1] dashboard overview leaked alerts into org-a: got %+v want active_total=1 warning=1 critical=0", parsedA.Alerts)
	}

	ovB := doReq(ownerTok, http.MethodGet, "/api/dashboard/overview", "org-b", nil)
	if ovB.Code != http.StatusOK {
		t.Fatalf("[Round 3 P1] GET /api/dashboard/overview (org-b) status=%d body=%s", ovB.Code, ovB.Body.String())
	}
	var parsedB overviewResp
	if err := json.Unmarshal(ovB.Body.Bytes(), &parsedB); err != nil {
		t.Fatalf("parse dashboard overview (org-b): %v body=%s", err, ovB.Body.String())
	}
	if parsedB.Alerts.ActiveTotal != 3 || parsedB.Alerts.Critical != 2 || parsedB.Alerts.Warning != 1 {
		t.Fatalf("[Round 3 P1] dashboard overview wrong counts for org-b: got %+v want active_total=3 critical=2 warning=1", parsedB.Alerts)
	}
}

func itoa64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
