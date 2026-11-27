package app_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"opshub/internal/app"
	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	"opshub/internal/platform/ha"
	"opshub/internal/server/api"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func TestExtensionAssemblySmokeCEAndEE(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "smoke.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	box, err := secret.Open(dir)
	if err != nil {
		t.Fatalf("secret.Open: %v", err)
	}
	st.SetSecretBox(box)

	u, err := st.CreateUser(ctx, "admin", "hash")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	sess, err := st.CreateSession(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	elector := ha.NewLocalElector("smoke-node-1")
	_ = elector.Heartbeat(ctx, ha.ClusterNode{
		NodeID:            "smoke-node-1",
		Hostname:          "smoke-host",
		AdvertiseAddr:     "127.0.0.1:8080",
		Version:           "2.0.0-test",
		LastHeartbeatAtMs: time.Now().UTC().UnixMilli(),
		IsLeader:          true,
	})

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	entAdapter := entitlementinfra.NewStoreAdapter(st)
	entSvc := entitlementapp.NewService(
		entitlementapp.Config{Version: "2.0.0-test", BuildEdition: app.BuildEdition},
		entitlementdomain.NewEd25519LicenseVerifier(pub),
		entAdapter,
		entAdapter,
	)

	reg, err := app.AssembleExtensions(ctx, app.ExtensionDeps{
		Store:           st,
		DB:              st.PlatformDB(),
		Elector:         elector,
		ClusterRegistry: elector,
		Entitlement:     entSvc,
		SecretBox:       box,
		NodeID:          elector.NodeID(),
	})
	if err != nil {
		t.Fatalf("AssembleExtensions: %v", err)
	}
	defer func() { _ = reg.Shutdown(ctx) }()

	a := api.New(api.Config{
		Entitlement: entSvc,
		Extensions:  reg,
	}, st, nil, nil, nil, box, nil)
	handler := a.Handler()

	doReq := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.AddCookie(&http.Cookie{Name: "opshub_session", Value: sess})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	for _, endpoint := range []string{"/api/public/bootstrap", "/api/system/capabilities"} {
		r := doReq(http.MethodGet, endpoint)
		var snapshot struct {
			Edition      string `json:"edition"`
			BuildEdition string `json:"build_edition"`
		}
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &snapshot) != nil || snapshot.Edition != "ce" || snapshot.BuildEdition != app.BuildEdition {
			t.Fatalf("injected build identity: %s %s", endpoint, r.Body.String())
		}
	}
	if app.BuildEdition == "ce" {
		if len(reg.Names()) != 0 {
			t.Fatalf("CE build must register 0 extensions, got %v", reg.Names())
		}
		// EE route must not exist in CE build.
		rec := doReq(http.MethodGet, "/api/ee/health")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("CE /api/ee/health status=%d want 404", rec.Code)
		}
		return
	}

	// EE build verification (-tags ee)
	if app.BuildEdition != "ee" {
		t.Fatalf("unexpected BuildEdition=%q", app.BuildEdition)
	}
	if len(reg.Names()) == 0 {
		t.Fatal("EE build must register ee-platform-core")
	}

	// 1. /api/ee/health requires session auth and works in EE build.
	unauth := httptest.NewRecorder()
	handler.ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/api/ee/health", nil))
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauth /api/ee/health status=%d want 401", unauth.Code)
	}
	healthRec := doReq(http.MethodGet, "/api/ee/health")
	if healthRec.Code != http.StatusOK {
		t.Fatalf("authed /api/ee/health status=%d body=%s", healthRec.Code, healthRec.Body.String())
	}

	// 2. Without EE license, /api/ee/ha/nodes MUST return 403 FEATURE_REQUIRES_EE
	//    and /api/system/capabilities ui.extra_nav_items must filter out ha_cluster nav item!
	deniedRec := doReq(http.MethodGet, "/api/ee/ha/nodes")
	if deniedRec.Code != http.StatusForbidden {
		t.Fatalf("unlicensed /api/ee/ha/nodes status=%d want 403 body=%s", deniedRec.Code, deniedRec.Body.String())
	}
	var errBody struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(deniedRec.Body.Bytes(), &errBody)
	if errBody.Error.Code != "FEATURE_REQUIRES_EE" {
		t.Fatalf("error code=%q want FEATURE_REQUIRES_EE", errBody.Error.Code)
	}

	capCE := doReq(http.MethodGet, "/api/system/capabilities")
	var snapCE entitlementdomain.CapabilitiesSnapshot
	_ = json.Unmarshal(capCE.Body.Bytes(), &snapCE)
	if len(snapCE.UI.ExtraNavItems) != 0 {
		t.Fatalf("expected 0 extra_nav_items without ha_cluster license, got %+v", snapCE.UI.ExtraNavItems)
	}

	// 3. Install signed EE license with ha_cluster -> route succeeds & nav item appears!
	now := time.Now().UTC()
	tok, err := entitlementdomain.SignLicense(entitlementdomain.LicensePayload{
		Version:    1,
		Edition:    entitlementdomain.EditionEE,
		LicensedTo: "Smoke EE Org",
		MaxHosts:   -1,
		MaxSeats:   -1,
		Features:   []string{"ha_cluster"},
		IssuedAt:   now.Add(-time.Hour).Format(time.RFC3339),
		ExpiresAt:  now.Add(24 * time.Hour).Format(time.RFC3339),
	}, priv)
	if err != nil {
		t.Fatalf("SignLicense: %v", err)
	}
	if _, err := entSvc.InstallLicense(ctx, tok, entitlementdomain.ActorSnapshot{Role: "owner", Permissions: []string{"*"}}); err != nil {
		t.Fatalf("InstallLicense: %v", err)
	}

	allowedRec := doReq(http.MethodGet, "/api/ee/ha/nodes")
	if allowedRec.Code != http.StatusOK {
		t.Fatalf("licensed /api/ee/ha/nodes status=%d body=%s", allowedRec.Code, allowedRec.Body.String())
	}

	// 4. RBAC check (P1-1): viewer user MUST be denied /api/ee/ha/nodes with 403 even with ha_cluster license.
	viewer, err := st.CreateUser(ctx, "ha_viewer", "hash")
	if err != nil {
		t.Fatalf("CreateUser viewer: %v", err)
	}
	if _, err := st.PlatformDB().ExecContext(ctx, `UPDATE users SET role = 'viewer', is_admin_seat = 0 WHERE id = ?`, viewer.ID); err != nil {
		t.Fatalf("set viewer role: %v", err)
	}
	viewerSess, err := st.CreateSession(ctx, viewer.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession viewer: %v", err)
	}
	viewerReq := httptest.NewRequest(http.MethodGet, "/api/ee/ha/nodes", nil)
	viewerReq.AddCookie(&http.Cookie{Name: "opshub_session", Value: viewerSess})
	viewerRec := httptest.NewRecorder()
	handler.ServeHTTP(viewerRec, viewerReq)
	if viewerRec.Code != http.StatusForbidden {
		t.Fatalf("viewer /api/ee/ha/nodes status=%d want 403 body=%s", viewerRec.Code, viewerRec.Body.String())
	}

	capEE := doReq(http.MethodGet, "/api/system/capabilities")
	var snapEE entitlementdomain.CapabilitiesSnapshot
	_ = json.Unmarshal(capEE.Body.Bytes(), &snapEE)
	if len(snapEE.UI.ExtraNavItems) != 1 || snapEE.UI.ExtraNavItems[0].ID != "ee-ha-cluster" {
		t.Fatalf("expected ee-ha-cluster in extra_nav_items, got %+v", snapEE.UI.ExtraNavItems)
	}
}
