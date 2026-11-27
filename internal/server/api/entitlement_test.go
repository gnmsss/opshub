package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/app"
	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	"opshub/internal/platform/httpkit"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func entitlementFixture(t *testing.T) (*API, http.Handler, string, ed25519.PrivateKey) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "entitlement.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	u, err := st.CreateUser(context.Background(), "owner", "unused-hash")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	sess, err := st.CreateSession(context.Background(), u.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	adapter := entitlementinfra.NewStoreAdapter(st)
	entSvc := entitlementapp.NewService(
		entitlementapp.Config{Version: "1.0.0-test", BuildEdition: app.BuildEdition},
		entitlementdomain.NewEd25519LicenseVerifier(pub),
		adapter,
		adapter,
	)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	h.SetQuotaGuard(entSvc)
	a := New(Config{Entitlement: entSvc}, st, h, nil, nil, nil, log)
	return a, a.Handler(), sess, priv
}

func doJSON(h http.Handler, method, path, cookie, body string) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://opshub.local"+path, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestPublicBootstrapAndCapabilitiesSchema(t *testing.T) {
	_, handler, sess, _ := entitlementFixture(t)

	// Unauthenticated bootstrap must succeed and expose ONLY public bootstrap keys
	bootRec := doJSON(handler, http.MethodGet, "/api/public/bootstrap", "", "")
	if bootRec.Code != http.StatusOK {
		t.Fatalf("bootstrap status=%d body=%s", bootRec.Code, bootRec.Body.String())
	}
	var bootMap map[string]any
	if err := json.Unmarshal(bootRec.Body.Bytes(), &bootMap); err != nil {
		t.Fatalf("unmarshal bootstrap: %v", err)
	}
	if len(bootMap) != 7 || bootMap["build_edition"] != app.BuildEdition || bootMap["brand_name"] != "OpsHub" || bootMap["edition"] != "ce" || bootMap["default_theme"] != "dark" || bootMap["setup_required"] != false {
		t.Fatalf("unexpected bootstrap payload: %+v", bootMap)
	}
	drivers, ok := bootMap["supported_db_drivers"].([]any)
	if !ok || len(drivers) != 2 || drivers[0] != "sqlite" || drivers[1] != "postgres" {
		t.Fatalf("unexpected supported_db_drivers: %+v", bootMap["supported_db_drivers"])
	}
	if _, leak := bootMap["quotas"]; leak {
		t.Fatalf("bootstrap leaked quotas")
	}
	if _, leak := bootMap["license"]; leak {
		t.Fatalf("bootstrap leaked license")
	}

	// Capabilities requires authentication
	unauth := doJSON(handler, http.MethodGet, "/api/system/capabilities", "", "")
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauth capabilities, got %d", unauth.Code)
	}

	// Authenticated capabilities matches frozen schema + Cache-Control: no-store
	capRec := doJSON(handler, http.MethodGet, "/api/system/capabilities", sess, "")
	if capRec.Code != http.StatusOK {
		t.Fatalf("capabilities status=%d body=%s", capRec.Code, capRec.Body.String())
	}
	if cc := capRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	var snap entitlementdomain.CapabilitiesSnapshot
	if err := json.Unmarshal(capRec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("unmarshal capabilities: %v", err)
	}
	if string(snap.BuildEdition) != app.BuildEdition || snap.Edition != "ce" || snap.OrgID != "default" || snap.Version != "1.0.0-test" {
		t.Fatalf("unexpected top-level capabilities: %+v", snap)
	}
	if snap.Quotas.ManagedHosts.Used != 0 || snap.Quotas.ManagedHosts.Limit != 3 || !snap.Quotas.ManagedHosts.SoftLimited || !snap.Quotas.ManagedHosts.CanAdd || snap.Quotas.ManagedHosts.Exceeded {
		t.Fatalf("unexpected host quota: %+v", snap.Quotas.ManagedHosts)
	}
	if snap.Quotas.AdminSeats.Used != 1 || snap.Quotas.AdminSeats.Limit != 1 || !snap.Quotas.AdminSeats.SoftLimited || snap.Quotas.AdminSeats.CanAdd || snap.Quotas.AdminSeats.Exceeded {
		t.Fatalf("unexpected seat quota: %+v", snap.Quotas.AdminSeats)
	}
	if snap.License.Status != "community" || snap.License.LicensedTo != nil {
		t.Fatalf("unexpected license info: %+v", snap.License)
	}
	if snap.Actor.Role != "owner" || len(snap.Actor.Permissions) != 1 || snap.Actor.Permissions[0] != "*" {
		t.Fatalf("unexpected actor: %+v", snap.Actor)
	}
	if snap.UI.BrandName != "OpsHub" || snap.UI.DefaultTheme != "dark" || snap.UI.ExtraNavItems == nil {
		t.Fatalf("unexpected ui: %+v", snap.UI)
	}
}

func TestLicenseEndpointsAndQuotaGuardLifecycle(t *testing.T) {
	a, handler, sess, priv := entitlementFixture(t)
	ctx := context.Background()

	registerHost := func(name string) string {
		t.Helper()
		tok, _, err := a.store.CreateEnrollToken(ctx, 1, time.Hour)
		if err != nil {
			t.Fatalf("CreateEnrollToken: %v", err)
		}
		srv, _, err := a.store.RegisterServer(ctx, tok, store.HostInfo{Hostname: name})
		if err != nil {
			t.Fatalf("RegisterServer(%s): %v", name, err)
		}
		return srv.ID
	}

	// Register 2 hosts -> used=2, enroll token allowed
	id1 := registerHost("node-1")
	_ = registerHost("node-2")

	rec2 := doJSON(handler, http.MethodPost, "/api/enroll-tokens", sess, "")
	if rec2.Code != http.StatusOK {
		t.Fatalf("used=2 enroll-tokens status=%d body=%s", rec2.Code, rec2.Body.String())
	}

	// Register 3rd host -> used=3, enroll token blocked with 403 QUOTA_EXCEEDED
	id3 := registerHost("node-3")
	rec3 := doJSON(handler, http.MethodPost, "/api/enroll-tokens", sess, "")
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("used=3 expected 403, got %d body=%s", rec3.Code, rec3.Body.String())
	}
	var env httpkit.ErrorEnvelope
	if err := json.Unmarshal(rec3.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal quota error: %v", err)
	}
	if env.Error.Code != httpkit.CodeQuotaExceeded ||
		env.Error.Resource != "managed_hosts" ||
		env.Error.Used == nil || *env.Error.Used != 3 ||
		env.Error.Limit == nil || *env.Error.Limit != 3 ||
		env.Error.Edition != "ce" ||
		!env.Error.UpgradeRequired ||
		env.Error.RequestID == "" {
		t.Fatalf("unexpected QUOTA_EXCEEDED envelope: %+v", env)
	}

	// Invalid license upload returns 422 VALIDATION_ERROR
	badLic := doJSON(handler, http.MethodPost, "/api/system/license", sess, `{"license":"invalid.sig"}`)
	if badLic.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid license expected 422, got %d body=%s", badLic.Code, badLic.Body.String())
	}
	var valEnv httpkit.ErrorEnvelope
	if err := json.Unmarshal(badLic.Body.Bytes(), &valEnv); err != nil || valEnv.Error.Code != httpkit.CodeValidationError {
		t.Fatalf("expected VALIDATION_ERROR envelope, got %s", badLic.Body.String())
	}

	// Valid EE license unlocks host quota
	now := time.Now().UTC()
	token, err := entitlementdomain.SignLicense(entitlementdomain.LicensePayload{
		Version:    1,
		LicensedTo: "Test EE Org",
		Edition:    entitlementdomain.EditionEE,
		MaxHosts:   entitlementdomain.Unlimited,
		MaxSeats:   entitlementdomain.Unlimited,
		Features:   []string{"*"},
		IssuedAt:   now.Add(-time.Hour).Format(time.RFC3339),
		ExpiresAt:  now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		GraceDays:  entitlementdomain.IntPtr(14),
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	licBody, _ := json.Marshal(map[string]string{"license": token})
	instRec := doJSON(handler, http.MethodPost, "/api/system/license", sess, string(licBody))
	if instRec.Code != http.StatusOK {
		t.Fatalf("install license status=%d body=%s", instRec.Code, instRec.Body.String())
	}
	var eeSnap entitlementdomain.CapabilitiesSnapshot
	if err := json.Unmarshal(instRec.Body.Bytes(), &eeSnap); err != nil || string(eeSnap.BuildEdition) != app.BuildEdition || eeSnap.Edition != "ee" || !eeSnap.Quotas.ManagedHosts.CanAdd {
		t.Fatalf("expected EE unlimited capabilities, got %s", instRec.Body.String())
	}
	licensedBootstrap := doJSON(handler, http.MethodGet, "/api/public/bootstrap", "", "")
	var licensed entitlementdomain.PublicBootstrap
	if err := json.Unmarshal(licensedBootstrap.Body.Bytes(), &licensed); err != nil || licensed.Edition != "ee" || string(licensed.BuildEdition) != app.BuildEdition {
		t.Fatal("licensed bootstrap build identity", licensed, err)
	}

	// Attempting to install an already-expired signed license returns 422 and preserves active EE license
	expiredTok, err := entitlementdomain.SignLicense(entitlementdomain.LicensePayload{
		Version:    1,
		LicensedTo: "Expired Org",
		Edition:    entitlementdomain.EditionEE,
		MaxHosts:   entitlementdomain.Unlimited,
		MaxSeats:   entitlementdomain.Unlimited,
		Features:   []string{"*"},
		IssuedAt:   now.Add(-60 * 24 * time.Hour).Format(time.RFC3339),
		ExpiresAt:  now.Add(-30 * 24 * time.Hour).Format(time.RFC3339),
		GraceDays:  entitlementdomain.IntPtr(14),
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	expBody, _ := json.Marshal(map[string]string{"license": expiredTok})
	expRec := doJSON(handler, http.MethodPost, "/api/system/license", sess, string(expBody))
	if expRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expired license install expected 422, got %d body=%s", expRec.Code, expRec.Body.String())
	}
	stillEE := doJSON(handler, http.MethodGet, "/api/system/capabilities", sess, "")
	var checkEE entitlementdomain.CapabilitiesSnapshot
	if err := json.Unmarshal(stillEE.Body.Bytes(), &checkEE); err != nil || checkEE.Edition != "ee" {
		t.Fatalf("expired license install corrupted active EE license: %s", stillEE.Body.String())
	}

	// Enroll token works under EE -> register 4th host
	recEE := doJSON(handler, http.MethodPost, "/api/enroll-tokens", sess, "")
	if recEE.Code != http.StatusOK {
		t.Fatalf("EE enroll-tokens expected 200, got %d", recEE.Code)
	}
	id4 := registerHost("node-4")

	// Downgrade back to CE via DELETE /api/system/license -> over-quota (used=4 > limit=3)
	delLic := doJSON(handler, http.MethodDelete, "/api/system/license", sess, "")
	if delLic.Code != http.StatusOK {
		t.Fatalf("delete license status=%d body=%s", delLic.Code, delLic.Body.String())
	}
	var overSnap entitlementdomain.CapabilitiesSnapshot
	if err := json.Unmarshal(delLic.Body.Bytes(), &overSnap); err != nil {
		t.Fatalf("unmarshal downgrade snap: %v", err)
	}
	if overSnap.Edition != "ce" || overSnap.Quotas.ManagedHosts.Used != 4 || !overSnap.Quotas.ManagedHosts.Exceeded || overSnap.Quotas.ManagedHosts.CanAdd {
		t.Fatalf("expected over-quota CE snapshot, got %+v", overSnap.Quotas.ManagedHosts)
	}

	// While over-quota (used=4): incremental enroll is blocked (403), but existing operations MUST ALL WORK!
	recOver := doJSON(handler, http.MethodPost, "/api/enroll-tokens", sess, "")
	if recOver.Code != http.StatusForbidden {
		t.Fatalf("over-quota enroll expected 403, got %d", recOver.Code)
	}
	if listRec := doJSON(handler, http.MethodGet, "/api/servers", sess, ""); listRec.Code != http.StatusOK {
		t.Fatalf("over-quota list servers blocked: %d", listRec.Code)
	}
	if renameRec := doJSON(handler, http.MethodPatch, "/api/servers/"+id1, sess, `{"name":"node-1-renamed"}`); renameRec.Code != http.StatusOK {
		t.Fatalf("over-quota rename server blocked: %d %s", renameRec.Code, renameRec.Body.String())
	}
	if auditRec := doJSON(handler, http.MethodGet, "/api/audit-logs", sess, ""); auditRec.Code != http.StatusOK {
		t.Fatalf("over-quota audit logs blocked: %d", auditRec.Code)
	}

	// Delete 2 hosts (4 -> 2) -> re-enables enroll!
	if del1 := doJSON(handler, http.MethodDelete, "/api/servers/"+id4, sess, ""); del1.Code != http.StatusOK {
		t.Fatalf("over-quota delete server 4 blocked: %d", del1.Code)
	}
	if del2 := doJSON(handler, http.MethodDelete, "/api/servers/"+id3, sess, ""); del2.Code != http.StatusOK {
		t.Fatalf("over-quota delete server 3 blocked: %d", del2.Code)
	}

	// Now used=2 -> enroll immediately works again!
	recAgain := doJSON(handler, http.MethodPost, "/api/enroll-tokens", sess, "")
	if recAgain.Code != http.StatusOK {
		t.Fatalf("after deleting back to 2 hosts, enroll expected 200, got %d body=%s", recAgain.Code, recAgain.Body.String())
	}
}

func TestSSHServerQuotaEnforcementAndCrossEntryConcurrency(t *testing.T) {
	a, handler, sess, _ := entitlementFixture(t)
	var err error
	a.box, err = secret.New(bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	hostPin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	makeSSHBody := func(name string) string {
		b, _ := json.Marshal(map[string]any{
			"name":            name,
			"host":            "192.0.2.10",
			"port":            22,
			"username":        "ops",
			"auth_type":       "password",
			"host_public_key": hostPin,
			"credential":      "synthetic-secret",
			"ack":             "save-ssh-connection-v1",
		})
		return string(b)
	}

	// Create 2 SSH servers -> both succeed (used=2)
	for i := 1; i <= 2; i++ {
		rec := doJSON(handler, http.MethodPost, "/api/ssh-servers", sess, makeSSHBody("ssh-node"))
		if rec.Code != http.StatusOK {
			t.Fatalf("ssh create #%d expected 200, got %d body=%s", i, rec.Code, rec.Body.String())
		}
	}

	// Concurrently race 3 Hub.Register calls AND 3 POST /api/ssh-servers calls for the single remaining CE slot (limit=3)
	ctx := context.Background()
	const racersPerSide = 3
	enrollTokens := make([]string, racersPerSide)
	for i := range enrollTokens {
		tok, _, err := a.store.CreateEnrollToken(ctx, 1, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		enrollTokens[i] = tok
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	totalSucceeded := 0
	sshQuotaErrors := 0
	grpcQuotaErrors := 0

	for i := 0; i < racersPerSide; i++ {
		wg.Add(2)
		go func(tok string) {
			defer wg.Done()
			<-start
			_, err := a.hub.Register(ctx, &agentv1.RegisterRequest{
				Token: tok,
				Host:  &agentv1.HostInfo{Hostname: "agent-racer"},
			})
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				totalSucceeded++
			} else if status.Code(err) == codes.ResourceExhausted {
				grpcQuotaErrors++
			} else {
				t.Errorf("unexpected hub.Register err: %v", err)
			}
		}(enrollTokens[i])

		go func() {
			defer wg.Done()
			<-start
			rec := doJSON(handler, http.MethodPost, "/api/ssh-servers", sess, makeSSHBody("ssh-racer"))
			mu.Lock()
			defer mu.Unlock()
			if rec.Code == http.StatusOK {
				totalSucceeded++
			} else if rec.Code == http.StatusForbidden {
				var env httpkit.ErrorEnvelope
				if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Error.Code != httpkit.CodeQuotaExceeded || env.Error.Resource != "managed_hosts" {
					t.Errorf("unexpected 403 SSH body: %s", rec.Body.String())
				}
				sshQuotaErrors++
			} else {
				t.Errorf("unexpected SSH create status %d body=%s", rec.Code, rec.Body.String())
			}
		}()
	}
	close(start)
	wg.Wait()

	if totalSucceeded != 1 {
		t.Fatalf("expected strictly 1 cross-entry admission to succeed, got %d (grpcQuota=%d sshQuota=%d)", totalSucceeded, grpcQuotaErrors, sshQuotaErrors)
	}
	count, err := a.store.CountServers(ctx)
	if err != nil || count != 3 {
		t.Fatalf("expected strictly 3 total servers after cross-entry race, got count=%d err=%v", count, err)
	}

	// Sequential 4th SSH server returns 403 QUOTA_EXCEEDED
	fourth := doJSON(handler, http.MethodPost, "/api/ssh-servers", sess, makeSSHBody("ssh-4"))
	if fourth.Code != http.StatusForbidden {
		t.Fatalf("4th SSH server expected 403, got %d body=%s", fourth.Code, fourth.Body.String())
	}
	var env httpkit.ErrorEnvelope
	if err := json.Unmarshal(fourth.Body.Bytes(), &env); err != nil ||
		env.Error.Code != httpkit.CodeQuotaExceeded ||
		env.Error.Resource != "managed_hosts" ||
		env.Error.Used == nil || *env.Error.Used != 3 ||
		env.Error.Limit == nil || *env.Error.Limit != 3 ||
		!env.Error.UpgradeRequired ||
		env.Error.RequestID == "" {
		t.Fatalf("unexpected 4th SSH QUOTA_EXCEEDED envelope: %+v", env)
	}
}
