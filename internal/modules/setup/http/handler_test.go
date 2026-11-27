package http_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/bcrypt"
	"opshub/internal/app"

	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	setupapp "opshub/internal/modules/setup/app"
	setuphttp "opshub/internal/modules/setup/http"
	platformconfig "opshub/internal/platform/config"
	"opshub/internal/platform/httpkit"
	"opshub/internal/server/api"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

type setupTestHarness struct {
	dataDir   string
	box       *secret.Box
	tokenMgr  *setupapp.TokenManager
	swappable *setuphttp.SwappableHandler
	svc       *setupapp.Service
	licPriv   ed25519.PrivateKey
	licPub    ed25519.PublicKey
	stores    []*store.Store
	mu        sync.Mutex
}

func newSetupHarness(t *testing.T, edition string, exitAfterSetup bool) *setupTestHarness {
	t.Helper()
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	box, err := secret.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	tokMgr, err := setupapp.InitTokenManager(dataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	h := &setupTestHarness{
		dataDir:   dataDir,
		box:       box,
		tokenMgr:  tokMgr,
		swappable: setuphttp.NewSwappableHandler(nil),
		licPriv:   priv,
		licPub:    pub,
	}

	t.Cleanup(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		for _, st := range h.stores {
			_ = st.Close()
		}
	})

	verifier := entitlementdomain.NewEd25519LicenseVerifier(pub)
	svc := setupapp.NewService(setupapp.Config{
		DataDir:         dataDir,
		Edition:         edition,
		Version:         "2.1.0-test",
		Commit:          "abc1234",
		CurrentListen:   ":8080",
		ExitAfterSetup:  exitAfterSetup,
		SecretBox:       box,
		Token:           tokMgr,
		LicenseVerifier: verifier,
		Swapper:         h.swappable,
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		ActivateNormalMode: func(ctx context.Context, resolved *platformconfig.ResolvedConfig) (http.Handler, error) {
			st, err := store.Open(resolved.DBDSN)
			if err != nil {
				return nil, err
			}
			st.SetSecretBox(box)
			h.mu.Lock()
			h.stores = append(h.stores, st)
			h.mu.Unlock()

			adapter := entitlementinfra.NewStoreAdapter(st)
			entSvc := entitlementapp.NewService(
				entitlementapp.Config{Version: "2.1.0-test", BuildEdition: edition},
				verifier,
				adapter,
				adapter,
			)
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			hubSrv := hub.New(st, log)
			apiSrv := api.New(api.Config{
				Entitlement: entSvc,
			}, st, hubSrv, nil, nil, box, log)
			return apiSrv.Handler(), nil
		},
	})
	h.svc = svc

	webFS := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<html><body>setup-ui</body></html>")},
	}
	setupHandler := setuphttp.NewHandler(svc, setuphttp.HandlerOptions{WebFS: webFS}).Routes()
	h.swappable.Swap(setupHandler)
	return h
}

func doReq(h http.Handler, method, path, token, ip, body string) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://opshub.local"+path, rdr)
	if ip != "" {
		req.RemoteAddr = ip + ":54321"
	} else {
		req.RemoteAddr = "127.0.0.1:54321"
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set(setuphttp.SetupTokenHeader, token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSetupTokenAuthRateLimitAndMySQLRejection(t *testing.T) {
	h := newSetupHarness(t, "ce", false)

	// Verify setup.token file exists with mode 0600 and 64 hex chars.
	tokPath := h.tokenMgr.TokenPath()
	info, err := os.Stat(tokPath)
	if err != nil {
		t.Fatalf("stat setup.token: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("setup.token perm=%#o, want 0600", perm)
	}
	if len(h.tokenMgr.Token()) != 64 {
		t.Fatalf("expected 64-char hex token, got len=%d", len(h.tokenMgr.Token()))
	}

	// Bootstrap in Setup Mode exposes setup_required=true and strictly ["sqlite","postgres"].
	bootRec := doReq(h.swappable, http.MethodGet, "/api/public/bootstrap", "", "", "")
	if bootRec.Code != http.StatusOK {
		t.Fatalf("bootstrap status=%d body=%s", bootRec.Code, bootRec.Body.String())
	}
	var boot entitlementdomain.PublicBootstrap
	if err := json.Unmarshal(bootRec.Body.Bytes(), &boot); err != nil {
		t.Fatalf("unmarshal bootstrap: %v", err)
	}
	if !boot.SetupRequired || string(boot.BuildEdition) != h.svc.Edition() {
		t.Fatalf("expected setup_required=true in Setup Mode")
	}
	if len(boot.SupportedDBDrivers) != 2 || boot.SupportedDBDrivers[0] != "sqlite" || boot.SupportedDBDrivers[1] != "postgres" {
		t.Fatalf("unexpected supported_db_drivers: %v", boot.SupportedDBDrivers)
	}

	// Missing token -> 403 SETUP_TOKEN_INVALID
	noTok := doReq(h.swappable, http.MethodPost, "/api/public/setup/test-db", "", "198.51.100.10", `{"driver":"sqlite"}`)
	if noTok.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing token, got %d body=%s", noTok.Code, noTok.Body.String())
	}
	var env httpkit.ErrorEnvelope
	if err := json.Unmarshal(noTok.Body.Bytes(), &env); err != nil || env.Error.Code != httpkit.CodeSetupTokenInvalid {
		t.Fatalf("expected SETUP_TOKEN_INVALID, got %s", noTok.Body.String())
	}

	// 4 more wrong attempts from same IP (total 5 fails) -> 403; 6th attempt -> 429 RATE_LIMITED!
	for i := 0; i < 4; i++ {
		rec := doReq(h.swappable, http.MethodPost, "/api/public/setup/test-db", "wrong-token", "198.51.100.10", `{"driver":"sqlite"}`)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("attempt %d expected 403, got %d", i+2, rec.Code)
		}
	}
	locked := doReq(h.swappable, http.MethodPost, "/api/public/setup/test-db", h.tokenMgr.Token(), "198.51.100.10", `{"driver":"sqlite"}`)
	if locked.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 5 failures, got %d body=%s", locked.Code, locked.Body.String())
	}

	// Valid token from clean IP with unsupported driver "mysql" -> 422 VALIDATION_ERROR.
	mysqlRec := doReq(h.swappable, http.MethodPost, "/api/public/setup/test-db", h.tokenMgr.Token(), "198.51.100.20", `{"driver":"mysql"}`)
	if mysqlRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for mysql driver, got %d body=%s", mysqlRec.Code, mysqlRec.Body.String())
	}
}

func TestSetupFullSQLiteFlowHotSwapAndLogin(t *testing.T) {
	h := newSetupHarness(t, app.BuildEdition, false)
	tok := h.tokenMgr.Token()

	// 1. All non-setup /api/* endpoints (including /api/servers and /api/version, DIFF-04) return 503 SETUP_REQUIRED.
	for _, blockedPath := range []string{"/api/servers", "/api/version"} {
		apiRec := doReq(h.swappable, http.MethodGet, blockedPath, "", "", "")
		if apiRec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s expected 503 SETUP_REQUIRED, got %d body=%s", blockedPath, apiRec.Code, apiRec.Body.String())
		}
		var env httpkit.ErrorEnvelope
		if err := json.Unmarshal(apiRec.Body.Bytes(), &env); err != nil || env.Error.Code != httpkit.CodeSetupRequired {
			t.Fatalf("%s expected SETUP_REQUIRED envelope, got %s", blockedPath, apiRec.Body.String())
		}
	}

	// 2. SPA route /setup renders index.html.
	spaRec := doReq(h.swappable, http.MethodGet, "/setup", "", "", "")
	if spaRec.Code != http.StatusOK || !strings.Contains(spaRec.Body.String(), "setup-ui") {
		t.Fatalf("expected SPA index.html on /setup, got %d %s", spaRec.Code, spaRec.Body.String())
	}

	// 3. test-db succeeds for sqlite.
	testRec := doReq(h.swappable, http.MethodPost, "/api/public/setup/test-db", tok, "", `{"driver":"sqlite"}`)
	if testRec.Code != http.StatusOK {
		t.Fatalf("test-db status=%d body=%s", testRec.Code, testRec.Body.String())
	}
	if !strings.Contains(testRec.Body.String(), `"ok":true`) {
		t.Fatalf("expected ok=true from test-db, got %s", testRec.Body.String())
	}

	// 4. complete initializes DB, creates owner admin, writes config.yaml, deletes setup.token, swaps handler!
	completePayload := `{
		"database": {"driver": "sqlite"},
		"admin_username": "rootadmin",
		"admin_password": "StrongPassword!123",
		"panel_name": "OpsHub Lab"
	}`
	compRec := doReq(h.swappable, http.MethodPost, "/api/public/setup/complete", tok, "", completePayload)
	if compRec.Code != http.StatusOK {
		t.Fatalf("complete status=%d body=%s", compRec.Code, compRec.Body.String())
	}
	var compRes struct {
		Initialized     bool   `json:"initialized"`
		RestartRequired bool   `json:"restart_required"`
		Redirect        string `json:"redirect"`
	}
	if err := json.Unmarshal(compRec.Body.Bytes(), &compRes); err != nil || !compRes.Initialized || compRes.RestartRequired || compRes.Redirect != "/login" {
		t.Fatalf("unexpected complete response: %s", compRec.Body.String())
	}

	// 5. setup.token MUST be deleted and config.yaml MUST exist (0600, initialized: true).
	if _, err := os.Stat(h.tokenMgr.TokenPath()); !os.IsNotExist(err) {
		t.Fatalf("expected setup.token to be deleted after complete")
	}
	cfg, err := platformconfig.Load(h.dataDir)
	if err != nil || !cfg.Initialized || cfg.Database.Driver != "sqlite" {
		t.Fatalf("unexpected persisted config.yaml: cfg=%+v err=%v", cfg, err)
	}

	// 6. Calling /api/public/setup/* after completion MUST return 410 GONE (SETUP_ALREADY_COMPLETED).
	for _, ep := range []string{"/api/public/setup/test-db", "/api/public/setup/complete"} {
		goneRec := doReq(h.swappable, http.MethodPost, ep, tok, "", `{"driver":"sqlite"}`)
		if goneRec.Code != http.StatusGone {
			t.Fatalf("%s after complete expected 410, got %d body=%s", ep, goneRec.Code, goneRec.Body.String())
		}
		var goneEnv httpkit.ErrorEnvelope
		if err := json.Unmarshal(goneRec.Body.Bytes(), &goneEnv); err != nil || goneEnv.Error.Code != httpkit.CodeSetupAlreadyCompleted {
			t.Fatalf("%s expected SETUP_ALREADY_COMPLETED, got %s", ep, goneRec.Body.String())
		}
	}

	// 7. Bootstrap now reflects Normal Mode (setup_required=false, brand_name="OpsHub Lab").
	bootAfter := doReq(h.swappable, http.MethodGet, "/api/public/bootstrap", "", "", "")
	var boot entitlementdomain.PublicBootstrap
	if err := json.Unmarshal(bootAfter.Body.Bytes(), &boot); err != nil {
		t.Fatal(err)
	}
	if boot.SetupRequired || boot.BrandName != "OpsHub Lab" || boot.Edition != "ce" || string(boot.BuildEdition) != h.svc.Edition() {
		t.Fatalf("unexpected post-setup bootstrap: %+v", boot)
	}

	// 8. Login directly with the newly created admin credentials -> 200 OK, and /api/version is now 200 OK!
	loginRec := doReq(h.swappable, http.MethodPost, "/api/auth/login", "", "", `{"username":"rootadmin","password":"StrongPassword!123"}`)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK login after hot-swap, got %d body=%s", loginRec.Code, loginRec.Body.String())
	}
	verRec := doReq(h.swappable, http.MethodGet, "/api/version", "", "", "")
	if verRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on /api/version after hot-swap, got %d body=%s", verRec.Code, verRec.Body.String())
	}
}

func TestSetupConcurrentCompleteRaceOnlyOneSucceeds(t *testing.T) {
	h := newSetupHarness(t, "ce", false)
	tok := h.tokenMgr.Token()
	body := `{"database":{"driver":"sqlite"},"admin_username":"admin","admin_password":"ConcurrentPass!123"}`

	const workers = 6
	start := make(chan struct{})
	var wg sync.WaitGroup
	codes := make([]int, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			rec := doReq(h.swappable, http.MethodPost, "/api/public/setup/complete", tok, "", body)
			codes[idx] = rec.Code
		}(i)
	}
	close(start)
	wg.Wait()

	okCount := 0
	goneCount := 0
	for _, c := range codes {
		switch c {
		case http.StatusOK:
			okCount++
		case http.StatusGone:
			goneCount++
		default:
			t.Errorf("unexpected status code in concurrent complete: %d", c)
		}
	}
	if okCount != 1 || goneCount != workers-1 {
		t.Fatalf("expected 1x200 and %dx410, got codes=%v", workers-1, codes)
	}
}

func TestSetupRejectsNonEmptyDatabaseWithoutOverwritingAdmin(t *testing.T) {
	h := newSetupHarness(t, "ce", false)
	tok := h.tokenMgr.Token()

	// Pre-populate an existing SQLite DB with an existing admin user.
	existingPath := filepath.Join(h.dataDir, "preexisting.db")
	st, err := store.Open(existingPath)
	if err != nil {
		t.Fatal(err)
	}
	origHash, _ := bcrypt.GenerateFromPassword([]byte("OriginalPass!999"), bcrypt.DefaultCost)
	if _, err := st.CreateUser(context.Background(), "origadmin", string(origHash)); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Attempting complete without allow_existing_db -> 409 SETUP_DB_NOT_EMPTY.
	body, _ := json.Marshal(map[string]any{
		"database":       map[string]any{"driver": "sqlite", "sqlite_path": existingPath},
		"admin_username": "attacker",
		"admin_password": "NewPassword!999",
	})
	rec := doReq(h.swappable, http.MethodPost, "/api/public/setup/complete", tok, "", string(body))
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 SETUP_DB_NOT_EMPTY, got %d body=%s", rec.Code, rec.Body.String())
	}
	var env httpkit.ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Error.Code != httpkit.CodeSetupDBNotEmpty {
		t.Fatalf("expected SETUP_DB_NOT_EMPTY envelope, got %s", rec.Body.String())
	}

	// Verify original admin is untouched and no attacker account was created.
	st2, err := store.Open(existingPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	n, _ := st2.CountUsers(context.Background())
	if n != 1 {
		t.Fatalf("expected strictly 1 original user, got %d", n)
	}
	u, err := st2.UserByUsername(context.Background(), "origadmin")
	if err != nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("OriginalPass!999")) != nil {
		t.Fatalf("existing admin credentials were corrupted!")
	}
}

func TestSetupEELicenseInvalidCanRetryAndActivate(t *testing.T) {
	h := newSetupHarness(t, "ee", false)
	tok := h.tokenMgr.Token()

	// 1. Submit invalid license -> 422 VALIDATION_ERROR; config.yaml NOT written; setup.token intact!
	badBody := `{
		"database": {"driver": "sqlite"},
		"admin_username": "eeadmin",
		"admin_password": "EnterprisePass!123",
		"license_token": "not-a-valid-license"
	}`
	badRec := doReq(h.swappable, http.MethodPost, "/api/public/setup/complete", tok, "", badBody)
	if badRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for invalid license, got %d body=%s", badRec.Code, badRec.Body.String())
	}
	if _, err := os.Stat(platformconfig.ConfigPath(h.dataDir)); !os.IsNotExist(err) {
		t.Fatalf("config.yaml must not be written when license verification fails")
	}
	if _, err := os.Stat(h.tokenMgr.TokenPath()); err != nil {
		t.Fatalf("setup.token must remain intact for retry: %v", err)
	}

	// 2. Retry with a valid Ed25519 signed EE license -> 200 OK & EE activated!
	now := time.Now().UTC()
	validLic, err := entitlementdomain.SignLicense(entitlementdomain.LicensePayload{
		Version:    1,
		LicensedTo: "Enterprise Setup Org",
		Edition:    entitlementdomain.EditionEE,
		MaxHosts:   entitlementdomain.Unlimited,
		MaxSeats:   entitlementdomain.Unlimited,
		Features:   []string{"*"},
		IssuedAt:   now.Add(-time.Hour).Format(time.RFC3339),
		ExpiresAt:  now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		GraceDays:  entitlementdomain.IntPtr(14),
	}, h.licPriv)
	if err != nil {
		t.Fatal(err)
	}
	goodPayload, _ := json.Marshal(map[string]any{
		"database":       map[string]any{"driver": "sqlite"},
		"admin_username": "eeadmin",
		"admin_password": "EnterprisePass!123",
		"license_token":  validLic,
	})
	goodRec := doReq(h.swappable, http.MethodPost, "/api/public/setup/complete", tok, "", string(goodPayload))
	if goodRec.Code != http.StatusOK {
		t.Fatalf("retry with valid EE license failed: %d body=%s", goodRec.Code, goodRec.Body.String())
	}

	// Bootstrap confirms EE edition is active and setup_required=false!
	bootRec := doReq(h.swappable, http.MethodGet, "/api/public/bootstrap", "", "", "")
	var boot entitlementdomain.PublicBootstrap
	if err := json.Unmarshal(bootRec.Body.Bytes(), &boot); err != nil {
		t.Fatal(err)
	}
	if boot.SetupRequired || boot.Edition != entitlementdomain.EditionEE || string(boot.BuildEdition) != h.svc.Edition() {
		t.Fatalf("expected activated EE bootstrap, got %+v", boot)
	}
}

func TestSetupExistingDBSecretKeyCompatibilityAndHardBlock(t *testing.T) {
	// Scenario A: Existing DB encrypted with a DIFFERENT secret.key -> test-db reports
	// secret_key_compatible=false and complete (even with adopt_existing_data=true) hard-blocks with 422 SECRET_KEY_MISMATCH!
	t.Run("mismatched_key_hard_blocks_adoption", func(t *testing.T) {
		h := newSetupHarness(t, "ce", false)
		tok := h.tokenMgr.Token()

		otherDir := filepath.Join(t.TempDir(), "other-node")
		if err := os.MkdirAll(otherDir, 0o700); err != nil {
			t.Fatal(err)
		}
		otherBox, err := secret.Open(otherDir)
		if err != nil {
			t.Fatal(err)
		}

		existingPath := filepath.Join(h.dataDir, "foreign-encrypted.db")
		st, err := store.Open(existingPath)
		if err != nil {
			t.Fatal(err)
		}
		origHash, _ := bcrypt.GenerateFromPassword([]byte("ForeignPass!123"), bcrypt.DefaultCost)
		if _, err := st.CreateUser(context.Background(), "foreignadmin", string(origHash)); err != nil {
			t.Fatal(err)
		}
		// Seed an encrypted pki_authorities record using otherBox (simulating a real existing OpsHub DB).
		encKey, err := otherBox.EncryptBound(secret.Binding{
			Purpose:  "pki_authority.kv1",
			ServerID: "default_ca-1",
			Revision: 1,
		}, []byte("-----BEGIN PRIVATE KEY-----\nsuper-secret-ca-key\n-----END PRIVATE KEY-----"))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SavePKIAuthority(context.Background(), &store.PKIAuthority{
			ID:          "ca-1",
			OrgID:       "default",
			CommonName:  "OpsHub Test CA",
			CertPEM:     "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----",
			KeyEnc:      encKey,
			Revision:    1,
			KeyVersion:  1,
			Fingerprint: "deadbeef01",
			IsActive:    true,
			NotBefore:   1,
			NotAfter:    2,
		}); err != nil {
			t.Fatal(err)
		}
		_ = st.Close()

		testBody, _ := json.Marshal(map[string]any{"driver": "sqlite", "sqlite_path": existingPath})
		testRec := doReq(h.swappable, http.MethodPost, "/api/public/setup/test-db", tok, "", string(testBody))
		if testRec.Code != http.StatusOK {
			t.Fatalf("test-db status=%d body=%s", testRec.Code, testRec.Body.String())
		}
		var testRes struct {
			OK                  bool   `json:"ok"`
			HasExistingData     bool   `json:"has_existing_data"`
			ExistingUsersCount  int    `json:"existing_users_count"`
			SecretKeyCompatible bool   `json:"secret_key_compatible"`
			Message             string `json:"message"`
		}
		if err := json.Unmarshal(testRec.Body.Bytes(), &testRes); err != nil {
			t.Fatal(err)
		}
		if !testRes.OK || !testRes.HasExistingData || testRes.ExistingUsersCount != 1 || testRes.SecretKeyCompatible {
			t.Fatalf("expected secret_key_compatible=false for mismatched key, got %+v", testRes)
		}
		if !strings.Contains(testRes.Message, "OPSHUB_SECRET_KEY") || strings.Contains(testRes.Message, "enc:bound") || strings.Contains(testRes.Message, "super-secret") {
			t.Fatalf("unexpected or leaky test-db message: %q", testRes.Message)
		}

		// Attempting complete with adopt_existing_data=true MUST hard-block with 422 SECRET_KEY_MISMATCH!
		compBody, _ := json.Marshal(map[string]any{
			"database":            map[string]any{"driver": "sqlite", "sqlite_path": existingPath},
			"admin_username":      "ignoredadmin",
			"admin_password":      "SomePassword!123",
			"adopt_existing_data": true,
		})
		compRec := doReq(h.swappable, http.MethodPost, "/api/public/setup/complete", tok, "", string(compBody))
		if compRec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 SECRET_KEY_MISMATCH, got %d body=%s", compRec.Code, compRec.Body.String())
		}
		var env httpkit.ErrorEnvelope
		if err := json.Unmarshal(compRec.Body.Bytes(), &env); err != nil || env.Error.Code != httpkit.CodeSecretKeyMismatch {
			t.Fatalf("expected SECRET_KEY_MISMATCH envelope, got %s", compRec.Body.String())
		}
		if _, err := os.Stat(platformconfig.ConfigPath(h.dataDir)); !os.IsNotExist(err) {
			t.Fatalf("config.yaml must NOT be written when secret key mismatches")
		}
		if _, err := os.Stat(h.tokenMgr.TokenPath()); err != nil {
			t.Fatalf("setup.token must remain intact when secret key mismatches: %v", err)
		}
	})

	// Scenario B: Existing DB encrypted with the SAME secret.key -> test-db reports
	// secret_key_compatible=true, and complete with adopt_existing_data=true succeeds while preserving original admin!
	t.Run("matching_key_allows_adoption_preserving_admin", func(t *testing.T) {
		h := newSetupHarness(t, "ce", false)
		tok := h.tokenMgr.Token()

		existingPath := filepath.Join(h.dataDir, "matching-encrypted.db")
		st, err := store.Open(existingPath)
		if err != nil {
			t.Fatal(err)
		}
		origHash, _ := bcrypt.GenerateFromPassword([]byte("KeepOriginal!123"), bcrypt.DefaultCost)
		if _, err := st.CreateUser(context.Background(), "origowner", string(origHash)); err != nil {
			t.Fatal(err)
		}
		encKey, err := h.box.EncryptBound(secret.Binding{
			Purpose:  "pki_authority.kv1",
			ServerID: "default_ca-1",
			Revision: 1,
		}, []byte("matching-ca-key"))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SavePKIAuthority(context.Background(), &store.PKIAuthority{
			ID:          "ca-1",
			OrgID:       "default",
			CommonName:  "OpsHub Test CA",
			CertPEM:     "cert",
			KeyEnc:      encKey,
			Revision:    1,
			KeyVersion:  1,
			Fingerprint: "deadbeef02",
			IsActive:    true,
			NotBefore:   1,
			NotAfter:    2,
		}); err != nil {
			t.Fatal(err)
		}
		_ = st.Close()

		testBody, _ := json.Marshal(map[string]any{"driver": "sqlite", "sqlite_path": existingPath})
		testRec := doReq(h.swappable, http.MethodPost, "/api/public/setup/test-db", tok, "", string(testBody))
		if testRec.Code != http.StatusOK {
			t.Fatalf("test-db status=%d body=%s", testRec.Code, testRec.Body.String())
		}
		if !strings.Contains(testRec.Body.String(), `"secret_key_compatible":true`) {
			t.Fatalf("expected secret_key_compatible=true, got %s", testRec.Body.String())
		}

		compBody, _ := json.Marshal(map[string]any{
			"database":            map[string]any{"driver": "sqlite", "sqlite_path": existingPath},
			"admin_username":      "shouldnotoverwrite",
			"admin_password":      "OtherPassword!123",
			"adopt_existing_data": true,
		})
		compRec := doReq(h.swappable, http.MethodPost, "/api/public/setup/complete", tok, "", string(compBody))
		if compRec.Code != http.StatusOK {
			t.Fatalf("adopt complete expected 200, got %d body=%s", compRec.Code, compRec.Body.String())
		}

		// Original admin credentials still log in cleanly!
		loginRec := doReq(h.swappable, http.MethodPost, "/api/auth/login", "", "", `{"username":"origowner","password":"KeepOriginal!123"}`)
		if loginRec.Code != http.StatusOK {
			t.Fatalf("original admin login after adoption failed: %d body=%s", loginRec.Code, loginRec.Body.String())
		}
	})
}
