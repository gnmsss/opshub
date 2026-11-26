package http_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"

	setupapp "opshub/internal/modules/setup/app"
	setupdomain "opshub/internal/modules/setup/domain"
	setuphttp "opshub/internal/modules/setup/http"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func TestSetupCompleteAdoptExistingDataWithEmptyAdminCredentialsAndPreservesGeneralSettings(t *testing.T) {
	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "opshub.db")
	box, err := secret.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}

	// Pre-populate an existing OpsHub DB with an owner and custom panel settings.
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	origPass := "LegacyOwnerPass!2026"
	hash, _ := bcrypt.GenerateFromPassword([]byte(origPass), bcrypt.DefaultCost)
	if _, err := st.CreateUser(context.Background(), "legacy-owner", string(hash)); err != nil {
		t.Fatal(err)
	}
	gs := store.DefaultGeneralSettings()
	gs.PanelName = "Prod-Legacy-Ops"
	if _, err := st.SaveGeneralSettings(context.Background(), "default", gs); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	tokMgr, err := setupapp.InitTokenManager(dataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	svc := setupapp.NewService(setupapp.Config{
		DataDir:   dataDir,
		Edition:   "ce",
		Version:   "v2.1.0",
		SecretBox: box,
		Token:     tokMgr,
	})
	h := setuphttp.NewHandler(svc, setuphttp.HandlerOptions{}).Routes()

	// [P0-3] adopt_existing_data=true with EMPTY admin_username & admin_password MUST succeed (200 OK)!
	body, _ := json.Marshal(setupdomain.CompleteRequest{
		Database:          setupdomain.DBConfigInput{Driver: "sqlite", SQLitePath: dbPath},
		AdminUsername:     "",
		AdminPassword:     "",
		PanelName:         "ShouldNotOverwrite",
		AdoptExistingData: true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/public/setup/complete", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(setuphttp.SetupTokenHeader, tokMgr.Token())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK adopting existing DB with empty admin fields, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Verify original owner preserved & GeneralSettings NOT overwritten ([P2-3]).
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	n, err := st2.CountUsers(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("expected 1 preserved user, got %d err=%v", n, err)
	}
	gotGS, err := st2.GetGeneralSettings(context.Background(), "default")
	if err != nil || gotGS.PanelName != "Prod-Legacy-Ops" {
		t.Fatalf("GeneralSettings overwritten on adopt: got %+v err=%v", gotGS, err)
	}
}

func TestSetupCompleteAdoptOnEmptyDBStillRequiresAdminCredentialsAndBlocksNonOpsHubDB(t *testing.T) {
	// 1. adopt_existing_data=true on empty DB with empty admin fields -> 422!
	dataDir := t.TempDir()
	box, _ := secret.Open(dataDir)
	tokMgr, _ := setupapp.InitTokenManager(dataDir, "")
	svc := setupapp.NewService(setupapp.Config{DataDir: dataDir, SecretBox: box, Token: tokMgr})
	h := setuphttp.NewHandler(svc, setuphttp.HandlerOptions{}).Routes()

	emptyBody, _ := json.Marshal(setupdomain.CompleteRequest{
		Database:          setupdomain.DBConfigInput{Driver: "sqlite", SQLitePath: filepath.Join(dataDir, "fresh.db")},
		AdminUsername:     "",
		AdminPassword:     "",
		AdoptExistingData: true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/public/setup/complete", bytes.NewReader(emptyBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(setuphttp.SetupTokenHeader, tokMgr.Token())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 when empty DB has empty admin creds, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 2. [P2-5] Non-empty non-OpsHub DB (0 users, foreign table) without adopt_existing_data -> 422!
	foreignPath := filepath.Join(dataDir, "foreign.db")
	rawDB, err := sql.Open("sqlite", foreignPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`CREATE TABLE other_app_orders (id INTEGER PRIMARY KEY, name TEXT)`); err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	foreignBody, _ := json.Marshal(setupdomain.CompleteRequest{
		Database:      setupdomain.DBConfigInput{Driver: "sqlite", SQLitePath: foreignPath},
		AdminUsername: "admin",
		AdminPassword: "StrongPassword!123",
	})
	req2 := httptest.NewRequest(http.MethodPost, "/api/public/setup/complete", bytes.NewReader(foreignBody))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set(setuphttp.SetupTokenHeader, tokMgr.Token())
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 blocking non-empty non-OpsHub DB without confirmation, got %d body=%s", rec2.Code, rec2.Body.String())
	}
}

func TestTokenManagerEvictsBeyondCapacityAndEnforcesFiveFails(t *testing.T) {
	tokMgr, err := setupapp.InitTokenManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	// Simulate 4200 unique scanning IPs; Verify must remain fast & bounded without panicking.
	for i := 0; i < setupapp.SetupTokenMaxTrackedIPs+120; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", i/256, i%256)
		if err := tokMgr.Verify(ip, "bad-token"); err != setupdomain.ErrSetupTokenInvalid {
			t.Fatalf("expected ErrSetupTokenInvalid, got %v", err)
		}
	}
	// Confirm 5 failures trigger rate limit on 6th attempt.
	for i := 0; i < setupapp.SetupTokenMaxFails; i++ {
		_ = tokMgr.Verify("203.0.113.99", "wrong")
	}
	if err := tokMgr.Verify("203.0.113.99", tokMgr.Token()); err != setupdomain.ErrSetupRateLimited {
		t.Fatalf("expected ErrSetupRateLimited after 5 fails, got %v", err)
	}
}

// [BUG-V21-02] Enforces PRD v1.1 strong admin password policy (>=10 chars, upper + lower + digit)
// returning 422 VALIDATION_ERROR on weak passwords.
func TestSetupCompleteEnforcesStrongPasswordPolicy(t *testing.T) {
	dataDir := t.TempDir()
	box, err := secret.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	tokMgr, err := setupapp.InitTokenManager(dataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	svc := setupapp.NewService(setupapp.Config{
		DataDir:   dataDir,
		Edition:   "ce",
		Version:   "v2.1.0",
		SecretBox: box,
		Token:     tokMgr,
	})
	h := setuphttp.NewHandler(svc, setuphttp.HandlerOptions{}).Routes()

	weakCases := []struct {
		name string
		pw   string
	}{
		{"8_lowercase", "aaaaaaaa"},
		{"10_lowercase_only", "aaaaaaaaaa"},
		{"10_no_digit", "Aaaaaaaaaa"},
		{"10_no_lower", "AAAAAAAA11"},
		{"9_mixed", "Abcdefg12"},
	}
	for _, tc := range weakCases {
		body, _ := json.Marshal(setupdomain.CompleteRequest{
			Database:      setupdomain.DBConfigInput{Driver: "sqlite", SQLitePath: filepath.Join(dataDir, "opshub.db")},
			AdminUsername: "admin",
			AdminPassword: tc.pw,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/public/setup/complete", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(setuphttp.SetupTokenHeader, tokMgr.Token())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("%s (%q): expected 422 VALIDATION_ERROR, got %d body=%s", tc.name, tc.pw, rec.Code, rec.Body.String())
		}
	}

	// Valid strong password (>=10 chars with uppercase, lowercase, and digit) MUST succeed!
	okBody, _ := json.Marshal(setupdomain.CompleteRequest{
		Database:      setupdomain.DBConfigInput{Driver: "sqlite", SQLitePath: filepath.Join(dataDir, "opshub.db")},
		AdminUsername: "admin",
		AdminPassword: "Abcdefgh12",
	})
	okReq := httptest.NewRequest(http.MethodPost, "/api/public/setup/complete", bytes.NewReader(okBody))
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set(setuphttp.SetupTokenHeader, tokMgr.Token())
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for valid 10-char strong password, got %d body=%s", okRec.Code, okRec.Body.String())
	}
}
