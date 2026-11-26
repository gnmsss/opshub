package api_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	upgradeapp "opshub/internal/modules/sysupgrade/app"
	auditdomain "opshub/internal/modules/audit/domain"
	"opshub/internal/server/api"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func TestSysUpgradeAPIPermissionsAndMaintenanceBarrier(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "opshub.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	box, err := secret.Open(tmp)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	barrier := upgradeapp.NewMaintenanceBarrier(h, nil)
	liveBin := filepath.Join(tmp, "opshub-server")
	_ = os.WriteFile(liveBin, []byte("bin"), 0o755)
	svc := upgradeapp.NewService(upgradeapp.ServiceConfig{
		DataDir:        tmp,
		BinaryPath:     liveBin,
		DBDriver:       "sqlite",
		DBDSN:          dbPath,
		DB:             st.PlatformDB(),
		CurrentVersion: "v2.1.0",
		CurrentEdition: "ce",
		Barrier:        barrier,
		Logger:         log,
	})

	a := api.New(api.Config{
		SysUpgrade:         svc,
		MaintenanceBarrier: barrier,
	}, st, h, nil, nil, box, log)
	handler := a.Handler()

	// Create owner, admin, and viewer users + sessions.
	createSession := func(username, role string) *http.Cookie {
		t.Helper()
		u, err := st.CreateUser(context.Background(), username, "hash")
		if err != nil {
			t.Fatalf("create user %s: %v", username, err)
		}
		if _, err := st.PlatformDB().ExecContext(context.Background(), `UPDATE users SET role = ? WHERE id = ?`, role, u.ID); err != nil {
			t.Fatalf("set role %s: %v", role, err)
		}
		tok, err := st.CreateSession(context.Background(), u.ID, time.Hour)
		if err != nil {
			t.Fatalf("create session %s: %v", username, err)
		}
		return &http.Cookie{Name: "opshub_session", Value: tok}
	}
	ownerCookie := createSession("alice-owner", "owner")
	adminCookie := createSession("bob-admin", "admin")
	viewerCookie := createSession("carol-viewer", "viewer")

	// UPG-01: viewer has neither system:read nor system:write -> 403 on status and start.
	for _, tc := range []struct {
		method string
		path   string
		cookie *http.Cookie
		want   int
	}{
		{http.MethodGet, "/api/system/upgrade/status", viewerCookie, http.StatusForbidden},
		{http.MethodPost, "/api/system/upgrade/start", viewerCookie, http.StatusForbidden},
		// admin has system:read (can view status) but NOT system:write (403 on start/check/preflight).
		{http.MethodGet, "/api/system/upgrade/status", adminCookie, http.StatusOK},
		{http.MethodPost, "/api/system/upgrade/start", adminCookie, http.StatusForbidden},
		{http.MethodPost, "/api/system/upgrade/preflight", adminCookie, http.StatusForbidden},
		// owner has full access.
		{http.MethodGet, "/api/system/upgrade/status", ownerCookie, http.StatusOK},
		{http.MethodGet, "/api/system/upgrade/history", ownerCookie, http.StatusOK},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.AddCookie(tc.cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s %s (%s): got %d want %d body=%s", tc.method, tc.path, tc.cookie.Value, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Engage MaintenanceBarrier: POST business APIs return 503 SYSTEM_UPGRADING while status stays 200.
	if _, err := barrier.Acquire(context.Background(), "upg-test", "v2.2.0"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = barrier.Release(context.Background(), "upg-test") }()

	postReq := httptest.NewRequest(http.MethodPost, "/api/enroll-tokens", nil)
	postReq.AddCookie(ownerCookie)
	postRec := httptest.NewRecorder()
	handler.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusServiceUnavailable || !strings.Contains(postRec.Body.String(), "SYSTEM_UPGRADING") {
		t.Fatalf("expected 503 SYSTEM_UPGRADING on write API while barrier active, got %d %s", postRec.Code, postRec.Body.String())
	}

	statusReq := httptest.NewRequest(http.MethodGet, "/api/system/upgrade/status", nil)
	statusReq.AddCookie(ownerCookie)
	statusRec := httptest.NewRecorder()
	handler.ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK || !strings.Contains(statusRec.Body.String(), `"maintenance_mode":true`) {
		t.Fatalf("expected 200 + maintenance_mode=true on upgrade status, got %d %s", statusRec.Code, statusRec.Body.String())
	}
}

type approvalRequiredGate struct{}

func (approvalRequiredGate) Evaluate(_ context.Context, _ auditdomain.ChangeProposal) (auditdomain.GateDecision, error) {
	return auditdomain.GateDecision{
		Action:            auditdomain.GateRequireApproval,
		ProposalID:        "prop-upgrade-1",
		Reason:            "control-plane upgrade requires approval",
		ApproversRequired: 2,
	}, nil
}

func TestSysUpgradeStartAndResetHaltedInvokeChangeGate(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "opshub.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, _ := secret.Open(tmp)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	svc := upgradeapp.NewService(upgradeapp.ServiceConfig{
		DataDir:        tmp,
		DBDriver:       "sqlite",
		DBDSN:          dbPath,
		CurrentVersion: "v2.1.0",
		CurrentEdition: "ee",
		Logger:         log,
	})
	a := api.New(api.Config{
		SysUpgrade: svc,
		ChangeGate: approvalRequiredGate{},
	}, st, h, nil, nil, box, log)
	handler := a.Handler()

	u, _ := st.CreateUser(context.Background(), "owner-cg", "hash")
	_, _ = st.PlatformDB().ExecContext(context.Background(), `UPDATE users SET role = 'owner' WHERE id = ?`, u.ID)
	tok, _ := st.CreateSession(context.Background(), u.ID, time.Hour)
	cookie := &http.Cookie{Name: "opshub_session", Value: tok}

	for _, path := range []string{"/api/system/upgrade/start", "/api/system/upgrade/reset-halted"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), "APPROVAL_REQUIRED") {
			t.Fatalf("POST %s expected 202 APPROVAL_REQUIRED from ChangeGate, got %d %s", path, rec.Code, rec.Body.String())
		}
	}
}
