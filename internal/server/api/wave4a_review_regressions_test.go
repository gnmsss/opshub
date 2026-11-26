package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/grpc"

	agentv1 "opshub/gen/opshub/agent/v1"
	alertingapp "opshub/internal/modules/alerting/app"
	alertingdomain "opshub/internal/modules/alerting/domain"
	alertinginfra "opshub/internal/modules/alerting/infra"
	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	identityapp "opshub/internal/modules/identity/app"
	identitydomain "opshub/internal/modules/identity/domain"
	identityinfra "opshub/internal/modules/identity/infra"
	"opshub/internal/platform/extension"
	platformsecret "opshub/internal/platform/secret"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

type spyCountingControlClient struct {
	agentv1.AgentControlServiceClient
	stream        *fakeTerminalStream
	terminalCalls *atomic.Int32
}

func (c spyCountingControlClient) Terminal(_ context.Context, _ ...grpc.CallOption) (agentv1.AgentControlService_TerminalClient, error) {
	c.terminalCalls.Add(1)
	return c.stream, nil
}

type denyOpenTerminalInterceptor struct{}

func (denyOpenTerminalInterceptor) OnOpen(_ context.Context, _ extension.TerminalSessionMeta, _ func(string)) (extension.TerminalSessionHandle, error) {
	return nil, errors.New("terminal denied by JIT policy")
}

// TestP05TerminalAuditCompletesAndRejectsBeforePTY verifies:
//  1. Normal WebSocket terminal sessions complete their audit entry with
//     http_status=101, outcome="response_recorded", finished_at>0 (never pending).
//  2. When TerminalInterceptor.OnOpen rejects, ctrl.Terminal is NEVER called
//     (zero remote PTY spawned) and audit completes with http_status=403.
func TestP05TerminalAuditCompletesAndRejectsBeforePTY(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "term_audit.db"))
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

	// Case 1: Normal terminal session completes audit with status 101 & outcome response_recorded.
	{
		var calls atomic.Int32
		fakeStream := newFakeTerminalStream(ctx)
		a := New(Config{
			AgentRouter: fakeAgentRouter{ctrl: spyCountingControlClient{stream: fakeStream, terminalCalls: &calls}},
		}, st, nil, nil, nil, box, slog.New(slog.NewTextHandler(io.Discard, nil)))
		ts := httptest.NewServer(a.Handler())
		defer ts.Close()

		wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/servers/srv-audit-1/terminal?cols=80&rows=24"
		hdr := http.Header{"Cookie": {sessionCookie + "=" + sess}}
		conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: hdr})
		if err != nil {
			t.Fatalf("websocket.Dial: %v", err)
		}
		_ = conn.Write(ctx, websocket.MessageBinary, []byte("id\n"))
		_, _, _ = conn.Read(ctx)
		_ = conn.Close(websocket.StatusNormalClosure, "bye")
		time.Sleep(100 * time.Millisecond)

		if calls.Load() != 1 {
			t.Fatalf("expected 1 ctrl.Terminal call, got %d", calls.Load())
		}
		entries, err := st.ListAuditEntries(ctx, 0, 10)
		if err != nil || len(entries) == 0 {
			t.Fatalf("ListAuditEntries: entries=%+v err=%v", entries, err)
		}
		if entries[0].Outcome != "response_recorded" || entries[0].HTTPStatus != http.StatusSwitchingProtocols || entries[0].FinishedAt == 0 {
			t.Fatalf("terminal audit stuck or wrong status: %+v", entries[0])
		}
	}

	// Case 2: Rejected TerminalInterceptor.OnOpen must NOT call ctrl.Terminal and must record 403.
	{
		var calls atomic.Int32
		fakeStream := newFakeTerminalStream(ctx)
		reg := extension.NewRegistry()
		reg.SetTerminalInterceptor(denyOpenTerminalInterceptor{})
		a := New(Config{
			Extensions:  reg,
			AgentRouter: fakeAgentRouter{ctrl: spyCountingControlClient{stream: fakeStream, terminalCalls: &calls}},
		}, st, nil, nil, nil, box, slog.New(slog.NewTextHandler(io.Discard, nil)))
		ts := httptest.NewServer(a.Handler())
		defer ts.Close()

		wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/servers/srv-audit-2/terminal?cols=80&rows=24"
		hdr := http.Header{"Cookie": {sessionCookie + "=" + sess}}
		conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: hdr})
		if err != nil {
			t.Fatalf("websocket.Dial reject case: %v", err)
		}
		_, _, _ = conn.Read(ctx)
		_ = conn.CloseNow()
		time.Sleep(100 * time.Millisecond)

		if calls.Load() != 0 {
			t.Fatalf("ctrl.Terminal MUST NOT be called when OnOpen denies, got %d calls", calls.Load())
		}
		entries, err := st.ListAuditEntries(ctx, 0, 10)
		if err != nil || len(entries) == 0 {
			t.Fatalf("ListAuditEntries: %v", err)
		}
		if entries[0].Outcome != "response_recorded" || entries[0].HTTPStatus != http.StatusForbidden || entries[0].FinishedAt == 0 {
			t.Fatalf("rejected terminal audit expected 403/response_recorded, got %+v", entries[0])
		}
	}
}

type groupRestrictAuthorizer struct {
	next        identitydomain.Authorizer
	allowedGrp  string
	seenGroupID *string
}

func (g groupRestrictAuthorizer) Authorize(ctx context.Context, actor identitydomain.Actor, perm identitydomain.Permission) error {
	if perm.HostID != "" {
		*g.seenGroupID = perm.GroupID
		if perm.GroupID != g.allowedGrp {
			return identitydomain.ErrForbidden
		}
	}
	return g.next.Authorize(ctx, actor, perm)
}

func (g groupRestrictAuthorizer) PermissionsForRole(role string) []string {
	return g.next.PermissionsForRole(role)
}

// TestP06RBACGroupOverrideBlockedAndMultiOrgIsolation verifies:
//  1. Client ?group_id= cannot override a server's DB GroupID on host-scoped routes.
//  2. Cross-org access to servers, sites, notification channels, and /api/audit-logs is blocked/isolated.
//  3. Multi-org alerting.Evaluator isolates Org A rules from Org B hosts.
func TestP06RBACGroupOverrideBlockedAndMultiOrgIsolation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "multiorg.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	box, err := secret.Open(dir)
	if err != nil {
		t.Fatalf("secret.Open: %v", err)
	}
	st.SetSecretBox(box)

	// Create org-a user & org-b user.
	uA, err := st.CreateUser(ctx, "admin_a", "hash")
	if err != nil {
		t.Fatalf("CreateUser A: %v", err)
	}
	sessA, err := st.CreateSession(ctx, uA.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession A: %v", err)
	}
	uB, err := st.CreateUser(ctx, "admin_b", "hash")
	if err != nil {
		t.Fatalf("CreateUser B: %v", err)
	}
	if _, err := st.PlatformDB().ExecContext(ctx, `UPDATE users SET org_id = 'org-b' WHERE id = ?`, uB.ID); err != nil {
		t.Fatalf("update uB org: %v", err)
	}
	sessB, err := st.CreateSession(ctx, uB.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession B: %v", err)
	}

	// Register two servers: srvProd (default org, grp-restricted) and srvOrgB (org-b).
	tok1, _, _ := st.CreateEnrollToken(ctx, uA.ID, time.Hour)
	srvProd, _, err := st.RegisterServer(ctx, tok1, store.HostInfo{Hostname: "prod-a"})
	if err != nil {
		t.Fatalf("RegisterServer 1: %v", err)
	}
	grpRestricted, err := st.CreateServerGroup(ctx, &store.ServerGroup{OrgID: "default", Name: "restricted"})
	if err != nil {
		t.Fatalf("CreateServerGroup restricted: %v", err)
	}
	grpAllowed, err := st.CreateServerGroup(ctx, &store.ServerGroup{OrgID: "default", Name: "allowed"})
	if err != nil {
		t.Fatalf("CreateServerGroup allowed: %v", err)
	}
	if err := st.UpdateServerMetadata(ctx, srvProd.ID, store.ServerMetadataPatch{GroupID: &grpRestricted.ID}); err != nil {
		t.Fatalf("UpdateServerMetadata: %v", err)
	}

	tok2, _, _ := st.CreateEnrollToken(ctx, uB.ID, time.Hour)
	srvOrgB, _, err := st.RegisterServer(ctx, tok2, store.HostInfo{Hostname: "prod-b"})
	if err != nil {
		t.Fatalf("RegisterServer 2: %v", err)
	}
	if _, err := st.PlatformDB().ExecContext(ctx, `UPDATE servers SET org_id = 'org-b' WHERE id = ?`, srvOrgB.ID); err != nil {
		t.Fatalf("set srvOrgB org_id: %v", err)
	}

	// Save site on org-b server -> verify site_domains inherits org-b (NOT hardcoded 'default')!
	siteB := &store.Site{ServerID: srvOrgB.ID, Name: "b-site", Domains: []string{"b.example.com"}, Type: "static"}
	if err := st.SaveSite(ctx, siteB); err != nil {
		t.Fatalf("SaveSite B: %v", err)
	}
	doms, err := st.ListSiteDomains(ctx, srvOrgB.ID)
	if err != nil || len(doms) != 1 || doms[0].OrgID != "org-b" {
		t.Fatalf("expected site_domains org_id=org-b, got %+v err=%v", doms, err)
	}

	// Create notification channel in org-b.
	chB, err := st.CreateNotificationChannel(ctx, uB.ID, sessB, store.NotificationChannel{
		ID:              "abcdef0123456789",
		OrgID:           "org-b",
		Name:            "OrgB Chan",
		Provider:        "wecom",
		SchemaVersion:   1,
		EncryptedConfig: "enc-b",
	})
	if err != nil {
		t.Fatalf("CreateNotificationChannel org-b: %v", err)
	}

	// Record audit entries in both default and org-b.
	aidA, _ := st.StartAuditEntry(store.WithAuditMeta(ctx, store.AuditMeta{OrgID: "default"}), uA, "POST /api/test-a", "a")
	_ = st.CompleteAuditEntry(ctx, aidA, 200, "response_recorded")
	aidB, _ := st.StartAuditEntry(store.WithAuditMeta(ctx, store.AuditMeta{OrgID: "org-b"}), uB, "POST /api/test-b", "b")
	_ = st.CompleteAuditEntry(ctx, aidB, 200, "response_recorded")

	// Install groupRestrictAuthorizer that only allows grpAllowed.
	var seenGroup string
	reg := extension.NewRegistry()
	reg.AddAuthorizerDecorator(func(next identitydomain.Authorizer) identitydomain.Authorizer {
		return groupRestrictAuthorizer{next: next, allowedGrp: grpAllowed.ID, seenGroupID: &seenGroup}
	})
	a := New(Config{Extensions: reg}, st, nil, nil, nil, box, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h := a.Handler()

	// 1. Forged ?group_id=<grpAllowed> MUST NOT bypass srvProd's real grpRestricted!
	reqBypass := httptest.NewRequest(http.MethodGet, "/api/servers/"+srvProd.ID+"/docker/info?group_id="+grpAllowed.ID, nil)
	reqBypass.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessA})
	recBypass := httptest.NewRecorder()
	h.ServeHTTP(recBypass, reqBypass)
	if recBypass.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on forged ?group_id= bypass, got %d body=%s", recBypass.Code, recBypass.Body.String())
	}
	if seenGroup != grpRestricted.ID {
		t.Fatalf("authorizer saw group=%q want authoritative %q", seenGroup, grpRestricted.ID)
	}

	// 2. Cross-org host access: default-org adminA requesting org-b server MUST get 403!
	reqCrossHost := httptest.NewRequest(http.MethodGet, "/api/servers/"+srvOrgB.ID+"/docker/info", nil)
	reqCrossHost.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessA})
	recCrossHost := httptest.NewRecorder()
	h.ServeHTTP(recCrossHost, reqCrossHost)
	if recCrossHost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-org host access, got %d", recCrossHost.Code)
	}

	// 3. Cross-org notification channel test: default-org adminA testing org-b channel MUST get 403!
	reqCrossCh := httptest.NewRequest(http.MethodPost, "/api/notifications/channels/"+chB.ID+"/test", nil)
	reqCrossCh.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessA})
	recCrossCh := httptest.NewRecorder()
	h.ServeHTTP(recCrossCh, reqCrossCh)
	if recCrossCh.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-org notification channel test, got %d body=%s", recCrossCh.Code, recCrossCh.Body.String())
	}

	// 4. GET /api/audit-logs MUST ONLY return entries for caller's org!
	reqAuditA := httptest.NewRequest(http.MethodGet, "/api/audit-logs", nil)
	reqAuditA.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessA})
	recAuditA := httptest.NewRecorder()
	h.ServeHTTP(recAuditA, reqAuditA)
	if recAuditA.Code != http.StatusOK {
		t.Fatalf("GET /api/audit-logs status=%d", recAuditA.Code)
	}
	var pageA auditPage
	_ = json.Unmarshal(recAuditA.Body.Bytes(), &pageA)
	for _, entry := range pageA.Entries {
		if entry.OrgID == "org-b" {
			t.Fatalf("cross-org audit leak: org-b entry returned to default org: %+v", entry)
		}
	}

	// 5. Multi-org alerting.Evaluator MUST isolate Org A rules from Org B hosts!
	alertRepo := alertinginfra.NewRepository(st.PlatformDB())
	nowUnix := time.Now().UTC().Unix()
	if _, err := alertRepo.CreateRule(ctx, &alertingdomain.AlertRule{
		ID:         "rule_org_a",
		OrgID:      "default",
		Name:       "Org A High CPU",
		MetricType: alertingdomain.MetricCPU,
		Operator:   "gt",
		Threshold:  80,
		Severity:   alertingdomain.SeverityWarning,
		Enabled:    true,
		CreatedAt:  nowUnix,
		UpdatedAt:  nowUnix,
	}); err != nil {
		t.Fatalf("CreateRule org A: %v", err)
	}
	if _, err := alertRepo.CreateRule(ctx, &alertingdomain.AlertRule{
		ID:         "rule_org_b",
		OrgID:      "org-b",
		Name:       "Org B High CPU",
		MetricType: alertingdomain.MetricCPU,
		Operator:   "gt",
		Threshold:  80,
		Severity:   alertingdomain.SeverityWarning,
		Enabled:    true,
		CreatedAt:  nowUnix,
		UpdatedAt:  nowUnix,
	}); err != nil {
		t.Fatalf("CreateRule org B: %v", err)
	}
	// Insert high CPU metric ONLY on org-b server.
	if err := st.InsertMetric(ctx, srvOrgB.ID, store.MetricPoint{
		TS: nowUnix, CPU: 95.0, CPUStatus: "valid",
	}); err != nil {
		t.Fatalf("InsertMetric srvOrgB: %v", err)
	}
	ds := alertinginfra.NewStoreHubDataSource(st, nil)
	eval := alertingapp.NewEvaluator(alertRepo, alertRepo, ds, nil, nil)
	if err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatalf("EvaluateOnce: %v", err)
	}
	evA, _ := alertRepo.ListEvents(ctx, alertingdomain.EventFilter{OrgID: "default"})
	evB, _ := alertRepo.ListEvents(ctx, alertingdomain.EventFilter{OrgID: "org-b"})
	if len(evA) != 0 {
		t.Fatalf("default org MUST NOT fire alerts on org-b hosts, got %+v", evA)
	}
	if len(evB) != 1 || evB[0].ServerID != srvOrgB.ID {
		t.Fatalf("org-b MUST fire alert on its own host, got %+v", evB)
	}
}

type fakeSSOAuthProvider struct{}

func (fakeSSOAuthProvider) ListPublicProviders(_ context.Context, _ string) ([]extension.AuthProviderInfo, error) {
	return []extension.AuthProviderInfo{
		{ID: "okta-1", Name: "Okta Enterprise", Protocol: "oidc", LoginURL: "/api/ee/sso/okta-1/login"},
	}, nil
}

type fakeHideBadgeWhiteLabel struct{}

func (fakeHideBadgeWhiteLabel) GetWhiteLabel(_ context.Context) (*extension.WhiteLabelConfig, error) {
	return &extension.WhiteLabelConfig{
		BrandName: "PrivateOps",
		HideBadge: true,
	}, nil
}

// TestP1EntitlementHideBadgeAuthProvidersAndMultiOrgSeatQuota verifies P1-1 & P1-2.
func TestP1EntitlementHideBadgeAuthProvidersAndMultiOrgSeatQuota(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "ent_p1.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	box, err := secret.Open(dir)
	if err != nil {
		t.Fatalf("secret.Open: %v", err)
	}
	st.SetSecretBox(box)

	owner, _ := st.CreateUser(ctx, "owner_a", "hash")
	if _, err := st.PlatformDB().ExecContext(ctx, `UPDATE users SET org_id = 'org-alpha' WHERE id = ?`, owner.ID); err != nil {
		t.Fatalf("set owner org_id: %v", err)
	}
	sess, _ := st.CreateSession(ctx, owner.ID, time.Hour)

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	entAdapter := entitlementinfra.NewStoreAdapter(st)
	reg := extension.NewRegistry()
	reg.SetWhiteLabelProvider(fakeHideBadgeWhiteLabel{})
	reg.AddAuthProvider(fakeSSOAuthProvider{})

	entSvc := entitlementapp.NewService(
		entitlementapp.Config{Version: "2.0.0", Extensions: reg},
		entitlementdomain.NewEd25519LicenseVerifier(pub),
		entAdapter,
		entAdapter,
	)

	// 1. Instance-wide admin_seats quota MUST block creating a 2nd admin seat in ANOTHER org under CE (limit=1)!
	idRepo := identityinfra.NewRepository(st.PlatformDB())
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	pBox, _ := platformsecret.New(rawKey)
	idSvc := identityapp.NewService(identityapp.Config{
		Authorizer: identitydomain.NewCEAuthorizer(),
		QuotaGuard: entSvc,
		SecretBox:  pBox,
	}, idRepo, idRepo, idRepo, idRepo)

	_, err = idSvc.CreateUser(ctx, identitydomain.Actor{UserID: owner.ID, OrgID: "org-beta", Role: identitydomain.RoleOwner}, identitydomain.CreateUserInput{
		OrgID:    "org-beta",
		Username: "bypass_admin",
		Password: "StrongPassword!2026",
		Role:     identitydomain.RoleAdmin,
		Status:   identitydomain.StatusActive,
	})
	if !errors.Is(err, entitlementdomain.ErrQuotaExceeded) {
		t.Fatalf("expected instance-wide ErrQuotaExceeded creating 2nd admin seat in org-beta, got %v", err)
	}

	// 2. Install License v2 with max_orgs + cluster_nodes + white_label + sso.
	now := time.Now().UTC()
	tok, err := entitlementdomain.SignLicense(entitlementdomain.LicensePayload{
		Version:      2,
		Edition:      entitlementdomain.EditionEE,
		LicensedTo:   "P1 Verify Corp",
		MaxHosts:     100,
		MaxSeats:     25,
		MaxOrgs:      entitlementdomain.IntPtr(10),
		ClusterNodes: entitlementdomain.IntPtr(5),
		Features:     []string{"white_label", "sso"},
		IssuedAt:     now.Add(-time.Hour).Format(time.RFC3339),
		ExpiresAt:    now.Add(24 * time.Hour).Format(time.RFC3339),
	}, priv)
	if err != nil {
		t.Fatalf("SignLicense v2: %v", err)
	}
	if _, err := entSvc.InstallLicense(ctx, tok, entitlementdomain.ActorSnapshot{OrgID: "org-alpha", Role: "owner", Permissions: []string{"*"}}); err != nil {
		t.Fatalf("InstallLicense: %v", err)
	}

	a := New(Config{Entitlement: entSvc, Extensions: reg}, st, nil, nil, nil, box, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h := a.Handler()

	// Bootstrap must expose HideBadge=true and ExternalAuthProviders from AuthProvider slot!
	recBoot := httptest.NewRecorder()
	h.ServeHTTP(recBoot, httptest.NewRequest(http.MethodGet, "/api/public/bootstrap", nil))
	var boot entitlementdomain.PublicBootstrap
	_ = json.Unmarshal(recBoot.Body.Bytes(), &boot)
	if !boot.HideBadge || len(boot.ExternalAuthProviders) != 1 || boot.ExternalAuthProviders[0].ID != "okta-1" {
		t.Fatalf("expected HideBadge=true & Okta provider in bootstrap, got %+v", boot)
	}

	// Capabilities must reflect caller's actor.OrgID ("org-alpha"), HideBadge=true, and v2 max_orgs/cluster_nodes!
	reqCap := httptest.NewRequest(http.MethodGet, "/api/system/capabilities", nil)
	reqCap.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	recCap := httptest.NewRecorder()
	h.ServeHTTP(recCap, reqCap)
	var snap entitlementdomain.CapabilitiesSnapshot
	_ = json.Unmarshal(recCap.Body.Bytes(), &snap)
	if snap.OrgID != "org-alpha" {
		t.Fatalf("Capabilities.OrgID=%q want org-alpha", snap.OrgID)
	}
	if !snap.UI.HideBadge {
		t.Fatalf("Capabilities.UI.HideBadge=false want true")
	}
	if snap.License.MaxOrgs == nil || *snap.License.MaxOrgs != 10 || snap.License.ClusterNodes == nil || *snap.License.ClusterNodes != 5 {
		t.Fatalf("License v2 quotas not surfaced: %+v", snap.License)
	}
}
