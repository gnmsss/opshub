package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/csv"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	auditdomain "opshub/internal/modules/audit/domain"
	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	identitydomain "opshub/internal/modules/identity/domain"
	identityhttp "opshub/internal/modules/identity/http"
	"opshub/internal/platform/httpkit"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

type wave1Fixture struct {
	api     *API
	handler http.Handler
	store   *store.Store
	owner   *store.User
	sess    string
	priv    ed25519.PrivateKey
}

func newWave1Fixture(t *testing.T, gate auditdomain.ChangeGate) *wave1Fixture {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "wave1a.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	pwHash, err := bcrypt.GenerateFromPassword([]byte("OwnerPass123!"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := st.CreateUser(context.Background(), "owner", string(pwHash))
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	sess, err := st.CreateSession(context.Background(), owner.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	adapter := entitlementinfra.NewStoreAdapter(st)
	entSvc := entitlementapp.NewService(
		entitlementapp.Config{Version: "1.0.0-wave1a"},
		entitlementdomain.NewEd25519LicenseVerifier(pub),
		adapter,
		adapter,
	)
	box, err := secret.New(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	h.SetQuotaGuard(entSvc)
	a := New(Config{
		Entitlement: entSvc,
		ChangeGate:  gate,
	}, st, h, nil, nil, box, log)

	return &wave1Fixture{
		api:     a,
		handler: a.Handler(),
		store:   st,
		owner:   owner,
		sess:    sess,
		priv:    priv,
	}
}

func (f *wave1Fixture) doReq(method, path, cookie, body, remoteAddr string, extraHeaders map[string]string, extraCookies ...*http.Cookie) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://opshub.local"+path, rdr)
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	}
	for _, c := range extraCookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func (f *wave1Fixture) signEELicense(t *testing.T, maxSeats int) string {
	t.Helper()
	now := time.Now().UTC()
	tok, err := entitlementdomain.SignLicense(entitlementdomain.LicensePayload{
		Version:    1,
		LicensedTo: "Wave1A EE Test",
		Edition:    entitlementdomain.EditionEE,
		MaxHosts:   entitlementdomain.Unlimited,
		MaxSeats:   maxSeats,
		Features:   []string{"*"},
		IssuedAt:   now.Add(-time.Hour).Format(time.RFC3339),
		ExpiresAt:  now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		GraceDays:  entitlementdomain.IntPtr(14),
	}, f.priv)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestWave1MultiUserQuotaGuardAndRBAC(t *testing.T) {
	f := newWave1Fixture(t, nil)

	// 1. CE 1-seat limit already occupied by owner -> creating operator/admin returns 403 QUOTA_EXCEEDED.
	rec := f.doReq(http.MethodPost, "/api/users", f.sess, `{"username":"ops1","password":"Password123!","role":"operator"}`, "127.0.0.1:1234", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("CE second admin seat expected 403, got %d body=%s", rec.Code, rec.Body.String())
	}
	var qEnv httpkit.ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &qEnv); err != nil ||
		qEnv.Error.Code != httpkit.CodeQuotaExceeded ||
		qEnv.Error.Resource != "admin_seats" ||
		qEnv.Error.Used == nil || *qEnv.Error.Used != 1 ||
		qEnv.Error.Limit == nil || *qEnv.Error.Limit != 1 ||
		!qEnv.Error.UpgradeRequired ||
		qEnv.Error.RequestID == "" {
		t.Fatalf("unexpected QUOTA_EXCEEDED envelope: %+v", qEnv)
	}

	// 2. Creating a viewer does NOT consume an admin seat -> succeeds under CE!
	recViewer := f.doReq(http.MethodPost, "/api/users", f.sess, `{"username":"viewer1","password":"Password123!","role":"viewer"}`, "127.0.0.1:1234", nil)
	if recViewer.Code != http.StatusCreated {
		t.Fatalf("create viewer expected 201, got %d body=%s", recViewer.Code, recViewer.Body.String())
	}
	var viewer identitydomain.User
	if err := json.Unmarshal(recViewer.Body.Bytes(), &viewer); err != nil || viewer.Role != "viewer" || viewer.IsAdminSeat {
		t.Fatalf("unexpected viewer payload: %s", recViewer.Body.String())
	}

	// 3. Viewer logs in and queries /api/system/capabilities -> real actor.role="viewer" & read-only perms.
	loginViewer := f.doReq(http.MethodPost, "/api/auth/login", "", `{"username":"viewer1","password":"Password123!"}`, "127.0.0.1:1234", nil)
	if loginViewer.Code != http.StatusOK {
		t.Fatalf("viewer login status=%d body=%s", loginViewer.Code, loginViewer.Body.String())
	}
	var viewerCookie string
	for _, c := range loginViewer.Result().Cookies() {
		if c.Name == sessionCookie {
			viewerCookie = c.Value
		}
	}
	capViewer := f.doReq(http.MethodGet, "/api/system/capabilities", viewerCookie, "", "127.0.0.1:1234", nil)
	if capViewer.Code != http.StatusOK {
		t.Fatalf("viewer capabilities status=%d body=%s", capViewer.Code, capViewer.Body.String())
	}
	var capSnap entitlementdomain.CapabilitiesSnapshot
	if err := json.Unmarshal(capViewer.Body.Bytes(), &capSnap); err != nil {
		t.Fatal(err)
	}
	if capSnap.Actor.Role != "viewer" {
		t.Fatalf("expected actor.role=viewer, got %q", capSnap.Actor.Role)
	}
	for _, p := range capSnap.Actor.Permissions {
		if p == "*" {
			t.Fatalf("viewer must never receive wildcard permission: %v", capSnap.Actor.Permissions)
		}
	}

	// Viewer cannot manage users or install license (403 FORBIDDEN).
	if r := f.doReq(http.MethodGet, "/api/users", viewerCookie, "", "127.0.0.1:1234", nil); r.Code != http.StatusForbidden {
		t.Fatalf("viewer GET /api/users expected 403, got %d", r.Code)
	}
	if r := f.doReq(http.MethodPost, "/api/system/license", viewerCookie, `{"license":"x"}`, "127.0.0.1:1234", nil); r.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /api/system/license expected 403, got %d", r.Code)
	}

	// 4. Promoting viewer -> operator under CE MUST be blocked with 403 QUOTA_EXCEEDED (admin_seats).
	promo := f.doReq(http.MethodPatch, "/api/users/"+strconv.FormatInt(viewer.ID, 10), f.sess, `{"role":"operator"}`, "127.0.0.1:1234", nil)
	if promo.Code != http.StatusForbidden {
		t.Fatalf("CE role promotion expected 403, got %d body=%s", promo.Code, promo.Body.String())
	}
	var promoEnv httpkit.ErrorEnvelope
	if err := json.Unmarshal(promo.Body.Bytes(), &promoEnv); err != nil || promoEnv.Error.Code != httpkit.CodeQuotaExceeded || promoEnv.Error.Resource != "admin_seats" {
		t.Fatalf("unexpected promotion quota envelope: %s", promo.Body.String())
	}

	// 5. Install EE license with max_seats=2 -> concurrent race of 4 creates allows strictly 1!
	licBody, _ := json.Marshal(map[string]string{"license": f.signEELicense(t, 2)})
	if r := f.doReq(http.MethodPost, "/api/system/license", f.sess, string(licBody), "127.0.0.1:1234", nil); r.Code != http.StatusOK {
		t.Fatalf("install EE license failed: %d %s", r.Code, r.Body.String())
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	createdCount := 0
	quotaBlocked := 0
	var createdAdminID int64
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			body := `{"username":"admin` + strconv.Itoa(idx) + `","password":"Password123!","role":"admin"}`
			res := f.doReq(http.MethodPost, "/api/users", f.sess, body, "127.0.0.1:1234", nil)
			mu.Lock()
			defer mu.Unlock()
			switch res.Code {
			case http.StatusCreated:
				createdCount++
				var u identitydomain.User
				_ = json.Unmarshal(res.Body.Bytes(), &u)
				createdAdminID = u.ID
			case http.StatusForbidden:
				quotaBlocked++
			default:
				t.Errorf("unexpected status %d: %s", res.Code, res.Body.String())
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if createdCount != 1 || quotaBlocked != 3 {
		t.Fatalf("concurrent seat race: created=%d quotaBlocked=%d (want 1 and 3)", createdCount, quotaBlocked)
	}

	// 6. Downgrade back to CE -> now over-quota (2 active admin seats > CE limit 1).
	if r := f.doReq(http.MethodDelete, "/api/system/license", f.sess, "", "127.0.0.1:1234", nil); r.Code != http.StatusOK {
		t.Fatalf("delete license failed: %d", r.Code)
	}
	// Existing operations & disabling excess seat MUST succeed!
	if r := f.doReq(http.MethodPatch, "/api/users/"+strconv.FormatInt(createdAdminID, 10), f.sess, `{"status":"disabled"}`, "127.0.0.1:1234", nil); r.Code != http.StatusOK {
		t.Fatalf("disabling excess admin seat must not be blocked: %d %s", r.Code, r.Body.String())
	}
	// Re-enabling disabled admin seat while already at CE 1/1 limit MUST be blocked with 403 QUOTA_EXCEEDED!
	if r := f.doReq(http.MethodPatch, "/api/users/"+strconv.FormatInt(createdAdminID, 10), f.sess, `{"status":"active"}`, "127.0.0.1:1234", nil); r.Code != http.StatusForbidden {
		t.Fatalf("re-enabling disabled admin seat over CE limit expected 403, got %d %s", r.Code, r.Body.String())
	}
	// Deleting excess admin seat MUST succeed!
	if r := f.doReq(http.MethodDelete, "/api/users/"+strconv.FormatInt(createdAdminID, 10), f.sess, "", "127.0.0.1:1234", nil); r.Code != http.StatusOK {
		t.Fatalf("deleting excess seat expected 200, got %d %s", r.Code, r.Body.String())
	}
	// Listing users works cleanly.
	listRec := f.doReq(http.MethodGet, "/api/users", f.sess, "", "127.0.0.1:1234", nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list users status=%d", listRec.Code)
	}
}

func TestWave1TOTP2FARecoveryCodesAndLoginContract(t *testing.T) {
	f := newWave1Fixture(t, nil)

	// 1. Setup MFA -> returns secret + otpauth:// URI and stores encrypted secret_enc.
	setupRec := f.doReq(http.MethodPost, "/api/auth/mfa/setup", f.sess, `{}`, "127.0.0.1:1234", nil)
	if setupRec.Code != http.StatusOK {
		t.Fatalf("mfa setup status=%d body=%s", setupRec.Code, setupRec.Body.String())
	}
	var setup identitydomain.MFASetup
	if err := json.Unmarshal(setupRec.Body.Bytes(), &setup); err != nil || setup.Secret == "" || !strings.HasPrefix(setup.OTPAuthURI, "otpauth://totp/") {
		t.Fatalf("unexpected mfa setup response: %s", setupRec.Body.String())
	}

	// Verify DB holds enc:v2: AEAD ciphertext, never plaintext secret.
	var storedEnc string
	if err := f.store.DB().QueryRow(`SELECT secret_enc FROM user_mfa_secrets WHERE user_id = ?`, f.owner.ID).Scan(&storedEnc); err != nil {
		t.Fatalf("query user_mfa_secrets: %v", err)
	}
	if !strings.HasPrefix(storedEnc, "enc:v2:") || strings.Contains(storedEnc, setup.Secret) {
		t.Fatalf("secret_enc must be AEAD-encrypted v2 envelope, got %q", storedEnc)
	}

	// 2. Verify with wrong code -> 401 INVALID_MFA_CODE.
	badVerify := f.doReq(http.MethodPost, "/api/auth/mfa/verify", f.sess, `{"code":"000000"}`, "127.0.0.1:1234", nil)
	if badVerify.Code != http.StatusUnauthorized {
		t.Fatalf("bad mfa verify expected 401, got %d body=%s", badVerify.Code, badVerify.Body.String())
	}

	// 3. Verify with valid TOTP code -> enables 2FA & returns 8 one-time recovery codes.
	now := time.Now().UTC()
	code0, err := identitydomain.GenerateTOTPCode(setup.Secret, now.Add(-30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	verRec := f.doReq(http.MethodPost, "/api/auth/mfa/verify", f.sess, `{"code":"`+code0+`"}`, "127.0.0.1:1234", nil)
	if verRec.Code != http.StatusOK {
		t.Fatalf("mfa verify status=%d body=%s", verRec.Code, verRec.Body.String())
	}
	var verRes identitydomain.MFAVerifyResult
	if err := json.Unmarshal(verRec.Body.Bytes(), &verRes); err != nil || !verRes.Enabled || len(verRes.RecoveryCodes) != 8 {
		t.Fatalf("unexpected mfa verify response: %s", verRec.Body.String())
	}

	// 4. Login without totp_code -> 401 with unified code MFA_REQUIRED.
	noMFALogin := f.doReq(http.MethodPost, "/api/auth/login", "", `{"username":"owner","password":"OwnerPass123!"}`, "10.0.0.10:5000", nil)
	if noMFALogin.Code != http.StatusUnauthorized {
		t.Fatalf("login without totp expected 401, got %d body=%s", noMFALogin.Code, noMFALogin.Body.String())
	}
	var mfaReqEnv httpkit.ErrorEnvelope
	if err := json.Unmarshal(noMFALogin.Body.Bytes(), &mfaReqEnv); err != nil || mfaReqEnv.Error.Code != httpkit.CodeMFARequired {
		t.Fatalf("expected MFA_REQUIRED envelope, got %s", noMFALogin.Body.String())
	}

	// 5. Login with wrong totp_code -> 401 with code INVALID_MFA_CODE.
	badMFALogin := f.doReq(http.MethodPost, "/api/auth/login", "", `{"username":"owner","password":"OwnerPass123!","totp_code":"111111"}`, "10.0.0.11:5000", nil)
	if badMFALogin.Code != http.StatusUnauthorized {
		t.Fatalf("login bad totp expected 401, got %d", badMFALogin.Code)
	}
	var badMFAEnv httpkit.ErrorEnvelope
	if err := json.Unmarshal(badMFALogin.Body.Bytes(), &badMFAEnv); err != nil || badMFAEnv.Error.Code != httpkit.CodeInvalidMFACode {
		t.Fatalf("expected INVALID_MFA_CODE envelope, got %s", badMFALogin.Body.String())
	}

	// 6. Login with valid current TOTP code -> 200 OK; replaying the exact same code fails!
	codeNow, err := identitydomain.GenerateTOTPCode(setup.Secret, now)
	if err != nil {
		t.Fatal(err)
	}
	okLogin := f.doReq(http.MethodPost, "/api/auth/login", "", `{"username":"owner","password":"OwnerPass123!","totp_code":"`+codeNow+`"}`, "10.0.0.12:5000", nil)
	if okLogin.Code != http.StatusOK {
		t.Fatalf("login with valid TOTP expected 200, got %d body=%s", okLogin.Code, okLogin.Body.String())
	}
	replayLogin := f.doReq(http.MethodPost, "/api/auth/login", "", `{"username":"owner","password":"OwnerPass123!","totp_code":"`+codeNow+`"}`, "10.0.0.13:5000", nil)
	if replayLogin.Code != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP login expected 401, got %d body=%s", replayLogin.Code, replayLogin.Body.String())
	}

	// 7. Login with a one-time recovery code succeeds once and fails on reuse!
	recCode := verRes.RecoveryCodes[0]
	recLogin := f.doReq(http.MethodPost, "/api/auth/login", "", `{"username":"owner","password":"OwnerPass123!","totp_code":"`+recCode+`"}`, "10.0.0.14:5000", nil)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("login with recovery code expected 200, got %d body=%s", recLogin.Code, recLogin.Body.String())
	}
	recReplay := f.doReq(http.MethodPost, "/api/auth/login", "", `{"username":"owner","password":"OwnerPass123!","totp_code":"`+recCode+`"}`, "10.0.0.15:5000", nil)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("reused recovery code expected 401, got %d body=%s", recReplay.Code, recReplay.Body.String())
	}

	// 8. Disable MFA requires password + valid TOTP/recovery code.
	if r := f.doReq(http.MethodPost, "/api/auth/mfa/disable", f.sess, `{"password":"wrong","code":"`+verRes.RecoveryCodes[1]+`"}`, "127.0.0.1:1234", nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("disable MFA wrong password expected 401, got %d", r.Code)
	}
	if r := f.doReq(http.MethodPost, "/api/auth/mfa/disable", f.sess, `{"password":"OwnerPass123!","code":"`+verRes.RecoveryCodes[1]+`"}`, "127.0.0.1:1234", nil); r.Code != http.StatusOK {
		t.Fatalf("disable MFA expected 200, got %d body=%s", r.Code, r.Body.String())
	}
	// Login without totp_code succeeds again after MFA disabled.
	plainLogin := f.doReq(http.MethodPost, "/api/auth/login", "", `{"username":"owner","password":"OwnerPass123!"}`, "10.0.0.16:5000", nil)
	if plainLogin.Code != http.StatusOK {
		t.Fatalf("login after disabling MFA expected 200, got %d body=%s", plainLogin.Code, plainLogin.Body.String())
	}
}

func TestWave1PanelSecurityIPAllowlistEntryPathAndSessions(t *testing.T) {
	f := newWave1Fixture(t, nil)

	// 1. IP Allowlist anti-self-lockout guard returns 422 VALIDATION_ERROR.
	selfLock := f.doReq(http.MethodPut, "/api/system/security", f.sess, `{"ip_allowlist":["203.0.113.0/24"]}`, "198.51.100.10:4321", nil)
	if selfLock.Code != http.StatusUnprocessableEntity {
		t.Fatalf("anti-self-lockout expected 422, got %d body=%s", selfLock.Code, selfLock.Body.String())
	}
	var valEnv httpkit.ErrorEnvelope
	if err := json.Unmarshal(selfLock.Body.Bytes(), &valEnv); err != nil || valEnv.Error.Code != httpkit.CodeValidationError {
		t.Fatalf("expected VALIDATION_ERROR envelope, got %s", selfLock.Body.String())
	}

	// 2. Save valid IP allowlist matching caller + custom security entry path.
	saveSec := f.doReq(http.MethodPut, "/api/system/security", f.sess, `{"ip_allowlist":["198.51.100.0/24"],"entry_path":"/ops-8f3k"}`, "198.51.100.10:4321", nil)
	if saveSec.Code != http.StatusOK {
		t.Fatalf("save security settings expected 200, got %d body=%s", saveSec.Code, saveSec.Body.String())
	}

	// Non-allowlisted IP is blocked on /api/* with 403 FORBIDDEN + echoed X-Request-Id.
	blocked := f.doReq(http.MethodGet, "/api/auth/me", f.sess, "", "203.0.113.55:9999", map[string]string{httpkit.RequestIDHeader: "req-ip-check.1"})
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("non-allowlisted IP expected 403, got %d body=%s", blocked.Code, blocked.Body.String())
	}
	if blocked.Header().Get(httpkit.RequestIDHeader) != "req-ip-check.1" {
		t.Fatalf("expected echoed X-Request-Id, got %q", blocked.Header().Get(httpkit.RequestIDHeader))
	}

	// Agent install script stays reachable.
	if inst := f.doReq(http.MethodGet, "/install.sh", "", "", "203.0.113.55:9999", nil); inst.Code != http.StatusOK {
		t.Fatalf("/install.sh expected 200, got %d", inst.Code)
	}

	// 3. Custom Security Entry Path enforcement:
	// Unauthenticated visits to / or /login or /api/auth/login without entry cookie -> 404.
	if r := f.doReq(http.MethodGet, "/", "", "", "198.51.100.10:4321", nil); r.Code != http.StatusNotFound {
		t.Fatalf("unauth GET / with entry_path expected 404, got %d", r.Code)
	}
	if r := f.doReq(http.MethodGet, "/login", "", "", "198.51.100.10:4321", nil); r.Code != http.StatusNotFound {
		t.Fatalf("unauth GET /login with entry_path expected 404, got %d", r.Code)
	}
	if r := f.doReq(http.MethodPost, "/api/auth/login", "", `{"username":"owner","password":"OwnerPass123!"}`, "198.51.100.10:4321", nil); r.Code != http.StatusNotFound {
		t.Fatalf("unauth POST /api/auth/login without entry cookie expected 404, got %d", r.Code)
	}

	// Visiting valid /ops-8f3k sets entry cookie and redirects to /login.
	entryRec := f.doReq(http.MethodGet, "/ops-8f3k", "", "", "198.51.100.10:4321", nil)
	if entryRec.Code != http.StatusFound || entryRec.Header().Get("Location") != "/login" {
		t.Fatalf("GET /ops-8f3k expected 302 -> /login, got %d loc=%q", entryRec.Code, entryRec.Header().Get("Location"))
	}
	var entryCookie *http.Cookie
	for _, c := range entryRec.Result().Cookies() {
		if c.Name == identityhttp.EntryPathCookieName {
			entryCookie = c
		}
	}
	if entryCookie == nil || entryCookie.Value == "" {
		t.Fatal("expected opshub_entry cookie from valid entry path")
	}

	// With entry cookie, login succeeds and records IP + User-Agent on session!
	login1 := f.doReq(http.MethodPost, "/api/auth/login", "", `{"username":"owner","password":"OwnerPass123!"}`, "198.51.100.20:5000", map[string]string{"User-Agent": "OpsHubTestBrowser/1.0"}, entryCookie)
	if login1.Code != http.StatusOK {
		t.Fatalf("login with entry cookie expected 200, got %d body=%s", login1.Code, login1.Body.String())
	}
	var sess1 string
	for _, c := range login1.Result().Cookies() {
		if c.Name == sessionCookie {
			sess1 = c.Value
		}
	}

	login2 := f.doReq(http.MethodPost, "/api/auth/login", "", `{"username":"owner","password":"OwnerPass123!"}`, "198.51.100.21:5001", map[string]string{"User-Agent": "OpsHubCLI/2.0"}, entryCookie)
	if login2.Code != http.StatusOK {
		t.Fatalf("second login expected 200, got %d", login2.Code)
	}
	var sess2 string
	for _, c := range login2.Result().Cookies() {
		if c.Name == sessionCookie {
			sess2 = c.Value
		}
	}

	// 4. Online sessions listing and single-session revocation.
	sessList := f.doReq(http.MethodGet, "/api/auth/sessions", sess1, "", "198.51.100.20:5000", nil)
	if sessList.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/sessions status=%d body=%s", sessList.Code, sessList.Body.String())
	}
	if strings.Contains(sessList.Body.String(), sess1) || strings.Contains(sessList.Body.String(), store.HashToken(sess1)) {
		t.Fatal("sessions endpoint must never leak session token or token_hash")
	}
	var sessPayload struct {
		Sessions []identitydomain.Session `json:"sessions"`
	}
	if err := json.Unmarshal(sessList.Body.Bytes(), &sessPayload); err != nil {
		t.Fatal(err)
	}
	if len(sessPayload.Sessions) < 2 {
		t.Fatalf("expected at least 2 active sessions, got %d", len(sessPayload.Sessions))
	}
	var otherID string
	foundCurrent := false
	for _, s := range sessPayload.Sessions {
		if s.IsCurrent {
			foundCurrent = true
			if s.ClientIP != "198.51.100.20" || s.UserAgent != "OpsHubTestBrowser/1.0" {
				t.Fatalf("unexpected current session metadata: %+v", s)
			}
		} else if s.UserAgent == "OpsHubCLI/2.0" {
			otherID = s.ID
		}
	}
	if !foundCurrent || otherID == "" {
		t.Fatalf("missing current/other sessions: %+v", sessPayload.Sessions)
	}

	// Revoke sess2 by ID -> sess2 immediately rejected (404 without entry cookie due to entry_path, 401 with entry cookie), sess1 still valid.
	rev := f.doReq(http.MethodDelete, "/api/auth/sessions/"+otherID, sess1, "", "198.51.100.20:5000", nil)
	if rev.Code != http.StatusOK {
		t.Fatalf("DELETE /api/auth/sessions/%s status=%d body=%s", otherID, rev.Code, rev.Body.String())
	}
	if r := f.doReq(http.MethodGet, "/api/auth/me", sess2, "", "198.51.100.21:5001", nil); r.Code != http.StatusNotFound {
		t.Fatalf("revoked session without entry cookie expected 404, got %d", r.Code)
	}
	if r := f.doReq(http.MethodGet, "/api/auth/me", sess2, "", "198.51.100.21:5001", nil, entryCookie); r.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session with entry cookie expected 401, got %d", r.Code)
	}
	if r := f.doReq(http.MethodGet, "/api/auth/me", sess1, "", "198.51.100.20:5000", nil); r.Code != http.StatusOK {
		t.Fatalf("caller session should remain valid, got %d", r.Code)
	}
}

func TestWave1AuditFilteringExportAndPartialUniqueIndexes(t *testing.T) {
	f := newWave1Fixture(t, nil)

	// Generate distinct audited mutations across modules with explicit request IDs.
	f.doReq(http.MethodPost, "/api/users", f.sess, `{"username":"viewer_aud","password":"Password123!","role":"viewer"}`, "10.1.2.3:8080", map[string]string{httpkit.RequestIDHeader: "req-audit-user-1"})
	f.doReq(http.MethodPatch, "/api/servers/srv-missing", f.sess, `{"name":"web-1"}`, "10.1.2.4:8080", map[string]string{httpkit.RequestIDHeader: "req-audit-node-1"})
	f.doReq(http.MethodPut, "/api/system/security", f.sess, `{"require_mfa":false}`, "10.1.2.5:8080", map[string]string{httpkit.RequestIDHeader: "req-audit-sec-1"})

	// Insert a synthetic formula-injection target record to test CSV safety end-to-end.
	_, err := f.store.DB().Exec(`
		INSERT INTO audit_entries (created_at, actor_id, username, action, target, http_status, outcome, finished_at, org_id, module, client_ip, request_id)
		VALUES (?, ?, '=admin', 'POST /api/users', '+evil', 201, 'response_recorded', ?, 'default', 'identity', '10.1.2.9', 'req-formula-1')`,
		time.Now().Unix(), f.owner.ID, time.Now().Unix(),
	)
	if err != nil {
		t.Fatal(err)
	}

	// Filter by module=node & status=failed (404).
	nodeFailed := f.doReq(http.MethodGet, "/api/audit?module=node&status=failed", f.sess, "", "127.0.0.1:1234", nil)
	if nodeFailed.Code != http.StatusOK {
		t.Fatalf("GET /api/audit status=%d body=%s", nodeFailed.Code, nodeFailed.Body.String())
	}
	var page auditdomain.AuditPage
	if err := json.Unmarshal(nodeFailed.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 1 || page.Entries[0].Module != "node" || page.Entries[0].ClientIP != "10.1.2.4" || page.Entries[0].RequestID != "req-audit-node-1" {
		t.Fatalf("unexpected filtered audit entries: %+v", page.Entries)
	}

	// Filter by free-text q=req-audit-sec-1.
	byQ := f.doReq(http.MethodGet, "/api/audit?q=req-audit-sec-1", f.sess, "", "127.0.0.1:1234", nil)
	if byQ.Code != http.StatusOK {
		t.Fatalf("GET /api/audit?q=... status=%d", byQ.Code)
	}
	var qPage auditdomain.AuditPage
	if err := json.Unmarshal(byQ.Body.Bytes(), &qPage); err != nil || len(qPage.Entries) != 1 || qPage.Entries[0].Module != "system" {
		t.Fatalf("unexpected q filter result: %s", byQ.Body.String())
	}

	// Export CSV filtered by module=identity -> verifies formula-injection escaping!
	csvRec := f.doReq(http.MethodGet, "/api/audit/export?format=csv&module=identity", f.sess, "", "127.0.0.1:1234", nil)
	if csvRec.Code != http.StatusOK {
		t.Fatalf("CSV export status=%d body=%s", csvRec.Code, csvRec.Body.String())
	}
	if !strings.HasPrefix(csvRec.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("unexpected CSV content-type: %q", csvRec.Header().Get("Content-Type"))
	}
	rows, err := csv.NewReader(bytes.NewReader(csvRec.Body.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("parse exported CSV: %v", err)
	}
	if len(rows) < 3 {
		t.Fatalf("expected header + >=2 identity rows, got %d", len(rows))
	}
	foundEscaped := false
	for _, row := range rows[1:] {
		if row[5] == "'=admin" && row[8] == "'+evil" {
			foundEscaped = true
		}
	}
	if !foundEscaped {
		t.Fatalf("exported CSV did not formula-escape cells: %v", rows)
	}

	// Export JSON filtered by module=node.
	jsonRec := f.doReq(http.MethodGet, "/api/audit/export?format=json&module=node", f.sess, "", "127.0.0.1:1234", nil)
	if jsonRec.Code != http.StatusOK {
		t.Fatalf("JSON export status=%d body=%s", jsonRec.Code, jsonRec.Body.String())
	}
	var expPayload struct {
		Count   int                      `json:"count"`
		Entries []auditdomain.AuditEvent `json:"entries"`
	}
	if err := json.Unmarshal(jsonRec.Body.Bytes(), &expPayload); err != nil || expPayload.Count != 1 || expPayload.Entries[0].Module != "node" {
		t.Fatalf("unexpected JSON export: %s", jsonRec.Body.String())
	}

	// Verify the TWO portable partial unique indexes on user_role_bindings.
	db := f.store.DB()
	if _, err := db.Exec(`INSERT INTO server_groups (id, org_id, name, created_at, updated_at) VALUES ('grp-1', 'default', 'Prod', 1, 1), ('grp-2', 'default', 'Stage', 1, 1)`); err != nil {
		t.Fatalf("seed server_groups: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO user_role_bindings (id, org_id, user_id, role_id, group_id, created_at) VALUES ('b1', 'default', ?, 'role_owner', NULL, 1)`, f.owner.ID); err != nil {
		t.Fatalf("first NULL group_id binding failed: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO user_role_bindings (id, org_id, user_id, role_id, group_id, created_at) VALUES ('b2', 'default', ?, 'role_owner', NULL, 1)`, f.owner.ID); err == nil {
		t.Fatal("duplicate NULL group_id binding MUST be rejected by uq_user_role_bindings_org")
	}
	if _, err := db.Exec(`INSERT INTO user_role_bindings (id, org_id, user_id, role_id, group_id, created_at) VALUES ('b3', 'default', ?, 'role_operator', 'grp-1', 1)`, f.owner.ID); err != nil {
		t.Fatalf("first scoped group_id binding failed: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO user_role_bindings (id, org_id, user_id, role_id, group_id, created_at) VALUES ('b4', 'default', ?, 'role_operator', 'grp-2', 1)`, f.owner.ID); err != nil {
		t.Fatalf("distinct group_id binding should succeed: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO user_role_bindings (id, org_id, user_id, role_id, group_id, created_at) VALUES ('b5', 'default', ?, 'role_operator', 'grp-1', 1)`, f.owner.ID); err == nil {
		t.Fatal("duplicate scoped group_id binding MUST be rejected by uq_user_role_bindings_group")
	}
}

type approvalStubGate struct{}

func (approvalStubGate) Evaluate(_ context.Context, p auditdomain.ChangeProposal) (auditdomain.GateDecision, error) {
	return auditdomain.GateDecision{
		Action:            auditdomain.GateRequireApproval,
		ProposalID:        "prop-wave1a-001",
		Reason:            "high-risk change requires approval: " + p.Action,
		ApproversRequired: 2,
	}, nil
}

func TestWave1ChangeGateWiring(t *testing.T) {
	f := newWave1Fixture(t, approvalStubGate{})
	rec := f.doReq(http.MethodPut, "/api/system/security", f.sess, `{"entry_path":"/ops-gate"}`, "127.0.0.1:1234", nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("ChangeGate RequireApproval expected 202, got %d body=%s", rec.Code, rec.Body.String())
	}
	var env httpkit.ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Error.Code != httpkit.CodeApprovalRequired || env.Error.Details["proposal_id"] != "prop-wave1a-001" {
		t.Fatalf("unexpected APPROVAL_REQUIRED envelope: %s", rec.Body.String())
	}
}
