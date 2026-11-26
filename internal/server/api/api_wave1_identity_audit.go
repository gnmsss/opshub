package api

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	auditapp "opshub/internal/modules/audit/app"
	auditdomain "opshub/internal/modules/audit/domain"
	audithttp "opshub/internal/modules/audit/http"
	auditinfra "opshub/internal/modules/audit/infra"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	identityapp "opshub/internal/modules/identity/app"
	identitydomain "opshub/internal/modules/identity/domain"
	identityhttp "opshub/internal/modules/identity/http"
	identityinfra "opshub/internal/modules/identity/infra"
	"opshub/internal/platform/httpkit"
	platformsecret "opshub/internal/platform/secret"
	"opshub/internal/server/store"
)

type wave1Modules struct {
	identitySvc  *identityapp.Service
	identityHTTP *identityhttp.Handler
	auditSvc     *auditapp.Service
	auditHTTP    *audithttp.Handler
}

func (a *API) ensureWave1() *wave1Modules {
	a.wave1Mu.Lock()
	defer a.wave1Mu.Unlock()
	if a.wave1 != nil {
		return a.wave1
	}
	if a.store == nil || a.store.DB() == nil {
		return nil
	}

	pdb := a.store.PlatformDB()
	secBox := a.cfg.SecretBox
	if secBox == nil && a.box != nil && a.box.AEAD() != nil {
		if b, err := platformsecret.FromAEAD(a.box.AEAD()); err == nil {
			secBox = b
		}
	}
	if secBox == nil {
		ephemeral := make([]byte, 32)
		_, _ = rand.Read(ephemeral)
		secBox, _ = platformsecret.New(ephemeral)
	}

	entSvc, _ := a.ensureEntitlement()
	var quotaGuard entitlementdomain.QuotaGuard
	if entSvc != nil {
		quotaGuard = entSvc
	}
	gate := a.changeGate()
	auth := identitydomain.Authorizer(identitydomain.NewCEAuthorizer())
	if ext := a.extensions(); ext != nil {
		auth = ext.DecorateAuthorizer(auth)
	}

	idRepo := identityinfra.NewRepository(pdb)
	idSvc := identityapp.NewService(identityapp.Config{
		Issuer:     "OpsHub",
		Authorizer: auth,
		QuotaGuard: quotaGuard,
		ChangeGate: gate,
		SecretBox:  secBox,
	}, idRepo, idRepo, idRepo, idRepo)
	idHandler := identityhttp.NewHandler(idSvc).WithClientIP(a.requestClientIP)

	audRepo := auditinfra.NewRepository(pdb)
	var audSink auditdomain.AuditSink = audRepo
	if ext := a.extensions(); ext != nil {
		audSink = ext.DecorateAuditSink(audSink)
	}
	audSvc := auditapp.NewService(audRepo, audSink)
	audHandler := audithttp.NewHandler(audSvc, idSvc.Authorizer())

	a.wave1 = &wave1Modules{
		identitySvc:  idSvc,
		identityHTTP: idHandler,
		auditSvc:     audSvc,
		auditHTTP:    audHandler,
	}
	return a.wave1
}

func (a *API) registerWave1IdentityAuditRoutes(mux *http.ServeMux) {
	// Multi-user & seat management
	mux.Handle("GET /api/users", a.authed(a.wave1ListUsers))
	mux.Handle("POST /api/users", a.authed(a.wave1CreateUser))
	mux.Handle("PATCH /api/users/{id}", a.authed(a.wave1UpdateUser))
	mux.Handle("DELETE /api/users/{id}", a.authed(a.wave1DeleteUser))

	// TOTP 2FA
	mux.Handle("POST /api/auth/mfa/setup", a.authed(a.wave1MFASetup))
	mux.Handle("POST /api/auth/mfa/verify", a.authed(a.wave1MFAVerify))
	mux.Handle("POST /api/auth/mfa/disable", a.authed(a.wave1MFADisable))

	// Online sessions management
	mux.Handle("GET /api/auth/sessions", a.authed(a.wave1ListSessions))
	mux.Handle("DELETE /api/auth/sessions/{id}", a.authed(a.wave1RevokeSession))

	// Panel security settings (IP allowlist + custom entry path)
	mux.Handle("GET /api/system/security", a.authed(a.wave1GetSecuritySettings))
	mux.Handle("PUT /api/system/security", a.authed(a.wave1UpdateSecuritySettings))

	// Audit query & 1-click export
	mux.Handle("GET /api/audit", a.authed(a.wave1QueryAudit))
	mux.Handle("GET /api/audit/export", a.authed(a.wave1ExportAudit))
}

func (a *API) actorFromRequest(r *http.Request) identitydomain.Actor {
	u := userFrom(r.Context())
	if u == nil {
		return identitydomain.Actor{}
	}
	role := u.Role
	if role == "" {
		role = identitydomain.RoleOwner
	}
	orgID := u.OrgID
	if orgID == "" {
		orgID = identitydomain.DefaultOrgID
	}
	var perms []string
	if w1 := a.ensureWave1(); w1 != nil {
		perms = w1.identitySvc.Authorizer().PermissionsForRole(role)
	} else {
		perms = identitydomain.NewCEAuthorizer().PermissionsForRole(role)
	}
	return identitydomain.Actor{
		UserID:      u.ID,
		OrgID:       orgID,
		Username:    u.Username,
		Role:        role,
		Permissions: perms,
	}
}

func (a *API) actorSnapshot(r *http.Request) entitlementdomain.ActorSnapshot {
	actor := a.actorFromRequest(r)
	return entitlementdomain.ActorSnapshot{
		OrgID:       actor.OrgID,
		Role:        actor.Role,
		Permissions: actor.Permissions,
	}
}

// ActorFromRequest resolves the authenticated identitydomain.Actor for extension handlers.
func (a *API) ActorFromRequest(r *http.Request) identitydomain.Actor {
	return a.actorFromRequest(r)
}

func isServerScopedPath(path string) bool {
	return strings.HasPrefix(path, "/api/servers/") || strings.HasPrefix(path, "/api/ssh-servers/")
}

func (a *API) authorizeRequest(w http.ResponseWriter, r *http.Request, resource, action string) bool {
	actor := a.actorFromRequest(r)
	if actor.OrgID == "" {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return false
	}
	auth := identitydomain.Authorizer(identitydomain.NewCEAuthorizer())
	if w1 := a.ensureWave1(); w1 != nil {
		auth = w1.identitySvc.Authorizer()
	}

	var hostID, groupID string
	permOrgID := actor.OrgID

	if isServerScopedPath(r.URL.Path) {
		hostID = strings.TrimSpace(r.PathValue("id"))
	} else if strings.HasPrefix(r.URL.Path, "/api/server-groups/") {
		groupID = strings.TrimSpace(r.PathValue("id"))
	}
	if hostID == "" {
		if sid := strings.TrimSpace(r.PathValue("server_id")); sid != "" {
			hostID = sid
		}
	}

	// Never trust client-supplied ?group_id= to override a server's authoritative
	// group_id or org_id. For any host-scoped request (across hosts, docker,
	// sites, databases, files, terminal, hostops, cron, etc.), always resolve
	// ownership directly from the database and fail closed on cross-org access.
	if hostID != "" && a.store != nil {
		srv, err := a.store.GetServer(r.Context(), hostID)
		if err == nil && srv != nil {
			srvOrg := srv.OrgID
			if srvOrg == "" {
				srvOrg = identitydomain.DefaultOrgID
			}
			if srvOrg != actor.OrgID {
				httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
				return false
			}
			permOrgID = srvOrg
			groupID = srv.GroupID
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
			return false
		}
	}

	if err := auth.Authorize(r.Context(), actor, identitydomain.Permission{
		OrgID:    permOrgID,
		GroupID:  groupID,
		HostID:   hostID,
		Resource: resource,
		Action:   action,
	}); err != nil {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return false
	}
	return true
}

func (a *API) wrapWave1Security(next http.Handler) http.Handler {
	w1 := a.ensureWave1()
	if w1 == nil {
		return next
	}
	hasSession := func(r *http.Request) bool {
		c, err := r.Cookie(sessionCookie)
		if err != nil || c.Value == "" {
			return false
		}
		_, err = a.store.UserBySession(r.Context(), c.Value)
		return err == nil
	}
	return identityhttp.SecurityMiddlewareWithClientIP(w1.identitySvc, hasSession, a.requestClientIP)(next)
}

func sanitizeAuditUsername(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) > 128 {
		s = s[:128]
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (a *API) recordAuthFailureAudit(r *http.Request, ip, orgID string, actorID int64, username, action, target string, httpStatus int, reason string) {
	w1 := a.ensureWave1()
	if w1 == nil || w1.auditSvc == nil {
		return
	}
	if orgID == "" {
		orgID = identitydomain.DefaultOrgID
	}
	uname := sanitizeAuditUsername(username)
	if uname == "" {
		uname = "anonymous"
	}
	tgt := sanitizeAuditUsername(target)
	if tgt == "" {
		tgt = uname
	}
	now := time.Now().UTC()
	_ = w1.auditSvc.Record(r.Context(), auditdomain.AuditEvent{
		OrgID:      orgID,
		ActorID:    strconv.FormatInt(actorID, 10),
		Username:   uname,
		Module:     "auth",
		Action:     action,
		Target:     tgt,
		ClientIP:   ip,
		RequestID:  httpkit.RequestIDFromContext(r.Context()),
		HTTPStatus: httpStatus,
		Outcome:    "response_recorded",
		Metadata: map[string]any{
			"result": "failed",
			"reason": reason,
		},
		CreatedAt:  now,
		FinishedAt: now,
	})
}

func (a *API) loginAllow(ctx context.Context, ip, username string) bool {
	if ext := a.extensions(); ext != nil {
		if rl := ext.LoginRateLimiter(); rl != nil {
			ok, err := rl.Allow(ctx, ip, username)
			if err == nil {
				return ok
			}
			if a.log != nil {
				a.log.Warn("distributed login limiter allow error; falling back to local", "err", err)
			}
		}
	}
	return a.limiter.allow(ip)
}

func (a *API) loginFail(ctx context.Context, ip, username string) {
	if ext := a.extensions(); ext != nil {
		if rl := ext.LoginRateLimiter(); rl != nil {
			if err := rl.RecordFailure(ctx, ip, username); err == nil {
				return
			} else if a.log != nil {
				a.log.Warn("distributed login limiter record error; falling back to local", "err", err)
			}
		}
	}
	a.limiter.fail(ip)
}

func (a *API) loginReset(ctx context.Context, ip, username string) {
	if ext := a.extensions(); ext != nil {
		if rl := ext.LoginRateLimiter(); rl != nil {
			_ = rl.Reset(ctx, ip, username)
		}
	}
	a.limiter.reset(ip)
}

func (a *API) wave1Login(w http.ResponseWriter, r *http.Request) {
	ip := a.requestClientIP(r)
	if !a.loginAllow(r.Context(), ip, "") {
		a.recordAuthFailureAudit(r, ip, identitydomain.DefaultOrgID, 0, "anonymous", "login_rate_limited", ip, http.StatusTooManyRequests, "rate_limit_exceeded")
		writeErr(w, http.StatusTooManyRequests, "登录失败次数过多，请 10 分钟后再试")
		return
	}
	var req struct {
		Username     string `json:"username"`
		Password     string `json:"password"`
		TOTPCode     string `json:"totp_code"`
		RecoveryCode string `json:"recovery_code"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := a.store.UserByUsername(r.Context(), req.Username)
	hash := dummyHash
	if err == nil {
		hash = []byte(u.PasswordHash)
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(req.Password)) != nil || u == nil {
		a.loginFail(r.Context(), ip, req.Username)
		a.log.Warn("login failed", "username", req.Username, "ip", ip)
		var actorID int64
		orgID := identitydomain.DefaultOrgID
		if u != nil {
			actorID = u.ID
			orgID = u.OrgID
		}
		a.recordAuthFailureAudit(r, ip, orgID, actorID, req.Username, "login_failed", req.Username, http.StatusUnauthorized, "invalid_credentials")
		writeErr(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	if u.Status != "" && u.Status != identitydomain.StatusActive {
		a.log.Warn("login blocked for inactive user", "username", u.Username, "status", u.Status, "ip", ip)
		a.recordAuthFailureAudit(r, ip, u.OrgID, u.ID, u.Username, "login_failed", u.Username, http.StatusForbidden, "account_disabled")
		httpkit.WriteError(w, r, httpkit.Forbidden("account is disabled"))
		return
	}

	w1 := a.ensureWave1()
	mfaVerified := false
	if u.MFAEnabled {
		code := strings.TrimSpace(req.TOTPCode)
		if code == "" {
			code = strings.TrimSpace(req.RecoveryCode)
		}
		if code == "" {
			httpkit.WriteError(w, r, httpkit.MFARequired("two-factor authentication code required"))
			return
		}
		if w1 == nil {
			httpkit.WriteError(w, r, httpkit.InternalError("identity service unavailable"))
			return
		}
		if err := w1.identitySvc.VerifyLoginMFA(r.Context(), u.ID, code); err != nil {
			a.loginFail(r.Context(), ip, u.Username)
			a.recordAuthFailureAudit(r, ip, u.OrgID, u.ID, u.Username, "mfa_failed", u.Username, http.StatusUnauthorized, "invalid_mfa_code")
			httpkit.WriteError(w, r, httpkit.InvalidMFACode("invalid two-factor authentication code"))
			return
		}
		mfaVerified = true
	}

	a.loginReset(r.Context(), ip, u.Username)

	ttl := sessionTTL
	if w1 != nil {
		if sec, err := w1.identitySvc.CurrentSecuritySettings(r.Context()); err == nil && sec.SessionTTLSeconds > 0 {
			ttl = time.Duration(sec.SessionTTLSeconds) * time.Second
		}
	}

	var token string
	if w1 != nil {
		token, err = w1.identitySvc.CreateSession(r.Context(), u.ID, u.OrgID, ip, r.UserAgent(), mfaVerified, ttl)
	} else {
		token, err = a.store.CreateSession(r.Context(), u.ID, ttl)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(ttl / time.Second),
	})
	a.log.Info("login", "username", u.Username, "ip", ip)
	if w1 != nil && w1.auditSvc != nil {
		_ = w1.auditSvc.Record(r.Context(), auditdomain.AuditEvent{
			OrgID:      u.OrgID,
			ActorID:    strconv.FormatInt(u.ID, 10),
			Username:   u.Username,
			Module:     "identity",
			Action:     "POST /api/auth/login",
			Target:     u.Username,
			ClientIP:   ip,
			RequestID:  httpkit.RequestIDFromContext(r.Context()),
			HTTPStatus: http.StatusOK,
			Outcome:    "response_recorded",
			CreatedAt:  time.Now().UTC(),
			FinishedAt: time.Now().UTC(),
		})
	}
	writeJSON(w, http.StatusOK, u)
}

func (a *API) wave1ListUsers(w http.ResponseWriter, r *http.Request) {
	w1 := a.ensureWave1()
	if w1 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("identity unavailable"))
		return
	}
	w1.identityHTTP.ListUsers(w, r, a.actorFromRequest(r))
}

func (a *API) wave1CreateUser(w http.ResponseWriter, r *http.Request) {
	w1 := a.ensureWave1()
	if w1 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("identity unavailable"))
		return
	}
	w1.identityHTTP.CreateUser(w, r, a.actorFromRequest(r))
}

func (a *API) wave1UpdateUser(w http.ResponseWriter, r *http.Request) {
	w1 := a.ensureWave1()
	if w1 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("identity unavailable"))
		return
	}
	w1.identityHTTP.UpdateUser(w, r, a.actorFromRequest(r))
}

func (a *API) wave1DeleteUser(w http.ResponseWriter, r *http.Request) {
	w1 := a.ensureWave1()
	if w1 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("identity unavailable"))
		return
	}
	w1.identityHTTP.DeleteUser(w, r, a.actorFromRequest(r))
}

func (a *API) wave1MFASetup(w http.ResponseWriter, r *http.Request) {
	w1 := a.ensureWave1()
	if w1 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("identity unavailable"))
		return
	}
	w1.identityHTTP.MFASetup(w, r, a.actorFromRequest(r))
}

func (a *API) wave1MFAVerify(w http.ResponseWriter, r *http.Request) {
	w1 := a.ensureWave1()
	if w1 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("identity unavailable"))
		return
	}
	w1.identityHTTP.MFAVerify(w, r, a.actorFromRequest(r))
}

func (a *API) wave1MFADisable(w http.ResponseWriter, r *http.Request) {
	w1 := a.ensureWave1()
	if w1 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("identity unavailable"))
		return
	}
	w1.identityHTTP.MFADisable(w, r, a.actorFromRequest(r))
}

func (a *API) wave1ListSessions(w http.ResponseWriter, r *http.Request) {
	w1 := a.ensureWave1()
	if w1 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("identity unavailable"))
		return
	}
	var currentHash string
	if c, err := r.Cookie(sessionCookie); err == nil {
		currentHash = store.HashToken(c.Value)
	}
	w1.identityHTTP.ListSessions(w, r, a.actorFromRequest(r), currentHash)
}

func (a *API) wave1RevokeSession(w http.ResponseWriter, r *http.Request) {
	w1 := a.ensureWave1()
	if w1 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("identity unavailable"))
		return
	}
	w1.identityHTTP.RevokeSession(w, r, a.actorFromRequest(r))
}

func (a *API) wave1GetSecuritySettings(w http.ResponseWriter, r *http.Request) {
	w1 := a.ensureWave1()
	if w1 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("identity unavailable"))
		return
	}
	w1.identityHTTP.GetSecuritySettings(w, r, a.actorFromRequest(r))
}

func (a *API) wave1UpdateSecuritySettings(w http.ResponseWriter, r *http.Request) {
	w1 := a.ensureWave1()
	if w1 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("identity unavailable"))
		return
	}
	w1.identityHTTP.UpdateSecuritySettings(w, r, a.actorFromRequest(r))
}

func (a *API) wave1QueryAudit(w http.ResponseWriter, r *http.Request) {
	w1 := a.ensureWave1()
	if w1 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("audit unavailable"))
		return
	}
	w1.auditHTTP.Query(w, r, a.actorFromRequest(r))
}

func (a *API) wave1ExportAudit(w http.ResponseWriter, r *http.Request) {
	w1 := a.ensureWave1()
	if w1 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("audit unavailable"))
		return
	}
	w1.auditHTTP.Export(w, r, a.actorFromRequest(r))
}
