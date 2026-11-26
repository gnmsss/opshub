package api

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	runtimeapp "opshub/internal/modules/runtime/app"
	runtimedomain "opshub/internal/modules/runtime/domain"
	runtimehttp "opshub/internal/modules/runtime/http"
	runtimeinfra "opshub/internal/modules/runtime/infra"
	siteapp "opshub/internal/modules/site/app"
	sitedomain "opshub/internal/modules/site/domain"
	sitehttp "opshub/internal/modules/site/http"
	siteinfra "opshub/internal/modules/site/infra"
	"opshub/internal/platform/httpkit"
	platformsecret "opshub/internal/platform/secret"
	"opshub/internal/server/store"
)

type wave2aModules struct {
	runtimeSvc  *runtimeapp.Service
	runtimeHTTP *runtimehttp.Handler
	siteSvc     *siteapp.Service
	siteHTTP    *sitehttp.Handler
}

var (
	wave2aMu  sync.Mutex
	wave2aReg = map[*API]*wave2aModules{}
)

func (a *API) ensureWave2A() *wave2aModules {
	if a == nil || a.store == nil || a.store.DB() == nil {
		return nil
	}
	wave2aMu.Lock()
	defer wave2aMu.Unlock()
	if mod, ok := wave2aReg[a]; ok {
		return mod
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

	rtRepo := runtimeinfra.NewRepository(pdb, secBox)
	rtExec := runtimeinfra.NewRouterExecutor(a.agentRouter())
	rtSvc := runtimeapp.NewService(runtimedomain.NewHybridRuntimeProvider(), rtRepo, rtExec)
	rtHTTP := runtimehttp.NewHandler(rtSvc)

	stRepo := siteinfra.NewRepository(pdb, secBox)
	stSvc := siteapp.NewService(stRepo, stRepo)
	stHTTP := sitehttp.NewHandler(stSvc)

	if a.web != nil {
		a.web.SetDNSProviderResolver(func(ctx context.Context, credID string) (sitedomain.DNSProvider, error) {
			return stSvc.BuildDNSProvider(ctx, "default", credID)
		})
	}

	mod := &wave2aModules{
		runtimeSvc:  rtSvc,
		runtimeHTTP: rtHTTP,
		siteSvc:     stSvc,
		siteHTTP:    stHTTP,
	}
	wave2aReg[a] = mod
	return mod
}

func (a *API) wave2aOrgID(r *http.Request) string {
	if u := userFrom(r.Context()); u != nil && u.OrgID != "" {
		return u.OrgID
	}
	return "default"
}

func (a *API) registerWave2RuntimeSiteRoutes(mux *http.ServeMux) {
	// Multi-language runtime hosting
	mux.Handle("GET /api/runtimes/catalog", a.authed(a.wave2RuntimeCatalog))
	mux.Handle("GET /api/servers/{id}/runtimes", a.authed(a.wave2ListServerRuntimes))
	mux.Handle("POST /api/servers/{id}/runtimes/install", a.authed(a.wave2InstallServerRuntime))
	mux.Handle("DELETE /api/servers/{id}/runtimes/{rid}", a.authed(a.wave2DeleteServerRuntime))
	mux.Handle("POST /api/servers/{id}/runtimes/detect", a.authed(a.wave2DetectServerRuntimes))
	mux.Handle("GET /api/servers/{id}/runtimes/{rid}/php-ini", a.authed(a.wave2GetPHPIni))
	mux.Handle("PUT /api/servers/{id}/runtimes/{rid}/php-ini", a.authed(a.wave2UpdatePHPIni))

	mux.Handle("GET /api/runtimes/instances", a.authed(a.wave2ListRuntimeInstances))
	mux.Handle("POST /api/runtimes/instances", a.authed(a.wave2CreateRuntimeInstance))
	mux.Handle("PATCH /api/runtimes/instances/{iid}", a.authed(a.wave2UpdateRuntimeInstance))
	mux.Handle("DELETE /api/runtimes/instances/{iid}", a.authed(a.wave2DeleteRuntimeInstance))
	mux.Handle("POST /api/runtimes/instances/{iid}/{action}", a.authed(a.wave2ControlRuntimeInstance))
	mux.Handle("GET /api/runtimes/instances/{iid}/logs", a.authed(a.wave2RuntimeInstanceLogs))

	// Site rewrite presets, config revisions & rollback, DNS-01 credentials
	mux.Handle("GET /api/sites/rewrite-presets", a.authed(a.wave2SiteRewritePresets))
	mux.Handle("GET /api/sites/{sid}/revisions", a.authed(a.wave2ListSiteRevisions))
	mux.Handle("POST /api/sites/{sid}/revisions/{revId}/rollback", a.authed(a.wave2RollbackSiteRevision))

	mux.Handle("GET /api/dns-credentials", a.authed(a.wave2ListDNSCredentials))
	mux.Handle("POST /api/dns-credentials", a.authed(a.wave2CreateDNSCredential))
	mux.Handle("PATCH /api/dns-credentials/{id}", a.authed(a.wave2UpdateDNSCredential))
	mux.Handle("DELETE /api/dns-credentials/{id}", a.authed(a.wave2DeleteDNSCredential))
}

// ---- Runtime handlers ----

func (a *API) wave2RuntimeCatalog(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("runtime service unavailable"))
		return
	}
	m.runtimeHTTP.Catalog(w, r)
}

func (a *API) wave2ListServerRuntimes(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("runtime service unavailable"))
		return
	}
	m.runtimeHTTP.ListServerRuntimes(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2InstallServerRuntime(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("runtime service unavailable"))
		return
	}
	m.runtimeHTTP.InstallServerRuntime(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2DeleteServerRuntime(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("runtime service unavailable"))
		return
	}
	m.runtimeHTTP.DeleteServerRuntime(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2DetectServerRuntimes(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("runtime service unavailable"))
		return
	}
	m.runtimeHTTP.DetectServerRuntimes(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2GetPHPIni(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("runtime service unavailable"))
		return
	}
	m.runtimeHTTP.GetPHPIni(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2UpdatePHPIni(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("runtime service unavailable"))
		return
	}
	m.runtimeHTTP.UpdatePHPIni(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2ListRuntimeInstances(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("runtime service unavailable"))
		return
	}
	m.runtimeHTTP.ListInstances(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2CreateRuntimeInstance(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("runtime service unavailable"))
		return
	}
	m.runtimeHTTP.CreateInstance(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2UpdateRuntimeInstance(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("runtime service unavailable"))
		return
	}
	m.runtimeHTTP.UpdateInstance(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2DeleteRuntimeInstance(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("runtime service unavailable"))
		return
	}
	m.runtimeHTTP.DeleteInstance(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2ControlRuntimeInstance(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("runtime service unavailable"))
		return
	}
	m.runtimeHTTP.ControlInstance(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2RuntimeInstanceLogs(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("runtime service unavailable"))
		return
	}
	m.runtimeHTTP.InstanceLogs(w, r, a.wave2aOrgID(r))
}

// ---- Site & DNS handlers ----

func (a *API) wave2SiteRewritePresets(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "sites", "read") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("site service unavailable"))
		return
	}
	m.siteHTTP.RewritePresets(w, r)
}

func (a *API) wave2ListDNSCredentials(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "sites", "read") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("site service unavailable"))
		return
	}
	m.siteHTTP.ListDNSCredentials(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2CreateDNSCredential(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "sites", "write") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("site service unavailable"))
		return
	}
	m.siteHTTP.CreateDNSCredential(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2UpdateDNSCredential(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "sites", "write") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("site service unavailable"))
		return
	}
	m.siteHTTP.UpdateDNSCredential(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2DeleteDNSCredential(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "sites", "write") {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("site service unavailable"))
		return
	}
	m.siteHTTP.DeleteDNSCredential(w, r, a.wave2aOrgID(r))
}

func (a *API) wave2ListSiteRevisions(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "sites", "read") {
		return
	}
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("site service unavailable"))
		return
	}
	m.siteHTTP.ListRevisions(w, r, a.wave2aOrgID(r), s.ID)
}

func (a *API) wave2RollbackSiteRevision(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "sites", "write") {
		return
	}
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	m := a.ensureWave2A()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("site service unavailable"))
		return
	}
	orgID := a.wave2aOrgID(r)
	revID := strings.TrimSpace(r.PathValue("revId"))
	rev, err := m.siteSvc.GetRevision(r.Context(), orgID, s.ID, revID)
	if err != nil {
		if errors.Is(err, sitedomain.ErrNotFound) {
			httpkit.WriteError(w, r, httpkit.NotFound("site config revision not found"))
			return
		}
		httpkit.WriteError(w, r, httpkit.InternalError(err.Error()))
		return
	}
	if err := a.web.ApplyRawConfig(r.Context(), s, rev.ConfigText); err != nil {
		writeWebErr(w, r, err)
		return
	}
	actor := ""
	if u := userFrom(r.Context()); u != nil {
		actor = u.Username
	}
	newRev, _ := m.siteSvc.RecordRevision(r.Context(), orgID, s.ID, rev.ConfigText, "rollback to "+rev.ID, actor)
	a.auditSite(r, "rollback-config", s, "revision_id", rev.ID)
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"rolled_back_to":      rev.ID,
		"recorded_revision":   newRev,
		"restored_config_len": len(rev.ConfigText),
	})
}

// ---- Site integration helpers used by sites.go ----

// resolveSiteAppInstance auto-wires s.Config.Upstream (and Root for PHP) from
// RuntimeProvider.UpstreamTarget when app_instance_id is specified on a site.
func (a *API) resolveSiteAppInstance(r *http.Request, s *store.Site) *httpkit.APIError {
	appID := strings.TrimSpace(s.AppInstanceID)
	if appID == "" {
		appID = strings.TrimSpace(s.Config.AppInstanceID)
	}
	if appID == "" {
		return nil
	}
	m := a.ensureWave2A()
	if m == nil {
		return httpkit.InternalError("runtime service unavailable")
	}
	inst, target, err := m.runtimeSvc.UpstreamTargetForInstance(r.Context(), a.wave2aOrgID(r), appID)
	if err != nil {
		if errors.Is(err, runtimedomain.ErrNotFound) {
			return httpkit.ValidationError(fmt.Sprintf("运行实例 %s 不存在", appID), map[string]any{"field": "app_instance_id"})
		}
		return httpkit.ValidationError(err.Error(), map[string]any{"field": "app_instance_id"})
	}
	if inst.ServerID != s.ServerID {
		return httpkit.ValidationError("运行实例与网站不在同一台服务器上", map[string]any{"field": "app_instance_id"})
	}
	s.AppInstanceID = inst.ID
	s.Config.AppInstanceID = inst.ID
	s.Config.Upstream = target
	if inst.Language == runtimedomain.LangPHP {
		if s.Type == "" || s.Type == "app" {
			s.Type = "php"
		}
		if s.Config.Root == "" {
			s.Config.Root = inst.RootDir
		}
	} else if s.Type == "" {
		s.Type = "app"
	}
	return nil
}

func (a *API) recordSiteConfigRevision(r *http.Request, s *store.Site, comment string) {
	m := a.ensureWave2A()
	if m == nil || a.web == nil || s == nil || s.ID == 0 {
		return
	}
	conf, err := a.web.Config(r.Context(), s)
	if err != nil || strings.TrimSpace(conf) == "" {
		return
	}
	actor := ""
	if u := userFrom(r.Context()); u != nil {
		actor = u.Username
	}
	_, _ = m.siteSvc.RecordRevision(r.Context(), a.wave2aOrgID(r), s.ID, conf, comment, actor)
}

func (a *API) buildDNSProviderForIssue(r *http.Request, credID string) (sitedomain.DNSProvider, *httpkit.APIError) {
	m := a.ensureWave2A()
	if m == nil {
		return nil, httpkit.InternalError("site service unavailable")
	}
	provider, err := m.siteSvc.BuildDNSProvider(r.Context(), a.wave2aOrgID(r), credID)
	if err != nil {
		if errors.Is(err, sitedomain.ErrNotFound) {
			return nil, httpkit.NotFound("DNS 凭据不存在")
		}
		return nil, httpkit.ValidationError(err.Error(), map[string]any{"field": "dns_credential_id"})
	}
	return provider, nil
}
