package api

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	auditdomain "opshub/internal/modules/audit/domain"
	hostopsapp "opshub/internal/modules/hostops/app"
	hostopsdomain "opshub/internal/modules/hostops/domain"
	hostopshttp "opshub/internal/modules/hostops/http"
	hostopsinfra "opshub/internal/modules/hostops/infra"
	"opshub/internal/platform/httpkit"
)

type wave2HostOpsModules struct {
	svc     *hostopsapp.Service
	handler *hostopshttp.Handler
}

// SetHostOpsService allows tests or custom wiring to override the HostOps service.
func (a *API) SetHostOpsService(svc *hostopsapp.Service) {
	a.wave2HostOpsMu.Lock()
	defer a.wave2HostOpsMu.Unlock()
	if svc == nil {
		a.wave2HostOps = nil
		return
	}
	a.wave2HostOps = &wave2HostOpsModules{
		svc:     svc,
		handler: hostopshttp.NewHandler(svc),
	}
}

func (a *API) detectPanelPorts() []uint32 {
	if a != nil && a.cfg.PublicURL != "" {
		if u, err := url.Parse(a.cfg.PublicURL); err == nil {
			if pStr := u.Port(); pStr != "" {
				if p, perr := strconv.ParseUint(pStr, 10, 32); perr == nil && p > 0 && p <= 65535 {
					return []uint32{uint32(p)}
				}
			}
			if u.Scheme == "https" {
				return []uint32{443}
			}
			if u.Scheme == "http" {
				return []uint32{80}
			}
		}
	}
	return []uint32{8080}
}

func (a *API) ensureWave2HostOps() *wave2HostOpsModules {
	a.wave2HostOpsMu.Lock()
	defer a.wave2HostOpsMu.Unlock()
	if a.wave2HostOps != nil {
		return a.wave2HostOps
	}
	if a.store == nil || a.store.DB() == nil {
		return nil
	}

	pdb := a.store.PlatformDB()
	repo := hostopsinfra.NewRepository(pdb)
	router := a.agentRouter()
	executor := hostopsinfra.NewHubHostExecutor(router)

	gate := a.changeGate()
	var auditSink auditdomain.AuditSink
	if w1 := a.ensureWave1(); w1 != nil && w1.auditSvc != nil {
		auditSink = hostopsAuditAdapter{recordFn: w1.auditSvc.Record}
	}

	var lockoutSecret []byte
	if a.box != nil {
		lockoutSecret = a.box.DeriveSubkey("hostops.lockout_token")
	}

	svc := hostopsapp.NewService(hostopsapp.Config{
		LockoutTokenSecret: lockoutSecret,
		LockoutJTIStore:    repo,
		PanelPorts:         a.detectPanelPorts(),
		ChangeGate:         gate,
		AuditSink:          auditSink,
	}, executor, repo, repo)
	a.wave2HostOps = &wave2HostOpsModules{
		svc:     svc,
		handler: hostopshttp.NewHandler(svc),
	}
	return a.wave2HostOps
}

type hostopsAuditAdapter struct {
	recordFn func(ctx context.Context, ev auditdomain.AuditEvent) error
}

func (a hostopsAuditAdapter) Start(_ context.Context, _ auditdomain.AuditEvent) (string, error) {
	return "", nil
}

func (a hostopsAuditAdapter) Complete(_ context.Context, _ string, _ int, _ string) error {
	return nil
}

func (a hostopsAuditAdapter) Record(ctx context.Context, ev auditdomain.AuditEvent) error {
	if a.recordFn == nil {
		return nil
	}
	return a.recordFn(ctx, ev)
}

func (a *API) hostopsActor(r *http.Request) hostopsdomain.Actor {
	actor := a.actorFromRequest(r)
	return hostopsdomain.Actor{
		OrgID:     actor.OrgID,
		ActorID:   strconv.FormatInt(actor.UserID, 10),
		Username:  actor.Username,
		ClientIP:  a.requestClientIP(r),
		RequestID: httpkit.RequestIDFromContext(r.Context()),
	}
}

func (a *API) registerWave2HostOpsRoutes(mux *http.ServeMux) {
	// Systemd services
	mux.Handle("GET /api/servers/{id}/services", a.authed(a.wave2ListServices))
	mux.Handle("POST /api/servers/{id}/services/{unit}/{action}", a.authed(a.wave2ControlService))
	mux.Handle("GET /api/servers/{id}/services/{unit}/logs", a.authed(a.wave2GetServiceLogs))

	// Processes & listening ports
	mux.Handle("GET /api/servers/{id}/processes", a.authed(a.wave2ListProcesses))
	mux.Handle("GET /api/servers/{id}/ports", a.authed(a.wave2ListPorts))
	mux.Handle("POST /api/servers/{id}/processes/{pid}/kill", a.authed(a.wave2KillProcess))

	// Firewall (UFW / firewalld / iptables + L2 anti-lockout confirmation)
	mux.Handle("GET /api/servers/{id}/firewall", a.authed(a.wave2GetFirewall))
	mux.Handle("POST /api/servers/{id}/firewall/toggle", a.authed(a.wave2ToggleFirewall))
	mux.Handle("POST /api/servers/{id}/firewall/rules", a.authed(a.wave2AddFirewallRule))
	mux.Handle("DELETE /api/servers/{id}/firewall/rules/{ruleId}", a.authed(a.wave2DeleteFirewallRule))

	// File Manager P0 tools & Safe Recycle Bin
	mux.Handle("POST /api/servers/{id}/files/compress", a.authed(a.wave2CompressFiles))
	mux.Handle("POST /api/servers/{id}/files/extract", a.authed(a.wave2ExtractArchive))
	mux.Handle("POST /api/servers/{id}/files/copy", a.authed(a.wave2CopyFile))
	mux.Handle("POST /api/servers/{id}/files/move", a.authed(a.wave2MoveFile))
	mux.Handle("POST /api/servers/{id}/files/search", a.authed(a.wave2SearchFiles))
	mux.Handle("POST /api/servers/{id}/files/download-url", a.authed(a.wave2DownloadURL))
	mux.Handle("POST /api/servers/{id}/files/trash", a.authed(a.wave2TrashFiles))
	mux.Handle("GET /api/servers/{id}/files/trash", a.authed(a.wave2ListTrash))
	mux.Handle("POST /api/servers/{id}/files/trash/{tid}/restore", a.authed(a.wave2RestoreTrash))
	mux.Handle("DELETE /api/servers/{id}/files/trash/{tid}", a.authed(a.wave2DeleteTrashItem))
	mux.Handle("POST /api/servers/{id}/files/trash/empty", a.authed(a.wave2EmptyTrash))
}

func (a *API) wave2ListServices(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.ListServices(w, r)
}

func (a *API) wave2ControlService(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.ControlService(w, r, a.hostopsActor(r))
}

func (a *API) wave2GetServiceLogs(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.GetServiceLogs(w, r)
}

func (a *API) wave2ListProcesses(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.ListProcesses(w, r)
}

func (a *API) wave2ListPorts(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.ListPorts(w, r)
}

func (a *API) wave2KillProcess(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.KillProcess(w, r, a.hostopsActor(r))
}

func (a *API) wave2GetFirewall(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.GetFirewall(w, r)
}

func (a *API) wave2ToggleFirewall(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.ToggleFirewall(w, r, a.hostopsActor(r))
}

func (a *API) wave2AddFirewallRule(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.AddFirewallRule(w, r, a.hostopsActor(r))
}

func (a *API) wave2DeleteFirewallRule(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.DeleteFirewallRule(w, r, a.hostopsActor(r))
}

func (a *API) wave2CompressFiles(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.CompressFiles(w, r, a.hostopsActor(r))
}

func (a *API) wave2ExtractArchive(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.ExtractArchive(w, r, a.hostopsActor(r))
}

func (a *API) wave2CopyFile(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.CopyFile(w, r, a.hostopsActor(r))
}

func (a *API) wave2MoveFile(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.MoveFile(w, r, a.hostopsActor(r))
}

func (a *API) wave2SearchFiles(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.SearchFiles(w, r)
}

func (a *API) wave2DownloadURL(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.DownloadURL(w, r, a.hostopsActor(r))
}

func (a *API) wave2TrashFiles(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.TrashFiles(w, r, a.hostopsActor(r))
}

func (a *API) wave2ListTrash(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.ListTrash(w, r)
}

func (a *API) wave2RestoreTrash(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.RestoreTrash(w, r, a.hostopsActor(r))
}

func (a *API) wave2DeleteTrashItem(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.DeleteTrashItem(w, r, a.hostopsActor(r))
}

func (a *API) wave2EmptyTrash(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	m.handler.EmptyTrash(w, r, a.hostopsActor(r))
}
