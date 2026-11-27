package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	auditdomain "opshub/internal/modules/audit/domain"
	"opshub/internal/platform/httpkit"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

// webErr maps website errors to HTTP responses.
func webErr(w http.ResponseWriter, r *http.Request, err error) {
	writeWebErr(w, r, err)
}

func (a *API) siteParam(w http.ResponseWriter, r *http.Request) (*store.Site, bool) {
	id, _ := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	s, err := a.store.GetSite(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "网站不存在")
		return nil, false
	}
	if normOrgID(s.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
		writeErr(w, http.StatusNotFound, "网站不存在")
		return nil, false
	}
	return s, true
}

func (a *API) auditSite(r *http.Request, op string, s *store.Site, args ...any) {
	a.log.Info("site "+op, append([]any{"server", s.ServerID, "site", s.Name, "user", userFrom(r.Context()).Username}, args...)...)
}

// ---- environment ----

func (a *API) getWebEnv(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var env *store.WebEnv
	if e, err := a.store.GetWebEnv(r.Context(), id); err == nil {
		env = e
	}
	resp := map[string]any{"server_id": id, "env": env, "detect": web.UncheckedDetection(), "control_status": "not_ready"}
	if srv, err := a.store.GetServer(r.Context(), id); err == nil {
		if srv.Mode == "ssh" {
			resp["control_status"] = "ssh_pending"
		} else if srv.Mode == "agent" {
			if c, err := a.agentRouter().DialControl(r.Context(), id); err == nil {
				resp["control_status"] = "ready"
				ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
				defer cancel()
				resp["detect"] = a.web.Detect(ctx, c)
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) setupWebEnv(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AttemptID    string `json:"attempt_id"`
		Token        string `json:"token"`
		Confirmation string `json:"confirmation"`
		Mode         string `json:"mode"`
		BaseDir      string `json:"base_dir"`
		HTTPPort     int    `json:"http_port"`
		HTTPSPort    int    `json:"https_port"`
		NginxBin     string `json:"nginx_bin"`
		NginxConfDir string `json:"nginx_conf_dir"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Mode != "docker" && req.Mode != "native" {
		writeErr(w, http.StatusBadRequest, "mode 必须是 docker 或 native")
		return
	}
	if req.BaseDir == "" {
		req.BaseDir = "/opt/opshub"
	}
	req.BaseDir = strings.TrimRight(req.BaseDir, "/")
	if !web.BaseDirRe.MatchString(req.BaseDir) || strings.Contains(req.BaseDir, "..") || req.BaseDir == "" {
		writeErr(w, http.StatusBadRequest, "目录必须是绝对路径")
		return
	}
	for _, p := range []int{req.HTTPPort, req.HTTPSPort} {
		if p < 1 || p > 65535 {
			writeErr(w, http.StatusBadRequest, "端口必须在 1-65535 之间")
			return
		}
	}
	if req.HTTPPort == req.HTTPSPort {
		writeErr(w, http.StatusBadRequest, "HTTP 和 HTTPS 端口不能相同")
		return
	}
	id := r.PathValue("id")
	if !web.ValidNativePaths(req.Mode, req.NginxBin, req.NginxConfDir) {
		writeErr(w, http.StatusBadRequest, "Nginx 路径必须是无空白、无 .. 的规范绝对路径，且仅支持本机模式")
		return
	}
	e := &store.WebEnv{ServerID: id, Mode: req.Mode, BaseDir: req.BaseDir, HTTPPort: req.HTTPPort, HTTPSPort: req.HTTPSPort, NginxBin: req.NginxBin, NginxConfDir: req.NginxConfDir}
	if old, err := a.store.GetWebEnv(r.Context(), id); err == nil {
		e.CreatedAt = old.CreatedAt
	}
	if req.Mode == "native" {
		a.executeNativeSetup(w, r, e, req.AttemptID, req.Token, req.Confirmation)
		return
	}
	a.log.Info("web env setup", "server", id, "mode", req.Mode, "user", userFrom(r.Context()).Username)
	out := newNDJSON(w)
	err := a.web.SetupEnv(r.Context(), e, func(s string) { out.log(id, []byte(s+"\n")) })
	setupEnvDone(out, id, req.Mode, err)
	out.send(map[string]string{"type": "end"})
}

// setupEnvDone only adds a native setup diagnostic; shared stream schemas and
// Docker setup behavior are otherwise unchanged.
func setupEnvDone(out *ndjson, id, mode string, err error) {
	var diagnostic *web.NativeSetupDiagnostic
	if mode == "native" && errors.As(err, &diagnostic) {
		out.send(map[string]any{"type": "done", "server_id": id, "ok": false, "error": diagnostic.Error(), "setup_diagnostic": diagnostic})
		return
	}
	if mode == "native" && err != nil {
		out.send(map[string]any{"type": "done", "server_id": id, "ok": false, "error": "后续网站应用或重新加载未完成，请人工核查；不能据此确认已恢复原配置。"})
		return
	}
	out.done(id, err)
}

// ---- sites ----

type siteView struct {
	*store.Site
	ServerName string `json:"server_name"`
	Online     bool   `json:"online"`
	HTTPPort   int    `json:"http_port"`
	HTTPSPort  int    `json:"https_port"`
}

// listWebEnvs returns every server in the caller's org with its web environment (or null).
func (a *API) listWebEnvs(w http.ResponseWriter, r *http.Request) {
	servers, err := a.store.ListServersByOrg(r.Context(), a.actorFromRequest(r).OrgID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	type item struct {
		ServerID   string        `json:"server_id"`
		ServerName string        `json:"server_name"`
		Online     bool          `json:"online"`
		Env        *store.WebEnv `json:"env"`
	}
	out := make([]item, 0, len(servers))
	for _, s := range servers {
		it := item{ServerID: s.ID, ServerName: s.Name, Online: a.agentRouter().HostStatus(s.ID).Online}
		if e, err := a.store.GetWebEnv(r.Context(), s.ID); err == nil {
			it.Env = e
		}
		out = append(out, it)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) listSites(w http.ResponseWriter, r *http.Request) {
	orgID := a.actorFromRequest(r).OrgID
	sites, err := a.store.ListSites(r.Context(), r.URL.Query().Get("server_id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	servers, _ := a.store.ListServersByOrg(r.Context(), orgID)
	names := map[string]string{}
	for _, s := range servers {
		names[s.ID] = s.Name
	}
	envs := map[string]*store.WebEnv{}
	out := make([]siteView, 0, len(sites))
	for _, s := range sites {
		if normOrgID(s.OrgID) != normOrgID(orgID) {
			continue
		}
		v := siteView{Site: s, ServerName: names[s.ServerID], Online: a.agentRouter().HostStatus(s.ServerID).Online, HTTPPort: 80, HTTPSPort: 443}
		e, ok := envs[s.ServerID]
		if !ok {
			e, _ = a.store.GetWebEnv(r.Context(), s.ServerID)
			envs[s.ServerID] = e
		}
		if e != nil {
			v.HTTPPort, v.HTTPSPort = e.HTTPPort, e.HTTPSPort
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

type siteInput struct {
	ServerID          string                 `json:"server_id"`
	Domains           []string               `json:"domains"`
	Type              string                 `json:"type"`
	Config            store.SiteConfig       `json:"config"`
	AppInstanceID     string                 `json:"app_instance_id,omitempty"`
	RewritePreset     string                 `json:"rewrite_preset,omitempty"`
	RateLimit         *store.RateLimitConfig `json:"rate_limit,omitempty"`
	HotlinkProtection *store.HotlinkConfig   `json:"hotlink_protection,omitempty"`
	DefaultDocs       string                 `json:"default_docs,omitempty"`
	Comment           string                 `json:"comment,omitempty"`
}

func applySiteInputAdvancedFields(s *store.Site, in siteInput) {
	s.AppInstanceID = in.AppInstanceID
	if s.AppInstanceID == "" {
		s.AppInstanceID = in.Config.AppInstanceID
	}
	s.RewritePreset = in.RewritePreset
	if s.RewritePreset == "" {
		s.RewritePreset = in.Config.RewritePreset
	}
	s.DefaultDocs = in.DefaultDocs
	if s.DefaultDocs == "" {
		s.DefaultDocs = in.Config.DefaultDocs
	}
	s.RateLimit = in.RateLimit
	if s.RateLimit == nil {
		s.RateLimit = in.Config.RateLimit
	}
	s.HotlinkProtection = in.HotlinkProtection
	if s.HotlinkProtection == nil {
		s.HotlinkProtection = in.Config.HotlinkProtection
	}
}

// validateSite normalizes s and checks its domains against the server's
// other sites. Returns a structured httpkit.APIError on failure.
func (a *API) validateSite(r *http.Request, s *store.Site) *httpkit.APIError {
	e, err := a.store.GetWebEnv(r.Context(), s.ServerID)
	if err != nil {
		return httpkit.Conflict(web.ErrNoEnv.Error(), nil)
	}
	if err := web.Normalize(s, web.ResolveEnv(e)); err != nil {
		var ve *web.ValidationError
		if errors.As(err, &ve) {
			return httpkit.ValidationError(ve.Message, ve.Details)
		}
		return &httpkit.APIError{
			Status: http.StatusBadRequest,
			Detail: httpkit.ErrorDetail{Code: httpkit.CodeValidationError, Message: err.Error()},
		}
	}
	others, err := a.store.ListSites(r.Context(), s.ServerID)
	if err != nil {
		return httpkit.InternalError("internal error")
	}
	for _, o := range others {
		if o.ID == s.ID {
			continue
		}
		if o.Name == s.Name {
			return httpkit.Conflict("该服务器上已有网站 "+o.Domains[0], map[string]any{"domain": o.Domains[0]})
		}
		for _, d := range o.Domains {
			for _, nd := range s.Domains {
				if d == nd {
					return httpkit.Conflict("域名 "+d+" 已被网站 "+o.Domains[0]+" 使用", map[string]any{"domain": d})
				}
			}
		}
	}
	return nil
}

func (a *API) createSite(w http.ResponseWriter, r *http.Request) {
	var in siteInput
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	actorOrg := normOrgID(a.actorFromRequest(r).OrgID)
	if in.ServerID != "" && !a.serverBelongsToActor(r, in.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("target server does not belong to current organization"))
		return
	}
	s := &store.Site{OrgID: actorOrg, ServerID: in.ServerID, Domains: in.Domains, Type: in.Type, Config: in.Config, CertAutoRenew: true}
	applySiteInputAdvancedFields(s, in)
	if apiErr := a.resolveSiteAppInstance(r, s); apiErr != nil {
		httpkit.WriteError(w, r, apiErr)
		return
	}
	if apiErr := a.validateSite(r, s); apiErr != nil {
		httpkit.WriteError(w, r, apiErr)
		return
	}
	if err := a.store.SaveSite(r.Context(), s); err != nil {
		if errors.Is(err, store.ErrSiteDomainConflict) {
			httpkit.WriteError(w, r, httpkit.Conflict(err.Error(), nil))
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := a.web.Apply(r.Context(), s, ""); err != nil {
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
		defer cancel()
		var nerr *web.NginxError
		if !errors.As(err, &nerr) || !nerr.DiskRestored {
			_ = a.web.Remove(rollbackCtx, s, false)
		}
		_ = a.store.DeleteSite(rollbackCtx, s.ID)
		webErr(w, r, err)
		return
	}
	comment := strings.TrimSpace(in.Comment)
	if comment == "" {
		comment = "create site"
	}
	a.recordSiteConfigRevision(r, s, comment)
	a.auditSite(r, "create", s, "type", s.Type)
	writeJSON(w, http.StatusOK, s)
}

func (a *API) updateSite(w http.ResponseWriter, r *http.Request) {
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	var in siteInput
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	prev := *s
	s.Domains, s.Type, s.Config = in.Domains, in.Type, in.Config
	applySiteInputAdvancedFields(s, in)
	if apiErr := a.resolveSiteAppInstance(r, s); apiErr != nil {
		httpkit.WriteError(w, r, apiErr)
		return
	}
	if apiErr := a.validateSite(r, s); apiErr != nil {
		httpkit.WriteError(w, r, apiErr)
		return
	}
	if err := a.web.Apply(r.Context(), s, prev.Name); err != nil {
		webErr(w, r, err)
		return
	}
	if err := a.store.SaveSite(r.Context(), s); err != nil {
		if errors.Is(err, store.ErrSiteDomainConflict) {
			httpkit.WriteError(w, r, httpkit.Conflict(err.Error(), nil))
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	comment := strings.TrimSpace(in.Comment)
	if comment == "" {
		comment = "update site"
	}
	a.recordSiteConfigRevision(r, s, comment)
	a.auditSite(r, "update", s)
	writeJSON(w, http.StatusOK, s)
}

func (a *API) deleteSite(w http.ResponseWriter, r *http.Request) {
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	removeRoot := r.URL.Query().Get("remove_root") == "1"
	payload, _ := json.Marshal(map[string]any{"site_id": s.ID, "server_id": s.ServerID, "name": s.Name, "remove_root": removeRoot})
	if !a.EvaluateChangeGate(w, r, auditdomain.ChangeProposal{
		Action:       "sites.delete",
		ResourceType: "site",
		ResourceID:   strconv.FormatInt(s.ID, 10),
		Summary:      "Delete site " + s.Name,
		Payload:      payload,
	}) {
		return
	}
	if err := a.web.Remove(r.Context(), s, removeRoot); err != nil && !errors.Is(err, web.ErrNoEnv) {
		webErr(w, r, err)
		return
	}
	if err := a.store.DeleteSite(r.Context(), s.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.auditSite(r, "delete", s, "remove_root", removeRoot)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) siteConfig(w http.ResponseWriter, r *http.Request) {
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	conf, err := a.web.Config(r.Context(), s)
	if err != nil {
		webErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"config": conf})
}

func (a *API) siteLogs(w http.ResponseWriter, r *http.Request) {
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if n <= 0 || n > 5000 {
		n = 200
	}
	out, err := a.web.Logs(r.Context(), s, r.URL.Query().Get("kind"), n)
	if err != nil {
		webErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"log": out})
}

// ---- certificates ----

func (a *API) acmeSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"email": a.web.ACMEEmail(r.Context())})
}

func (a *API) issueCert(w http.ResponseWriter, r *http.Request) {
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	var req struct {
		Email           string `json:"email"`
		ChallengeType   string `json:"challenge_type"`
		DNSCredentialID string `json:"dns_credential_id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	challengeType := strings.ToLower(strings.TrimSpace(req.ChallengeType))
	if challengeType == "" {
		challengeType = "http-01"
	}
	switch challengeType {
	case "http-01":
		if err := web.CanUseHTTP01(s.Domains); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		a.auditSite(r, "issue-cert", s, "challenge", "http-01")
		out := newNDJSON(w)
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		defer cancel()
		observed, err := a.web.IssueWithObservation(ctx, s, req.Email, func(line string) { out.log(s.ServerID, []byte(line+"\n")) })
		finishSiteCertificateIssue(out, s.ServerID, err, observed)
	case "dns-01":
		if err := web.CanUseDNS01(s.Domains); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		credID := strings.TrimSpace(req.DNSCredentialID)
		if credID == "" {
			httpkit.WriteError(w, r, httpkit.ValidationError("DNS-01 验证必须指定 dns_credential_id", map[string]any{"field": "dns_credential_id"}))
			return
		}
		provider, apiErr := a.buildDNSProviderForIssue(r, credID)
		if apiErr != nil {
			httpkit.WriteError(w, r, apiErr)
			return
		}
		a.auditSite(r, "issue-cert", s, "challenge", "dns-01", "provider", provider.Name())
		out := newNDJSON(w)
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		defer cancel()
		observed, err := a.web.IssueDNS01WithObservation(ctx, s, req.Email, provider, credID, web.DNS01Options{}, func(line string) { out.log(s.ServerID, []byte(line+"\n")) })
		finishSiteCertificateIssue(out, s.ServerID, err, observed)
	default:
		httpkit.WriteError(w, r, httpkit.ValidationError("challenge_type 必须是 http-01 或 dns-01", map[string]any{"field": "challenge_type"}))
	}
}

func finishSiteCertificateIssue(out *ndjson, serverID string, err error, observations ...web.TLSObservation) {
	if err == nil {
		suffix := "未核验网站 HTTPS 或实际提供的证书。"
		if len(observations) == 1 {
			switch observations[0] {
			case web.TLSExpectedLeafObserved:
				suffix = "同一 Agent 的本机回环 TLS 握手观测到预期证书；未核验公网访问。"
			case web.TLSObservationUnknown:
				suffix = "本机回环未确认实际提供的证书；未核验公网访问。"
			}
		}
		out.log(serverID, []byte("证书登记保存操作未返回错误，Nginx 配置检查和重载命令均已返回成功；"+suffix+"\n"))
	}
	out.done(serverID, err)
	out.send(map[string]string{"type": "end"})
}

func (a *API) uploadCert(w http.ResponseWriter, r *http.Request) {
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	var req struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	missing, observed, err := a.web.Upload(r.Context(), s, req.Cert, req.Key)
	if err != nil {
		var ne *web.NginxError
		if errors.As(err, &ne) || errors.Is(err, web.ErrNoEnv) {
			webErr(w, r, err)
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	a.auditSite(r, "upload-cert", s)
	if missing == nil {
		missing = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"missing": missing, "tls_observation": observed})
}

func (a *API) deleteCert(w http.ResponseWriter, r *http.Request) {
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	if err := a.web.RemoveCert(r.Context(), s); err != nil {
		webErr(w, r, err)
		return
	}
	a.auditSite(r, "remove-cert", s)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) patchCert(w http.ResponseWriter, r *http.Request) {
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	var req struct {
		AutoRenew bool `json:"auto_renew"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.store.SetSiteCertAutoRenew(r.Context(), s.ID, req.AutoRenew); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "网站不存在")
		} else {
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
