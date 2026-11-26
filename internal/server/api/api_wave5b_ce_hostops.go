package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"opshub/internal/common/version"
	hostopsdomain "opshub/internal/modules/hostops/domain"
	nodedomain "opshub/internal/modules/node/domain"
	nodeinfra "opshub/internal/modules/node/infra"
	"opshub/internal/platform/batch"
	"opshub/internal/platform/httpkit"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
)

const (
	maxDistributeFileBytes = 16 << 20 // 16 MiB cap for cross-host distribution payloads
	maxDistributeTargets   = 100
)

func (a *API) sshNodeExecutor() *nodeinfra.SSHNodeExecutor {
	a.sshExecMu.Lock()
	defer a.sshExecMu.Unlock()
	if a.sshExec == nil && a.store != nil && a.box != nil {
		a.sshExec = nodeinfra.NewStoreSSHNodeExecutor(a.store, a.box)
	}
	return a.sshExec
}

func (a *API) wave5bNodeExecutor() nodedomain.NodeExecutor {
	if a.cfg.NodeExecutor != nil {
		return a.cfg.NodeExecutor
	}
	hubExec := nodeinfra.NewHubExecutor(a.agentRouter())
	if sshExec := a.sshNodeExecutor(); sshExec != nil && a.store != nil {
		return nodeinfra.NewDispatchingNodeExecutor(a.store, hubExec, sshExec)
	}
	return hubExec
}

func (a *API) registerWave5BCEHostOpsRoutes(mux *http.ServeMux) {
	// 1. Multi-Disk Partitions, Disk IO & Inode Monitoring (PRD 3.2)
	mux.Handle("GET /api/servers/{id}/disks", a.authed(a.wave5bServerDisks))

	// 2. System Packages & Security Patch Updates (PRD 3.6)
	mux.Handle("GET /api/servers/{id}/packages/updates", a.authed(a.wave5bListPackageUpdates))
	mux.Handle("POST /api/servers/{id}/packages/upgrade", a.authed(a.wave5bUpgradePackages))

	// 3. SSH Service Hardening (PRD 13.2)
	mux.Handle("GET /api/servers/{id}/ssh-hardening", a.authed(a.wave5bGetSSHHardening))
	mux.Handle("PUT /api/servers/{id}/ssh-hardening", a.authed(a.wave5bUpdateSSHHardening))
	mux.Handle("POST /api/servers/{id}/ssh-hardening/keys", a.authed(a.wave5bAddSSHKey))
	mux.Handle("DELETE /api/servers/{id}/ssh-hardening/keys", a.authed(a.wave5bDeleteSSHKey))
	mux.Handle("DELETE /api/servers/{id}/ssh-hardening/keys/{keyId}", a.authed(a.wave5bDeleteSSHKey))

	// 4. Fail2ban Brute-Force Protection (PRD 13.3)
	mux.Handle("GET /api/servers/{id}/fail2ban", a.authed(a.wave5bGetFail2ban))
	mux.Handle("PUT /api/servers/{id}/fail2ban/jails/{jail}", a.authed(a.wave5bUpdateFail2banJail))
	mux.Handle("POST /api/servers/{id}/fail2ban/ban", a.authed(a.wave5bBanFail2banIP))
	mux.Handle("POST /api/servers/{id}/fail2ban/unban", a.authed(a.wave5bUnbanFail2banIP))

	// 5. Agent Lifecycle, Diagnostics, Online Upgrade & Uninstall (PRD 2.3)
	mux.Handle("GET /api/agents/versions", a.authed(a.wave5bListAgentVersions))
	mux.Handle("GET /api/servers/{id}/agent/diagnose", a.authed(a.wave5bDiagnoseAgent))
	mux.Handle("POST /api/servers/{id}/agent/upgrade", a.authed(a.wave5bUpgradeAgent))
	mux.Handle("POST /api/agents/upgrade/batch", a.authed(a.wave5bBatchUpgradeAgents))
	mux.Handle("POST /api/servers/{id}/agent/uninstall", a.authed(a.wave5bUninstallAgent))

	// 6. Agentless SSH lightweight metrics poll trigger (PRD 2.4)
	mux.Handle("POST /api/servers/{id}/ssh/poll-metrics", a.authed(a.wave5bPollSSHMetrics))

	// 7. Cross-Host File Distribution (PRD 9.4-CE) & Terminal Snippets Library (PRD 10.2)
	mux.Handle("POST /api/files/distribute", a.authed(a.wave5bDistributeFiles))
	mux.Handle("GET /api/terminal/snippets", a.authed(a.wave5bListTerminalSnippets))
	mux.Handle("POST /api/terminal/snippets", a.authed(a.wave5bCreateTerminalSnippet))
	mux.Handle("PATCH /api/terminal/snippets/{sid}", a.authed(a.wave5bUpdateTerminalSnippet))
	mux.Handle("DELETE /api/terminal/snippets/{sid}", a.authed(a.wave5bDeleteTerminalSnippet))
}

func (a *API) writeWave5BHostOpsErr(w http.ResponseWriter, r *http.Request, err error) {
	var ve *hostopsdomain.ValidationError
	var ce *hostopsdomain.ConflictError
	var ae *hostopsdomain.ApprovalRequiredError
	switch {
	case errors.As(err, &ve):
		httpkit.WriteError(w, r, httpkit.ValidationError(ve.Message, ve.Details))
	case errors.As(err, &ce):
		httpkit.WriteError(w, r, httpkit.Conflict(ce.Message, ce.Details))
	case errors.As(err, &ae):
		httpkit.WriteError(w, r, httpkit.ApprovalRequired(ae.ProposalID, ae.Message, ae.Details))
	case errors.Is(err, hostopsdomain.ErrNotFound), errors.Is(err, store.ErrNotFound):
		httpkit.WriteError(w, r, httpkit.NotFound(err.Error()))
	case errors.Is(err, hostopsdomain.ErrForbidden), errors.Is(err, nodeinfra.ErrProtectedSSHPath):
		httpkit.WriteError(w, r, httpkit.Forbidden(err.Error()))
	case errors.Is(err, hostopsdomain.ErrAgentUnavailable), errors.Is(err, hub.ErrOffline), errors.Is(err, hub.ErrNoControl):
		httpkit.WriteError(w, r, &httpkit.APIError{
			Status: http.StatusServiceUnavailable,
			Detail: httpkit.ErrorDetail{Code: "AGENT_UNAVAILABLE", Message: err.Error()},
		})
	case errors.Is(err, hostopsdomain.ErrPreconditionFailed):
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
	default:
		httpkit.WriteError(w, r, httpkit.InternalError(err.Error()))
	}
}

func (a *API) requireOrgServer(w http.ResponseWriter, r *http.Request, id string) (*store.Server, bool) {
	if !nodedomain.ValidServerID(id) {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid server id", map[string]any{"server_id": id}))
		return nil, false
	}
	if a.store == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("store unavailable"))
		return nil, false
	}
	srv, err := a.store.GetServer(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		httpkit.WriteError(w, r, httpkit.NotFound("server not found"))
		return nil, false
	}
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to load server"))
		return nil, false
	}
	actorOrg := a.actorFromRequest(r).OrgID
	if actorOrg == "" {
		actorOrg = "default"
	}
	srvOrg := srv.OrgID
	if srvOrg == "" {
		srvOrg = "default"
	}
	if srvOrg != actorOrg {
		httpkit.WriteError(w, r, httpkit.NotFound("server not found"))
		return nil, false
	}
	return srv, true
}

// ---- 1. Multi-Disk Partitions, IO & Inodes (PRD 3.2) ----

var diskMetricRanges = map[string]time.Duration{
	"1h":  time.Hour,
	"6h":  6 * time.Hour,
	"24h": 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
}

func (a *API) wave5bServerDisks(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	id := r.PathValue("id")
	if _, ok := a.requireOrgServer(w, r, id); !ok {
		return
	}
	rangeKey := strings.TrimSpace(r.URL.Query().Get("range"))
	win, ok := diskMetricRanges[rangeKey]
	if !ok {
		rangeKey = "1h"
		win = time.Hour
	}
	mountFilter := strings.TrimSpace(r.URL.Query().Get("mount"))
	since := time.Now().UTC().Add(-win)

	history, err := a.store.QueryDiskMetrics(r.Context(), id, mountFilter, since)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to query disk metrics"))
		return
	}

	// Build current mounts snapshot: prefer live Agent heartbeat snapshot, else latest stored rows.
	var currentMounts []hub.DiskMount
	st := a.agentRouter().HostStatus(id)
	if st.Online && st.Metrics != nil && len(st.Metrics.DiskMounts) > 0 {
		for _, dm := range st.Metrics.DiskMounts {
			if mountFilter == "" || dm.MountPoint == mountFilter {
				currentMounts = append(currentMounts, dm)
			}
		}
	}
	if len(currentMounts) == 0 {
		latest, lerr := a.store.LatestDiskMetrics(r.Context(), id)
		if lerr == nil {
			for _, pt := range latest {
				if mountFilter != "" && pt.MountPoint != mountFilter {
					continue
				}
				currentMounts = append(currentMounts, hub.DiskMount{
					MountPoint:     pt.MountPoint,
					Device:         pt.Device,
					FSType:         pt.FSType,
					TotalBytes:     uint64(max(pt.TotalBytes, 0)),
					UsedBytes:      uint64(max(pt.UsedBytes, 0)),
					InodesTotal:    uint64(max(pt.InodesTotal, 0)),
					InodesUsed:     uint64(max(pt.InodesUsed, 0)),
					ReadBytesRate:  pt.ReadBytesRate,
					WriteBytesRate: pt.WriteBytesRate,
					ReadIOPS:       pt.ReadIOPS,
					WriteIOPS:      pt.WriteIOPS,
				})
			}
		}
	}
	if currentMounts == nil {
		currentMounts = []hub.DiskMount{}
	}

	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"server_id": id,
		"range":     rangeKey,
		"mounts":    currentMounts,
		"points":    history,
		"history":   history,
	})
}

// ---- 2. System Packages & Security Patches (PRD 3.6) ----

func (a *API) wave5bListPackageUpdates(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	id := r.PathValue("id")
	if _, ok := a.requireOrgServer(w, r, id); !ok {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	res, err := m.svc.ListPackageUpdates(r.Context(), id)
	if err != nil {
		a.writeWave5BHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (a *API) wave5bUpgradePackages(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	id := r.PathValue("id")
	if _, ok := a.requireOrgServer(w, r, id); !ok {
		return
	}
	var req hostopsdomain.PackageUpgradeRequest
	if err := readJSON(r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	// Pre-validate package names BEFORE switching response headers to NDJSON stream.
	if _, err := hostopsdomain.ValidatePackageList(req.Packages); err != nil {
		a.writeWave5BHostOpsErr(w, r, err)
		return
	}
	if len(req.Packages) == 0 && !req.SecurityOnly {
		httpkit.WriteError(w, r, httpkit.ValidationError("must specify at least one package or set security_only=true", nil))
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}

	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	emit := func(ev hostopsdomain.PackageUpgradeEvent) {
		_ = enc.Encode(ev)
		if flusher != nil {
			flusher.Flush()
		}
	}

	_, err := m.svc.UpgradePackages(r.Context(), a.hostopsActor(r), id, req, emit)
	if err != nil {
		// Emit final error frame if upgrade failed before emitting one.
		emit(hostopsdomain.PackageUpgradeEvent{Type: "error", Error: err.Error()})
	}
}

// ---- 3. SSH Service Hardening (PRD 13.2) ----

func (a *API) wave5bGetSSHHardening(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	id := r.PathValue("id")
	if _, ok := a.requireOrgServer(w, r, id); !ok {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	st, err := m.svc.GetSSHHardening(r.Context(), id)
	if err != nil {
		a.writeWave5BHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, st)
}

func (a *API) wave5bUpdateSSHHardening(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	id := r.PathValue("id")
	if _, ok := a.requireOrgServer(w, r, id); !ok {
		return
	}
	var req hostopsdomain.SSHHardeningUpdateRequest
	if err := readJSON(r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	res, err := m.svc.UpdateSSHHardening(r.Context(), a.hostopsActor(r), id, req)
	if err != nil {
		a.writeWave5BHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (a *API) wave5bAddSSHKey(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	id := r.PathValue("id")
	if _, ok := a.requireOrgServer(w, r, id); !ok {
		return
	}
	var req struct {
		PublicKey string `json:"public_key"`
		Key       string `json:"key"`
	}
	if err := readJSON(r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	rawKey := strings.TrimSpace(req.PublicKey)
	if rawKey == "" {
		rawKey = strings.TrimSpace(req.Key)
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	added, all, err := m.svc.AddSSHAuthorizedKey(r.Context(), a.hostopsActor(r), id, rawKey)
	if err != nil {
		a.writeWave5BHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, map[string]any{
		"key":             added,
		"authorized_keys": all,
	})
}

func (a *API) wave5bDeleteSSHKey(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	id := r.PathValue("id")
	if _, ok := a.requireOrgServer(w, r, id); !ok {
		return
	}
	keyRef := strings.TrimSpace(r.PathValue("keyId"))
	if keyRef == "" {
		keyRef = strings.TrimSpace(r.URL.Query().Get("id"))
	}
	if keyRef == "" {
		keyRef = strings.TrimSpace(r.URL.Query().Get("fingerprint"))
	}
	if keyRef == "" && r.Body != nil {
		var req struct {
			ID          string `json:"id"`
			Fingerprint string `json:"fingerprint"`
		}
		if err := readJSON(r, &req); err == nil {
			keyRef = strings.TrimSpace(req.ID)
			if keyRef == "" {
				keyRef = strings.TrimSpace(req.Fingerprint)
			}
		}
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	remaining, err := m.svc.RemoveSSHAuthorizedKey(r.Context(), a.hostopsActor(r), id, keyRef)
	if err != nil {
		a.writeWave5BHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"authorized_keys": remaining,
	})
}

// ---- 4. Fail2ban Brute-Force Protection (PRD 13.3) ----

func (a *API) wave5bGetFail2ban(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	id := r.PathValue("id")
	if _, ok := a.requireOrgServer(w, r, id); !ok {
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	st, err := m.svc.GetFail2banStatus(r.Context(), id)
	if err != nil {
		a.writeWave5BHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, st)
}

func (a *API) wave5bUpdateFail2banJail(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	id := r.PathValue("id")
	if _, ok := a.requireOrgServer(w, r, id); !ok {
		return
	}
	jail := r.PathValue("jail")
	var req hostopsdomain.Fail2banJailUpdateRequest
	if err := readJSON(r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	updated, err := m.svc.UpdateFail2banJail(r.Context(), a.hostopsActor(r), id, jail, req)
	if err != nil {
		a.writeWave5BHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (a *API) wave5bBanFail2banIP(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	id := r.PathValue("id")
	if _, ok := a.requireOrgServer(w, r, id); !ok {
		return
	}
	var req struct {
		Jail string `json:"jail"`
		IP   string `json:"ip"`
	}
	if err := readJSON(r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	if strings.TrimSpace(req.Jail) == "" {
		req.Jail = "sshd"
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	if err := m.svc.BanFail2banIP(r.Context(), a.hostopsActor(r), id, req.Jail, req.IP); err != nil {
		a.writeWave5BHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "jail": req.Jail, "ip": strings.TrimSpace(req.IP)})
}

func (a *API) wave5bUnbanFail2banIP(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	id := r.PathValue("id")
	if _, ok := a.requireOrgServer(w, r, id); !ok {
		return
	}
	var req struct {
		Jail string `json:"jail"`
		IP   string `json:"ip"`
	}
	if err := readJSON(r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	if strings.TrimSpace(req.Jail) == "" {
		req.Jail = "sshd"
	}
	m := a.ensureWave2HostOps()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("hostops unavailable"))
		return
	}
	if err := m.svc.UnbanFail2banIP(r.Context(), a.hostopsActor(r), id, req.Jail, req.IP); err != nil {
		a.writeWave5BHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "jail": req.Jail, "ip": strings.TrimSpace(req.IP)})
}

// ---- 5. Agent Lifecycle, Online Upgrade & Uninstall (PRD 2.3) ----

type agentVersionInfo struct {
	ServerID              string `json:"server_id"`
	Name                  string `json:"name"`
	Mode                  string `json:"mode"`
	Online                bool   `json:"online"`
	OS                    string `json:"os"`
	Arch                  string `json:"arch"`
	Platform              string `json:"platform"`
	CurrentVersion        string `json:"current_version"`
	TargetVersion         string `json:"target_version"`
	UpgradeAvailable      bool   `json:"upgrade_available"`
	BinaryAvailable       bool   `json:"binary_available"`
	ControlTunnelAttached bool   `json:"control_tunnel_attached"`
	MTLSEnabled           bool   `json:"mtls_enabled"`
	HeartbeatAt           int64  `json:"heartbeat_at,omitempty"`
	HeartbeatLatencyMs    int64  `json:"heartbeat_latency_ms,omitempty"`
}

func (a *API) agentBinaryForHost(host store.HostInfo) (filename, absPath, sha256Hex string, ok bool) {
	osName := strings.ToLower(strings.TrimSpace(host.OS))
	archName := strings.ToLower(strings.TrimSpace(host.Arch))
	if osName == "" {
		osName = "linux"
	}
	if archName == "" {
		archName = "amd64"
	}
	filename = fmt.Sprintf("opshub-agent-%s-%s", osName, archName)
	if !agentFileRe.MatchString(filename) || a.cfg.AgentDir == "" {
		return filename, "", "", false
	}
	absPath = filepath.Join(a.cfg.AgentDir, filename)
	f, err := os.Open(absPath)
	if err != nil {
		return filename, absPath, "", false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return filename, absPath, "", false
	}
	return filename, absPath, hex.EncodeToString(h.Sum(nil)), true
}

func (a *API) wave5bListAgentVersions(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	orgID := a.actorFromRequest(r).OrgID
	if orgID == "" {
		orgID = "default"
	}
	servers, err := a.store.ListServersByOrg(r.Context(), orgID)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to list servers"))
		return
	}
	router := a.agentRouter()
	nowMs := time.Now().UnixMilli()
	targetVer := version.Version

	items := make([]agentVersionInfo, 0, len(servers))
	for _, s := range servers {
		st := router.HostStatus(s.ID)
		_, _, _, binOK := a.agentBinaryForHost(s.Host)
		var hbAt, hbAge int64
		if st.Metrics != nil && st.Metrics.At > 0 {
			hbAt = st.Metrics.At
			hbAge = max(nowMs-hbAt, 0)
		}
		curVer := s.Host.AgentVersion
		upgradeAvail := s.Mode == "agent" && curVer != "" && targetVer != "" && curVer != targetVer
		items = append(items, agentVersionInfo{
			ServerID:              s.ID,
			Name:                  s.Name,
			Mode:                  s.Mode,
			Online:                st.Online,
			OS:                    s.Host.OS,
			Arch:                  s.Host.Arch,
			Platform:              s.Host.Platform,
			CurrentVersion:        curVer,
			TargetVersion:         targetVer,
			UpgradeAvailable:      upgradeAvail,
			BinaryAvailable:       binOK,
			ControlTunnelAttached: st.ControlTunnelAttached,
			MTLSEnabled:           s.MTLSEnabled,
			HeartbeatAt:           hbAt,
			HeartbeatLatencyMs:    hbAge,
		})
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"target_version": targetVer,
		"agents":         items,
	})
}

func (a *API) wave5bDiagnoseAgent(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	id := r.PathValue("id")
	srv, ok := a.requireOrgServer(w, r, id)
	if !ok {
		return
	}
	router := a.agentRouter()
	st := router.HostStatus(id)
	var hbAt, hbAge int64
	if st.Metrics != nil && st.Metrics.At > 0 {
		hbAt = st.Metrics.At
		hbAge = max(time.Now().UnixMilli()-hbAt, 0)
	}

	probeOK := false
	var probeLatencyMs int64
	probeErr := ""
	probeCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if res, err := a.wave5bNodeExecutor().Exec(probeCtx, id, nodedomain.ExecRequest{Command: "true"}); err == nil && res != nil && res.ExitCode == 0 {
		probeOK = true
		probeLatencyMs = time.Since(start).Milliseconds()
	} else if err != nil {
		probeErr = err.Error()
	} else if res != nil {
		probeErr = fmt.Sprintf("probe exited with code %d", res.ExitCode)
	}

	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"server_id":               srv.ID,
		"name":                    srv.Name,
		"mode":                    srv.Mode,
		"online":                  st.Online,
		"control_tunnel_attached": st.ControlTunnelAttached,
		"mtls_enabled":            srv.MTLSEnabled,
		"remote_addr":             st.RemoteAddr,
		"connected_at":            st.ConnectedAt,
		"heartbeat_at":            hbAt,
		"heartbeat_latency_ms":    hbAge,
		"current_version":         srv.Host.AgentVersion,
		"target_version":          version.Version,
		"upgrade_available":       srv.Mode == "agent" && srv.Host.AgentVersion != "" && srv.Host.AgentVersion != version.Version,
		"capabilities":            srv.Host.Capabilities,
		"exec_probe_ok":           probeOK,
		"exec_probe_latency_ms":   probeLatencyMs,
		"exec_probe_error":        probeErr,
	})
}

type agentUpgradeOutcome struct {
	ServerID       string `json:"server_id"`
	Status         string `json:"status"`
	DownloadURL    string `json:"download_url,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	Output         string `json:"output,omitempty"`
	Error          string `json:"error,omitempty"`
}

var (
	agentUpgradePollInterval = time.Second
	agentUpgradeWaitTimeout  = 90 * time.Second
)

const detachedAgentUpgradeScript = `set -e
bin=$(command -v opshub-agent || echo /usr/local/bin/opshub-agent)
st="$OPSHUB_UPGRADE_STATUS_FILE"
log="/var/log/opshub-agent-upgrade.log"
rm -f "$st" "$st.tmp"
run_body='out=$("$1" upgrade --url "$2" --sha256 "$3" --watchdog 30s 2>&1); rc=$?; printf "%s\n" "$out" >> "$5" 2>/dev/null || true; printf "%s\n%s\n" "$rc" "$out" > "$4.tmp" && mv -f "$4.tmp" "$4"'
if command -v systemd-run >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  unit="opshub-agent-upgrade-$(date +%s)-$$"
  systemd-run --no-block --quiet --unit="$unit" -- /bin/sh -c "$run_body" _ "$bin" "$OPSHUB_UPGRADE_URL" "$OPSHUB_UPGRADE_SHA256" "$st" "$log"
else
  nohup setsid /bin/sh -c "$run_body" _ "$bin" "$OPSHUB_UPGRADE_URL" "$OPSHUB_UPGRADE_SHA256" "$st" "$log" </dev/null >>"$log" 2>&1 &
fi
`

func newAgentUpgradeStatusPath() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "/tmp/opshub-agent-upgrade-" + hex.EncodeToString(b[:]) + ".status"
}

func parseDetachedUpgradeStatus(raw []byte) (int, string, error) {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return 1, "", errors.New("empty upgrade status file")
	}
	first, rest, _ := strings.Cut(text, "\n")
	rc, err := strconv.Atoi(strings.TrimSpace(first))
	if err != nil {
		return 1, text, fmt.Errorf("invalid upgrade exit code %q", first)
	}
	return rc, strings.TrimSpace(rest), nil
}

func (a *API) performAgentUpgrade(ctx context.Context, r *http.Request, srv *store.Server, customURL, customSHA string) (*agentUpgradeOutcome, error) {
	if srv.Mode != "agent" {
		return nil, &hostopsdomain.ValidationError{Message: "agent online upgrade is only supported for agent-mode hosts"}
	}
	dlURL := strings.TrimSpace(customURL)
	expSHA := strings.TrimSpace(customSHA)
	if dlURL == "" {
		filename, _, digest, ok := a.agentBinaryForHost(srv.Host)
		if !ok {
			return nil, &hostopsdomain.ValidationError{
				Message: fmt.Sprintf("agent binary %s is not available on control plane", filename),
				Details: map[string]any{"artifact": filename},
			}
		}
		dlURL = a.baseURL(r) + "/download/" + filename
		if expSHA == "" {
			expSHA = digest
		}
	}
	if expSHA == "" {
		return nil, &hostopsdomain.ValidationError{Message: "expected_sha256 is required for agent binary verification"}
	}

	exec := a.wave5bNodeExecutor()
	statusFile := newAgentUpgradeStatusPath()
	res, err := exec.Exec(ctx, srv.ID, nodedomain.ExecRequest{
		Command: "sh",
		Args:    []string{"-c", detachedAgentUpgradeScript},
		Env: map[string]string{
			"OPSHUB_UPGRADE_URL":         dlURL,
			"OPSHUB_UPGRADE_SHA256":      expSHA,
			"OPSHUB_UPGRADE_STATUS_FILE": statusFile,
		},
	})
	if err != nil {
		// If the host was unreachable before dispatch, fail immediately.
		// Otherwise the agent may have already restarted mid-stream; continue
		// polling for reconnect + status receipt below.
		if errors.Is(err, hub.ErrOffline) || errors.Is(err, hub.ErrNoControl) || errors.Is(err, hostopsdomain.ErrAgentUnavailable) {
			return &agentUpgradeOutcome{
				ServerID:       srv.ID,
				Status:         "failed",
				DownloadURL:    dlURL,
				ExpectedSHA256: expSHA,
				Error:          err.Error(),
			}, err
		}
	} else if res != nil && res.ExitCode != 0 {
		combined := strings.TrimSpace(string(res.Stdout) + "\n" + string(res.Stderr))
		return &agentUpgradeOutcome{
			ServerID:       srv.ID,
			Status:         "rolled_back_or_failed",
			DownloadURL:    dlURL,
			ExpectedSHA256: expSHA,
			Output:         combined,
			Error:          fmt.Sprintf("upgrade dispatch exited %d", res.ExitCode),
		}, fmt.Errorf("agent upgrade dispatch failed (exit %d): %s", res.ExitCode, combined)
	}

	pollInterval := agentUpgradePollInterval
	if pollInterval <= 0 {
		pollInterval = time.Second
	}
	waitTimeout := agentUpgradeWaitTimeout
	if waitTimeout <= 0 {
		waitTimeout = 90 * time.Second
	}
	deadline := time.Now().Add(waitTimeout)
	var lastReadErr error

	for {
		readCtx, cancel := context.WithTimeout(ctx, min(5*time.Second, max(pollInterval*2, time.Second)))
		rawStatus, _, rerr := exec.ReadFile(readCtx, srv.ID, statusFile, 64*1024)
		cancel()
		if rerr == nil && len(strings.TrimSpace(string(rawStatus))) > 0 {
			cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = exec.Remove(cleanCtx, srv.ID, []string{statusFile})
			cleanCancel()

			rc, output, perr := parseDetachedUpgradeStatus(rawStatus)
			if perr != nil || rc != 0 {
				errText := fmt.Sprintf("upgrade command exited %d", rc)
				if perr != nil {
					errText = perr.Error()
				}
				return &agentUpgradeOutcome{
					ServerID:       srv.ID,
					Status:         "rolled_back_or_failed",
					DownloadURL:    dlURL,
					ExpectedSHA256: expSHA,
					Output:         output,
					Error:          errText,
				}, fmt.Errorf("agent upgrade failed (%s): %s", errText, output)
			}
			return &agentUpgradeOutcome{
				ServerID:       srv.ID,
				Status:         "upgraded",
				DownloadURL:    dlURL,
				ExpectedSHA256: expSHA,
				Output:         output,
			}, nil
		}
		lastReadErr = rerr
		if time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return &agentUpgradeOutcome{
				ServerID:       srv.ID,
				Status:         "failed",
				DownloadURL:    dlURL,
				ExpectedSHA256: expSHA,
				Error:          ctx.Err().Error(),
			}, ctx.Err()
		case <-time.After(pollInterval):
		}
	}

	errMsg := "timed out waiting for agent upgrade completion"
	if lastReadErr != nil {
		errMsg = fmt.Sprintf("%s: %v", errMsg, lastReadErr)
	}
	return &agentUpgradeOutcome{
		ServerID:       srv.ID,
		Status:         "failed",
		DownloadURL:    dlURL,
		ExpectedSHA256: expSHA,
		Error:          errMsg,
	}, errors.New(errMsg)
}

func (a *API) wave5bUpgradeAgent(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	id := r.PathValue("id")
	srv, ok := a.requireOrgServer(w, r, id)
	if !ok {
		return
	}
	var req struct {
		DownloadURL    string `json:"download_url,omitempty"`
		ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := readJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
			return
		}
	}
	outcome, err := a.performAgentUpgrade(r.Context(), r, srv, req.DownloadURL, req.ExpectedSHA256)
	if err != nil {
		var ve *hostopsdomain.ValidationError
		if errors.As(err, &ve) {
			httpkit.WriteError(w, r, httpkit.ValidationError(ve.Message, ve.Details))
			return
		}
		if outcome != nil {
			httpkit.WriteJSON(w, http.StatusBadGateway, outcome)
			return
		}
		a.writeWave5BHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, outcome)
}

func (a *API) wave5bBatchUpgradeAgents(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	var req struct {
		ServerIDs   []string `json:"server_ids"`
		Concurrency int      `json:"concurrency,omitempty"`
	}
	if err := readJSON(r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	if len(req.ServerIDs) == 0 || len(req.ServerIDs) > maxDistributeTargets {
		httpkit.WriteError(w, r, httpkit.ValidationError("server_ids must contain between 1 and 100 host IDs", nil))
		return
	}
	orgID := a.actorFromRequest(r).OrgID
	if orgID == "" {
		orgID = "default"
	}

	// Per-host resource-group RBAC check (P2-1): reject if caller lacks hosts:write on any target host.
	for _, hostID := range req.ServerIDs {
		srv, err := a.store.GetServer(r.Context(), hostID)
		if err != nil {
			continue
		}
		srvOrg := srv.OrgID
		if srvOrg == "" {
			srvOrg = "default"
		}
		if srvOrg == orgID && !a.wave5aHasPermission(r, "hosts", "write", hostID) {
			httpkit.WriteError(w, r, httpkit.Forbidden("forbidden: caller lacks hosts:write permission for target host "+hostID))
			return
		}
	}

	results := batch.Run(r.Context(), req.ServerIDs, batch.Options{
		Concurrency: req.Concurrency,
		PerHostTTL:  90 * time.Second,
	}, func(hctx context.Context, hostID string) (*agentUpgradeOutcome, error) {
		srv, err := a.store.GetServer(hctx, hostID)
		if err != nil {
			return &agentUpgradeOutcome{ServerID: hostID, Status: "failed", Error: "server not found"}, err
		}
		srvOrg := srv.OrgID
		if srvOrg == "" {
			srvOrg = "default"
		}
		if srvOrg != orgID {
			return &agentUpgradeOutcome{ServerID: hostID, Status: "failed", Error: "server not found"}, store.ErrNotFound
		}
		return a.performAgentUpgrade(hctx, r, srv, "", "")
	})

	succeeded, failed := 0, 0
	for _, res := range results {
		if res.Err == nil {
			succeeded++
		} else {
			failed++
		}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"total":     len(results),
		"succeeded": succeeded,
		"failed":    failed,
		"results":   results,
	})
}

func (a *API) wave5bUninstallAgent(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	id := r.PathValue("id")
	srv, ok := a.requireOrgServer(w, r, id)
	if !ok {
		return
	}
	var req struct {
		ConfirmTarget string `json:"confirm_target"`
	}
	if err := readJSON(r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	confirm := strings.TrimSpace(req.ConfirmTarget)
	if confirm == "" || (confirm != srv.Name && confirm != srv.ID) {
		httpkit.WriteError(w, r, httpkit.ValidationError(
			fmt.Sprintf("L2 confirmation required: confirm_target must match server name %q or id %q", srv.Name, srv.ID),
			map[string]any{"expected_name": srv.Name, "expected_id": srv.ID},
		))
		return
	}

	// Best-effort remote cleanup of systemd unit and agent binary while still connected.
	remoteCleaned := false
	if srv.Mode == "agent" {
		uninstallScript := `set +e
systemctl stop opshub-agent 2>/dev/null || true
systemctl disable opshub-agent 2>/dev/null || true
rm -f /etc/systemd/system/opshub-agent.service
systemctl daemon-reload 2>/dev/null || true
rm -f /usr/local/bin/opshub-agent /usr/local/bin/opshub-agent.prev
rm -rf /etc/opshub`
		cleanCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		if res, err := a.wave5bNodeExecutor().Exec(cleanCtx, id, nodedomain.ExecRequest{
			Command: "sh",
			Args:    []string{"-c", uninstallScript},
		}); err == nil && res != nil && res.ExitCode == 0 {
			remoteCleaned = true
		}
		cancel()
	}

	// Revoke active mTLS leaf certificate if present.
	if srv.ActiveCertSHA256 != "" {
		_ = a.store.RevokeAgentCertificate(r.Context(), srv.ActiveCertSHA256, "agent_uninstalled")
	}
	a.agentRouter().Disconnect(id)
	if err := a.store.DeleteServer(r.Context(), id); err != nil && !errors.Is(err, store.ErrNotFound) {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to delete server record"))
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"server_id":      id,
		"remote_cleaned": remoteCleaned,
		"cert_revoked":   srv.ActiveCertSHA256 != "",
	})
}

// ---- 6. Agentless SSH Metrics Polling (PRD 2.4) ----

func (a *API) wave5bPollSSHMetrics(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	id := r.PathValue("id")
	srv, ok := a.requireOrgServer(w, r, id)
	if !ok {
		return
	}
	if srv.Mode != "ssh" {
		httpkit.WriteError(w, r, httpkit.ValidationError("SSH metrics polling is only for mode=ssh hosts", nil))
		return
	}
	sshExec := a.sshNodeExecutor()
	if sshExec == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("SSH executor unavailable"))
		return
	}
	m, disks, err := sshExec.CollectMetrics(r.Context(), id)
	if err != nil {
		a.writeWave5BHostOpsErr(w, r, err)
		return
	}
	if len(disks) > 0 {
		for i := range disks {
			disks[i].OrgID = srv.OrgID
		}
		_ = a.store.InsertDiskMetrics(r.Context(), id, disks)
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"server_id": id,
		"metrics":   m,
		"disks":     disks,
	})
}

// ---- 7A. Cross-Host File Distribution (PRD 9.4-CE) ----

type distributeHostOutcome struct {
	ServerID     string `json:"server_id"`
	Status       string `json:"status"` // "ok" | "failed"
	Path         string `json:"path"`
	SHA256       string `json:"sha256,omitempty"`
	Verified     bool   `json:"verified"`
	BytesWritten int    `json:"bytes_written,omitempty"`
	Error        string `json:"error,omitempty"`
}

func (a *API) wave5bDistributeFiles(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	var req struct {
		TargetServerIDs []string `json:"target_server_ids"`
		DestinationPath string   `json:"destination_path"`
		Content         *string  `json:"content,omitempty"`
		ContentBase64   string   `json:"content_base64,omitempty"`
		SourceServerID  string   `json:"source_server_id,omitempty"`
		SourcePath      string   `json:"source_path,omitempty"`
		Mode            string   `json:"mode,omitempty"`
		Overwrite       *bool    `json:"overwrite,omitempty"`
		Concurrency     int      `json:"concurrency,omitempty"`
	}
	if err := readJSON(r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	if len(req.TargetServerIDs) == 0 || len(req.TargetServerIDs) > maxDistributeTargets {
		httpkit.WriteError(w, r, httpkit.ValidationError("target_server_ids must contain between 1 and 100 hosts", nil))
		return
	}
	destPath := strings.TrimSpace(req.DestinationPath)
	if destPath == "" || !strings.HasPrefix(destPath, "/") {
		httpkit.WriteError(w, r, httpkit.ValidationError("destination_path must be an absolute path", nil))
		return
	}
	// Reject protected system paths immediately with 403 FORBIDDEN (QA TC-W6-007).
	if err := nodeinfra.CheckProtectedPath(destPath); err != nil {
		httpkit.WriteError(w, r, httpkit.Forbidden(err.Error()))
		return
	}
	destPath = path.Clean(destPath)

	modeVal := uint32(0o644)
	if mStr := strings.TrimSpace(req.Mode); mStr != "" {
		parsed, err := strconv.ParseUint(mStr, 8, 32)
		if err != nil || parsed > 0o7777 {
			httpkit.WriteError(w, r, httpkit.ValidationError("invalid octal file mode", map[string]any{"mode": mStr}))
			return
		}
		modeVal = uint32(parsed)
	}
	overwrite := true
	if req.Overwrite != nil {
		overwrite = *req.Overwrite
	}

	exec := a.wave5bNodeExecutor()
	orgID := a.actorFromRequest(r).OrgID
	if orgID == "" {
		orgID = "default"
	}

	var payload []byte
	switch {
	case req.ContentBase64 != "":
		b, err := base64.StdEncoding.DecodeString(req.ContentBase64)
		if err != nil {
			httpkit.WriteError(w, r, httpkit.ValidationError("invalid content_base64 payload", nil))
			return
		}
		payload = b
	case req.Content != nil:
		payload = []byte(*req.Content)
	case strings.TrimSpace(req.SourceServerID) != "" && strings.TrimSpace(req.SourcePath) != "":
		srcID := strings.TrimSpace(req.SourceServerID)
		if _, ok := a.requireOrgServer(w, r, srcID); !ok {
			return
		}
		if !a.wave5aHasPermission(r, "hosts", "read", srcID) {
			httpkit.WriteError(w, r, httpkit.Forbidden("forbidden: caller lacks hosts:read permission for source host "+srcID))
			return
		}
		b, _, err := exec.ReadFile(r.Context(), srcID, strings.TrimSpace(req.SourcePath), maxDistributeFileBytes)
		if err != nil {
			a.writeWave5BHostOpsErr(w, r, err)
			return
		}
		payload = b
	default:
		httpkit.WriteError(w, r, httpkit.ValidationError("must provide content, content_base64, or source_server_id+source_path", nil))
		return
	}

	if len(payload) > maxDistributeFileBytes {
		httpkit.WriteError(w, r, httpkit.ValidationError(fmt.Sprintf("file exceeds maximum distribution size (%d bytes)", maxDistributeFileBytes), nil))
		return
	}

	// Per-host resource-group RBAC check (P2-1): prevent smuggling out-of-scope hosts into target_server_ids.
	for _, hostID := range req.TargetServerIDs {
		srv, err := a.store.GetServer(r.Context(), hostID)
		if err != nil {
			continue
		}
		srvOrg := srv.OrgID
		if srvOrg == "" {
			srvOrg = "default"
		}
		if srvOrg == orgID && !a.wave5aHasPermission(r, "hosts", "write", hostID) {
			httpkit.WriteError(w, r, httpkit.Forbidden("forbidden: caller lacks hosts:write permission for target host "+hostID))
			return
		}
	}

	sum := sha256.Sum256(payload)
	expectedSHA := hex.EncodeToString(sum[:])

	results := batch.Run(r.Context(), req.TargetServerIDs, batch.Options{
		Concurrency: req.Concurrency,
		PerHostTTL:  60 * time.Second,
	}, func(hctx context.Context, hostID string) (*distributeHostOutcome, error) {
		srv, err := a.store.GetServer(hctx, hostID)
		if err != nil {
			return &distributeHostOutcome{ServerID: hostID, Status: "failed", Path: destPath, Error: "server not found"}, err
		}
		srvOrg := srv.OrgID
		if srvOrg == "" {
			srvOrg = "default"
		}
		if srvOrg != orgID {
			return &distributeHostOutcome{ServerID: hostID, Status: "failed", Path: destPath, Error: "server not found"}, store.ErrNotFound
		}
		if _, err := exec.WriteFile(hctx, hostID, destPath, payload, modeVal, overwrite); err != nil {
			return &distributeHostOutcome{ServerID: hostID, Status: "failed", Path: destPath, Error: err.Error()}, err
		}
		// Compute & verify SHA-256 on target host: try sha256sum/shasum via Exec, fallback to ReadFile verification.
		remoteSHA := ""
		if out, eerr := exec.Exec(hctx, hostID, nodedomain.ExecRequest{
			Command: "sh",
			Args:    []string{"-c", `if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'; fi`, "--", destPath},
		}); eerr == nil && out != nil && out.ExitCode == 0 {
			cand := strings.ToLower(strings.TrimSpace(string(out.Stdout)))
			if len(cand) == 64 {
				remoteSHA = cand
			}
		}
		if remoteSHA == "" {
			if readBack, _, rerr := exec.ReadFile(hctx, hostID, destPath, int64(len(payload))+1024); rerr == nil {
				rbSum := sha256.Sum256(readBack)
				remoteSHA = hex.EncodeToString(rbSum[:])
			}
		}
		verified := strings.EqualFold(remoteSHA, expectedSHA)
		if !verified {
			err := fmt.Errorf("sha256 verification failed: expected %s got %s", expectedSHA, remoteSHA)
			return &distributeHostOutcome{
				ServerID:     hostID,
				Status:       "failed",
				Path:         destPath,
				SHA256:       remoteSHA,
				Verified:     false,
				BytesWritten: len(payload),
				Error:        err.Error(),
			}, err
		}
		return &distributeHostOutcome{
			ServerID:     hostID,
			Status:       "ok",
			Path:         destPath,
			SHA256:       remoteSHA,
			Verified:     true,
			BytesWritten: len(payload),
		}, nil
	})

	succeeded, failed := 0, 0
	allVerified := len(results) > 0
	for _, res := range results {
		if res.Err == nil && res.Value != nil && res.Value.Verified {
			succeeded++
		} else {
			failed++
			allVerified = false
		}
	}

	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"destination_path": destPath,
		"expected_sha256":  expectedSHA,
		"size_bytes":       len(payload),
		"total":            len(results),
		"succeeded":        succeeded,
		"failed":           failed,
		"all_verified":     allVerified,
		"results":          results,
	})
}

// ---- 7B. Terminal Snippets Library (PRD 10.2) ----

func (a *API) wave5bListTerminalSnippets(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	orgID := a.actorFromRequest(r).OrgID
	cat := r.URL.Query().Get("category")
	q := r.URL.Query().Get("q")
	items, err := a.store.ListTerminalSnippets(r.Context(), orgID, cat, q)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to list terminal snippets"))
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"snippets": items,
	})
}

func (a *API) wave5bCreateTerminalSnippet(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	var req struct {
		Name        string `json:"name"`
		Category    string `json:"category"`
		Command     string `json:"command"`
		Description string `json:"description"`
	}
	if err := readJSON(r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Category = strings.TrimSpace(req.Category)
	req.Command = strings.TrimSpace(req.Command)
	req.Description = strings.TrimSpace(req.Description)
	if req.Name == "" || len(req.Name) > 80 {
		httpkit.WriteError(w, r, httpkit.ValidationError("snippet name must be 1-80 characters", nil))
		return
	}
	if req.Command == "" || len(req.Command) > 4096 {
		httpkit.WriteError(w, r, httpkit.ValidationError("snippet command must be 1-4096 characters", nil))
		return
	}
	if len(req.Category) > 40 {
		httpkit.WriteError(w, r, httpkit.ValidationError("snippet category must be <= 40 characters", nil))
		return
	}
	if len(req.Description) > 256 {
		httpkit.WriteError(w, r, httpkit.ValidationError("snippet description must be <= 256 characters", nil))
		return
	}

	actor := a.actorFromRequest(r)
	created, err := a.store.CreateTerminalSnippet(r.Context(), store.TerminalSnippet{
		OrgID:       actor.OrgID,
		Name:        req.Name,
		Category:    req.Category,
		Command:     req.Command,
		Description: req.Description,
		CreatedBy:   actor.Username,
	})
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to create terminal snippet"))
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (a *API) wave5bUpdateTerminalSnippet(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	sid := strings.TrimSpace(r.PathValue("sid"))
	var req struct {
		Name        *string `json:"name,omitempty"`
		Category    *string `json:"category,omitempty"`
		Command     *string `json:"command,omitempty"`
		Description *string `json:"description,omitempty"`
	}
	if err := readJSON(r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	if req.Name != nil {
		v := strings.TrimSpace(*req.Name)
		if v == "" || len(v) > 80 {
			httpkit.WriteError(w, r, httpkit.ValidationError("snippet name must be 1-80 characters", nil))
			return
		}
		req.Name = &v
	}
	if req.Command != nil {
		v := strings.TrimSpace(*req.Command)
		if v == "" || len(v) > 4096 {
			httpkit.WriteError(w, r, httpkit.ValidationError("snippet command must be 1-4096 characters", nil))
			return
		}
		req.Command = &v
	}
	if req.Category != nil {
		v := strings.TrimSpace(*req.Category)
		if len(v) > 40 {
			httpkit.WriteError(w, r, httpkit.ValidationError("snippet category must be <= 40 characters", nil))
			return
		}
		req.Category = &v
	}
	if req.Description != nil {
		v := strings.TrimSpace(*req.Description)
		if len(v) > 256 {
			httpkit.WriteError(w, r, httpkit.ValidationError("snippet description must be <= 256 characters", nil))
			return
		}
		req.Description = &v
	}

	updated, err := a.store.UpdateTerminalSnippet(r.Context(), a.actorFromRequest(r).OrgID, sid, req.Name, req.Category, req.Command, req.Description)
	if errors.Is(err, store.ErrNotFound) {
		httpkit.WriteError(w, r, httpkit.NotFound("terminal snippet not found"))
		return
	}
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to update terminal snippet"))
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (a *API) wave5bDeleteTerminalSnippet(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	sid := strings.TrimSpace(r.PathValue("sid"))
	err := a.store.DeleteTerminalSnippet(r.Context(), a.actorFromRequest(r).OrgID, sid)
	if errors.Is(err, store.ErrNotFound) {
		httpkit.WriteError(w, r, httpkit.NotFound("terminal snippet not found"))
		return
	}
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to delete terminal snippet"))
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
