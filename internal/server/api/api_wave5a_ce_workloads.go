package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	agentv1 "opshub/gen/opshub/agent/v1"
	identitydomain "opshub/internal/modules/identity/domain"
	"opshub/internal/platform/httpkit"
	"opshub/internal/server/apps"
	"opshub/internal/server/backup"
	"opshub/internal/server/database"
	"opshub/internal/server/docker"
	"opshub/internal/server/remote"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

// registerWave5ACEWorkloadsRoutes mounts all Wave 5A CE 1.1 Workload endpoints.
// Every single route enforces authentication (a.authed) and RBAC (a.authorizeRequest).
func (a *API) registerWave5ACEWorkloadsRoutes(mux *http.ServeMux) {
	// ---- 1. Docker CE P1: Single Container Create/Recreate, Networks, Volumes, Registries, Image Export/Import ----
	mux.Handle("POST /api/servers/{id}/docker/containers", a.authed(a.wave5aDockerCreateContainer))
	mux.Handle("POST /api/servers/{id}/docker/containers/{cid}/recreate", a.authed(a.wave5aDockerRecreateContainer))

	mux.Handle("GET /api/servers/{id}/docker/networks", a.authed(a.wave5aDockerListNetworks))
	mux.Handle("POST /api/servers/{id}/docker/networks", a.authed(a.wave5aDockerCreateNetwork))
	mux.Handle("DELETE /api/servers/{id}/docker/networks/{nid}", a.authed(a.wave5aDockerRemoveNetwork))

	mux.Handle("GET /api/servers/{id}/docker/volumes", a.authed(a.wave5aDockerListVolumes))
	mux.Handle("POST /api/servers/{id}/docker/volumes", a.authed(a.wave5aDockerCreateVolume))
	mux.Handle("DELETE /api/servers/{id}/docker/volumes/{name}", a.authed(a.wave5aDockerRemoveVolume))
	mux.Handle("POST /api/servers/{id}/docker/volumes/prune", a.authed(a.wave5aDockerPruneVolumes))

	mux.Handle("GET /api/docker/registries", a.authed(a.wave5aListDockerRegistries))
	mux.Handle("POST /api/docker/registries", a.authed(a.wave5aCreateDockerRegistry))
	mux.Handle("PATCH /api/docker/registries/{rid}", a.authed(a.wave5aUpdateDockerRegistry))
	mux.Handle("DELETE /api/docker/registries/{rid}", a.authed(a.wave5aDeleteDockerRegistry))

	mux.Handle("GET /api/servers/{id}/docker/images/export", a.authed(a.wave5aDockerExportImage))
	mux.Handle("POST /api/servers/{id}/docker/images/import", a.authed(a.wave5aDockerImportImage))

	// ---- 2. App Store Ledger & Anti-SSRF Online Catalog Sync ----
	mux.Handle("GET /api/apps/installed", a.authed(a.wave5aListInstalledApps))
	mux.Handle("POST /api/apps/installed/{id}/upgrade", a.authed(a.wave5aUpgradeInstalledApp))
	mux.Handle("PATCH /api/apps/installed/{id}", a.authed(a.wave5aUpdateInstalledApp))
	mux.Handle("DELETE /api/apps/installed/{id}", a.authed(a.wave5aDeleteInstalledApp))
	mux.Handle("POST /api/apps/catalog/sync", a.authed(a.wave5aSyncAppCatalog))

	// ---- 3. Database CE P1: SQL Console, Schema Explorer, MongoDB Users, Redis SCAN Browser, Metrics & Slow Logs ----
	mux.Handle("POST /api/db/instances/{iid}/query", a.authed(a.wave5aDBQueryConsole))
	mux.Handle("GET /api/db/instances/{iid}/databases/{db}/tables", a.authed(a.wave5aDBListTables))
	mux.Handle("GET /api/db/instances/{iid}/databases/{db}/tables/{table}/columns", a.authed(a.wave5aDBListTableColumns))
	mux.Handle("POST /api/db/instances/{iid}/users", a.authed(a.wave5aDBCreateUser))
	mux.Handle("GET /api/db/instances/{iid}/redis/keys", a.authed(a.wave5aRedisKeysBrowse))
	mux.Handle("PUT /api/db/instances/{iid}/redis/keys", a.authed(a.wave5aRedisKeysSet))
	mux.Handle("DELETE /api/db/instances/{iid}/redis/keys", a.authed(a.wave5aRedisKeysDelete))
	mux.Handle("GET /api/db/instances/{iid}/metrics", a.authed(a.wave5aDBMetrics))
	mux.Handle("GET /api/db/instances/{iid}/slow-logs", a.authed(a.wave5aDBSlowLogs))

	// ---- 4. Site Live Logs & Full-Site One-Click Backup/Restore ----
	mux.Handle("GET /api/sites/{sid}/logs/stream", a.authed(a.wave5aSiteLogsStream))
	mux.Handle("POST /api/sites/{sid}/logs/rotate", a.authed(a.wave5aSiteLogsRotate))
	mux.Handle("POST /api/sites/{sid}/backup", a.authed(a.wave5aSiteBackup))
	mux.Handle("POST /api/sites/{sid}/restore", a.authed(a.wave5aSiteRestore))
}

func (a *API) wave5aHasPermission(r *http.Request, resource, action, hostID string) bool {
	actor := a.actorFromRequest(r)
	if actor.OrgID == "" {
		return false
	}
	auth := identitydomain.Authorizer(identitydomain.NewCEAuthorizer())
	if w1 := a.ensureWave1(); w1 != nil {
		auth = w1.identitySvc.Authorizer()
	}
	var groupID string
	permOrgID := actor.OrgID
	if hostID != "" && a.store != nil {
		srv, err := a.store.GetServer(r.Context(), hostID)
		if err == nil && srv != nil {
			srvOrg := srv.OrgID
			if srvOrg == "" {
				srvOrg = identitydomain.DefaultOrgID
			}
			if srvOrg != actor.OrgID {
				return false
			}
			permOrgID = srvOrg
			groupID = srv.GroupID
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return false
		}
	}
	return auth.Authorize(r.Context(), actor, identitydomain.Permission{
		OrgID:    permOrgID,
		GroupID:  groupID,
		HostID:   hostID,
		Resource: resource,
		Action:   action,
	}) == nil
}

func (a *API) resolveRegistryAuthHeader(ctx context.Context, orgID, imageRef, registryID string) string {
	if a.store == nil {
		return ""
	}
	var reg *store.DockerRegistry
	var pw string
	var err error
	if strings.TrimSpace(registryID) != "" {
		reg, err = a.store.GetDockerRegistry(ctx, orgID, strings.TrimSpace(registryID))
		if err == nil && reg != nil {
			pw, err = a.store.DecryptDockerRegistryPassword(reg)
		}
	} else {
		reg, pw, err = a.store.MatchDockerRegistry(ctx, orgID, imageRef)
	}
	if err != nil || reg == nil || (reg.Username == "" && pw == "") {
		return ""
	}
	hdr, err := docker.RegistryAuthHeader(reg.ServerURL, reg.Username, pw, reg.Email)
	if err != nil {
		return ""
	}
	return hdr
}

// ============================================================================
// 1. Docker CE P1 Handlers
// ============================================================================

func (a *API) wave5aDockerCreateContainer(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	var req struct {
		docker.CreateContainerRequest
		RegistryID string `json:"registry_id,omitempty"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	authHeader := a.resolveRegistryAuthHeader(r.Context(), a.actorFromRequest(r).OrgID, req.Image, req.RegistryID)
	res, err := d.CreateContainer(r.Context(), req.CreateContainerRequest, authHeader)
	if err != nil {
		var apiErr *docker.APIError
		if errors.As(err, &apiErr) || errors.Is(err, docker.ErrUnavailable) {
			dockerErr(w, err)
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.auditDocker(r, "create-container", "container", res.ID, "image", req.Image)
	writeJSON(w, http.StatusCreated, res)
}

func (a *API) wave5aDockerRecreateContainer(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	var req struct {
		docker.RecreateContainerRequest
		RegistryID string `json:"registry_id,omitempty"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	authHeader := a.resolveRegistryAuthHeader(r.Context(), a.actorFromRequest(r).OrgID, req.Image, req.RegistryID)
	res, err := d.RecreateContainer(r.Context(), r.PathValue("cid"), req.RecreateContainerRequest, authHeader)
	if err != nil {
		var apiErr *docker.APIError
		if errors.As(err, &apiErr) || errors.Is(err, docker.ErrUnavailable) {
			dockerErr(w, err)
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.auditDocker(r, "recreate-container", "old_id", res.OldID, "new_id", res.NewID, "image", res.Image)
	writeJSON(w, http.StatusOK, res)
}

func (a *API) wave5aDockerListNetworks(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "read") {
		return
	}
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	nets, err := d.Networks(r.Context())
	if err != nil {
		dockerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nets)
}

func (a *API) wave5aDockerCreateNetwork(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	var req docker.CreateNetworkRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	nid, err := d.CreateNetwork(r.Context(), req)
	if err != nil {
		var apiErr *docker.APIError
		if errors.As(err, &apiErr) || errors.Is(err, docker.ErrUnavailable) {
			dockerErr(w, err)
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.auditDocker(r, "create-network", "network", req.Name, "id", nid)
	writeJSON(w, http.StatusCreated, map[string]string{"id": nid, "name": req.Name})
}

func (a *API) wave5aDockerRemoveNetwork(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	nid := r.PathValue("nid")
	if err := d.RemoveNetwork(r.Context(), nid); err != nil {
		dockerErr(w, err)
		return
	}
	a.auditDocker(r, "remove-network", "network", nid)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) wave5aDockerListVolumes(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "read") {
		return
	}
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	vols, err := d.Volumes(r.Context())
	if err != nil {
		dockerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, vols)
}

func (a *API) wave5aDockerCreateVolume(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	var req docker.CreateVolumeRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	vol, err := d.CreateVolume(r.Context(), req)
	if err != nil {
		var apiErr *docker.APIError
		if errors.As(err, &apiErr) || errors.Is(err, docker.ErrUnavailable) {
			dockerErr(w, err)
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.auditDocker(r, "create-volume", "volume", vol.Name)
	writeJSON(w, http.StatusCreated, vol)
}

func (a *API) wave5aDockerRemoveVolume(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if err := d.RemoveVolume(r.Context(), name, r.URL.Query().Get("force") == "1"); err != nil {
		dockerErr(w, err)
		return
	}
	a.auditDocker(r, "remove-volume", "volume", name)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) wave5aDockerPruneVolumes(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	pruneAll := r.URL.Query().Get("all") == "1" || strings.EqualFold(r.URL.Query().Get("all"), "true")
	if !pruneAll && r.Body != nil {
		var body struct {
			All bool `json:"all"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err == nil && body.All {
			pruneAll = true
		}
	}
	res, err := d.PruneVolumes(r.Context(), pruneAll)
	if err != nil {
		dockerErr(w, err)
		return
	}
	a.auditDocker(r, "prune-volumes", "reclaimed", res.SpaceReclaimed, "deleted", len(res.VolumesDeleted), "all", pruneAll)
	writeJSON(w, http.StatusOK, res)
}

var alibabaIMDSAddr = netip.MustParseAddr("100.100.100.200")

// validateDockerRegistryURL enforces safe scheme and anti-SSRF host/IP rules for
// private Docker registry server_url values (QA71-P1-5).
func validateDockerRegistryURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("server_url 不能为空")
	}
	if strings.ContainsAny(trimmed, " \t\r\n\x00") {
		return "", errors.New("server_url 包含非法空白或控制字符")
	}

	var u *url.URL
	var err error
	if strings.Contains(trimmed, "://") {
		u, err = url.Parse(trimmed)
		if err != nil {
			return "", errors.New("server_url 格式无效")
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && scheme != "http" {
			return "", fmt.Errorf("server_url 协议 %q 不受支持，仅允许 https:// 或 http://", u.Scheme)
		}
	} else {
		// Reject bare non-HTTP schemes like file:/etc/passwd or javascript:...
		if strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "file:") || strings.Contains(trimmed, "gopher:") || strings.Contains(trimmed, "ftp:") {
			return "", errors.New("server_url 必须为合法的 https:// 或 host[:port] 镜像仓库地址")
		}
		u, err = url.Parse("https://" + trimmed)
		if err != nil {
			return "", errors.New("server_url 格式无效")
		}
	}
	if u.User != nil {
		return "", errors.New("server_url 不能内嵌用户名密码，请使用独立字段")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", errors.New("server_url 缺少主机名")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "metadata.google.internal" || host == "metadata" ||
		host == "host.docker.internal" || host == "host.orb.internal" {
		return "", fmt.Errorf("server_url 禁止指向本机或云元数据主机 %q", host)
	}
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.IsUnspecified() || ip.IsMulticast() || ip == alibabaIMDSAddr {
			return "", fmt.Errorf("server_url 禁止指向环回、链路本地或元数据地址 %q", ip.String())
		}
		// Explicitly guard 0.0.0.0/8 ("this network") in IPv4.
		if ip.Is4() && ip.As4()[0] == 0 {
			return "", fmt.Errorf("server_url 禁止指向保留网段地址 %q", ip.String())
		}
	}
	return trimmed, nil
}

func (a *API) wave5aListDockerRegistries(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "read") {
		return
	}
	regs, err := a.store.ListDockerRegistries(r.Context(), a.actorFromRequest(r).OrgID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, regs)
}

func (a *API) wave5aCreateDockerRegistry(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	var req struct {
		Name      string `json:"name"`
		ServerURL string `json:"server_url"`
		Username  string `json:"username"`
		Password  string `json:"password"`
		Email     string `json:"email"`
		IsDefault bool   `json:"is_default"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.ServerURL = strings.TrimSpace(req.ServerURL)
	if req.Name == "" || req.ServerURL == "" {
		httpkit.WriteError(w, r, httpkit.ValidationError("name 和 server_url 不能为空", map[string]any{"field": "server_url"}))
		return
	}
	validURL, err := validateDockerRegistryURL(req.ServerURL)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), map[string]any{"field": "server_url"}))
		return
	}
	req.ServerURL = validURL
	reg := &store.DockerRegistry{
		OrgID:     a.actorFromRequest(r).OrgID,
		Name:      req.Name,
		ServerURL: req.ServerURL,
		Username:  strings.TrimSpace(req.Username),
		Email:     strings.TrimSpace(req.Email),
		IsDefault: req.IsDefault,
	}
	if err := a.store.CreateDockerRegistry(r.Context(), reg, req.Password); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeErr(w, http.StatusConflict, "该镜像仓库地址已存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "保存镜像仓库失败："+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, reg)
}

func (a *API) wave5aUpdateDockerRegistry(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	orgID := a.actorFromRequest(r).OrgID
	rid := r.PathValue("rid")
	existing, err := a.store.GetDockerRegistry(r.Context(), orgID, rid)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "镜像仓库不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	var req struct {
		Name      *string `json:"name"`
		ServerURL *string `json:"server_url"`
		Username  *string `json:"username"`
		Password  *string `json:"password"`
		Email     *string `json:"email"`
		IsDefault *bool   `json:"is_default"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	updated := *existing
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		updated.Name = strings.TrimSpace(*req.Name)
	}
	if req.ServerURL != nil {
		validURL, vErr := validateDockerRegistryURL(*req.ServerURL)
		if vErr != nil {
			httpkit.WriteError(w, r, httpkit.ValidationError(vErr.Error(), map[string]any{"field": "server_url"}))
			return
		}
		updated.ServerURL = validURL
	}
	if req.Username != nil {
		updated.Username = strings.TrimSpace(*req.Username)
	}
	if req.Email != nil {
		updated.Email = strings.TrimSpace(*req.Email)
	}
	if req.IsDefault != nil {
		updated.IsDefault = *req.IsDefault
	}
	updatePW := req.Password != nil
	plainPW := ""
	if updatePW {
		plainPW = *req.Password
	}
	if err := a.store.UpdateDockerRegistry(r.Context(), &updated, plainPW, updatePW); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "镜像仓库不存在或版本冲突")
			return
		}
		writeErr(w, http.StatusInternalServerError, "更新镜像仓库失败："+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, &updated)
}

func (a *API) wave5aDeleteDockerRegistry(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	if err := a.store.DeleteDockerRegistry(r.Context(), a.actorFromRequest(r).OrgID, r.PathValue("rid")); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "镜像仓库不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) wave5aDockerExportImage(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "read") {
		return
	}
	ref := strings.TrimSpace(r.URL.Query().Get("image"))
	if ref == "" {
		writeErr(w, http.StatusBadRequest, "image query parameter required")
		return
	}
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	stream, err := d.ExportImage(r.Context(), ref)
	if err != nil {
		dockerErr(w, err)
		return
	}
	safeName := strings.NewReplacer("/", "_", ":", "_", "@", "_").Replace(ref) + ".tar"
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(safeName))
	w.WriteHeader(http.StatusOK)
	for {
		chunk, err := stream.Next()
		if len(chunk) > 0 {
			if _, werr := w.Write(chunk); werr != nil {
				return
			}
		}
		if err == io.EOF {
			return
		}
		if err != nil {
			return
		}
	}
}

func (a *API) wave5aDockerImportImage(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	d, ctrl, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	maxBytes := a.cfg.MaxUploadBytes
	if maxBytes <= 0 {
		maxBytes = 512 << 20 // 512 MiB default cap
	}
	const directAPILimit = 3 << 20 // 3 MiB direct Docker API body limit; larger archives stream via temp file + docker load
	limited := io.LimitReader(r.Body, directAPILimit+1)
	buf, err := io.ReadAll(limited)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读取镜像包失败："+err.Error())
		return
	}
	if len(buf) == 0 {
		writeErr(w, http.StatusBadRequest, "镜像 tar 包内容为空")
		return
	}
	if int64(len(buf)) <= directAPILimit {
		lines, err := d.ImportImage(r.Context(), buf)
		if err != nil {
			dockerErr(w, err)
			return
		}
		a.auditDocker(r, "import-image", "bytes", len(buf))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": lines})
		return
	}
	// Stream large tar archive to temporary file on target host and run `docker load -i`.
	tmpPath := "/tmp/opshub-image-import-" + store.RandomToken(6) + ".tar"
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = remote.Remove(cleanupCtx, ctrl, tmpPath)
	}()
	combined := io.MultiReader(strings.NewReader(string(buf)), io.LimitReader(r.Body, maxBytes-int64(len(buf))))
	if err := remote.CreateFile(r.Context(), ctrl, tmpPath, combined, 0o600); err != nil {
		agentErr(w, err)
		return
	}
	out, err := remote.Output(r.Context(), ctrl, []string{"docker", "load", "-i", tmpPath}, 30*time.Minute)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "导入镜像失败："+out)
		return
	}
	a.auditDocker(r, "import-image", "mode", "stream")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": strings.Split(strings.TrimSpace(out), "\n")})
}

// ============================================================================
// 2. App Store Ledger & Online Catalog Sync Handlers
// ============================================================================

func (a *API) wave5aListInstalledApps(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "read") {
		return
	}
	orgID := a.actorFromRequest(r).OrgID
	serverID := strings.TrimSpace(r.URL.Query().Get("server_id"))
	if serverID != "" && !a.wave5aHasPermission(r, "docker", "read", serverID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	appKey := strings.TrimSpace(r.URL.Query().Get("app_key"))
	items, err := a.store.ListInstalledApps(r.Context(), orgID, serverID, appKey)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (a *API) wave5aUpgradeInstalledApp(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	orgID := a.actorFromRequest(r).OrgID
	app, err := a.store.GetInstalledApp(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "已安装应用记录不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !a.wave5aHasPermission(r, "docker", "write", app.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	var req struct {
		Version string `json:"version,omitempty"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	ctrl, err := a.agentRouter().DialControl(r.Context(), app.ServerID)
	if err != nil {
		agentErr(w, err)
		return
	}
	composeFile := path.Join(app.WorkDir, "docker-compose.yml")
	proj := &docker.Project{Name: app.ComposeProject, WorkingDir: app.WorkDir, ConfigFiles: []string{composeFile}}

	var logBuf strings.Builder
	collect := func(b []byte) { logBuf.Write(b) }
	if err := docker.Compose(r.Context(), ctrl, proj, []string{"pull"}, collect); err != nil {
		writeErr(w, http.StatusBadGateway, "拉取最新镜像失败："+err.Error())
		return
	}
	if err := docker.Compose(r.Context(), ctrl, proj, []string{"up", "-d"}, collect); err != nil {
		writeErr(w, http.StatusBadGateway, "重建启动应用失败："+err.Error())
		return
	}

	nextVersion := strings.TrimSpace(req.Version)
	if nextVersion == "" {
		if tpl, ok := apps.Get(app.AppKey); ok && tpl.Version != "" {
			nextVersion = tpl.Version
		} else {
			nextVersion = app.Version
		}
	}
	app.Version = nextVersion
	app.Status = "running"
	if err := a.store.UpdateInstalledApp(r.Context(), app, nil, false); err != nil {
		writeErr(w, http.StatusInternalServerError, "更新应用台账失败："+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"app": app, "output": logBuf.String()})
}

func (a *API) wave5aUpdateInstalledApp(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	orgID := a.actorFromRequest(r).OrgID
	app, err := a.store.GetInstalledApp(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "已安装应用记录不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !a.wave5aHasPermission(r, "docker", "write", app.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	var req struct {
		Name    *string           `json:"name,omitempty"`
		Version *string           `json:"version,omitempty"`
		Status  *string           `json:"status,omitempty"`
		Params  map[string]string `json:"params,omitempty"`
		Apply   bool              `json:"apply,omitempty"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		app.Name = strings.TrimSpace(*req.Name)
	}
	if req.Version != nil && strings.TrimSpace(*req.Version) != "" {
		app.Version = strings.TrimSpace(*req.Version)
	}
	if req.Status != nil && strings.TrimSpace(*req.Status) != "" {
		app.Status = strings.TrimSpace(*req.Status)
	}

	updateParams := req.Params != nil
	var resolved map[string]string
	if updateParams {
		tpl, ok := apps.Get(app.AppKey)
		if !ok {
			writeErr(w, http.StatusBadRequest, "找不到对应的应用模板："+app.AppKey)
			return
		}
		existingParams, _ := a.store.DecryptInstalledAppParams(app)
		merged := map[string]string{}
		for k, v := range existingParams {
			merged[k] = v
		}
		for k, v := range req.Params {
			merged[k] = v
		}
		envContent, resParams, err := tpl.Env(merged)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		resolved = resParams
		if req.Apply {
			ctrl, err := a.agentRouter().DialControl(r.Context(), app.ServerID)
			if err != nil {
				agentErr(w, err)
				return
			}
			if err := remote.WriteFile(r.Context(), ctrl, path.Join(app.WorkDir, ".env"), []byte(envContent), 0o600); err != nil {
				agentErr(w, err)
				return
			}
			proj := &docker.Project{Name: app.ComposeProject, WorkingDir: app.WorkDir, ConfigFiles: []string{path.Join(app.WorkDir, "docker-compose.yml")}}
			if err := docker.Compose(r.Context(), ctrl, proj, []string{"up", "-d"}, nil); err != nil {
				writeErr(w, http.StatusBadGateway, "应用参数重载失败："+err.Error())
				return
			}
		}
	}
	if err := a.store.UpdateInstalledApp(r.Context(), app, resolved, updateParams); err != nil {
		writeErr(w, http.StatusInternalServerError, "更新应用台账失败："+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, app)
}

func (a *API) wave5aDeleteInstalledApp(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	orgID := a.actorFromRequest(r).OrgID
	app, err := a.store.GetInstalledApp(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "已安装应用记录不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !a.wave5aHasPermission(r, "docker", "write", app.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	q := r.URL.Query()
	removeVolumes := q.Get("remove_volumes") == "1" || strings.EqualFold(q.Get("remove_volumes"), "true")
	skipCompose := q.Get("ledger_only") == "1"

	if !skipCompose {
		if ctrl, err := a.agentRouter().DialControl(r.Context(), app.ServerID); err == nil {
			proj := &docker.Project{
				Name:        app.ComposeProject,
				WorkingDir:  app.WorkDir,
				ConfigFiles: []string{path.Join(app.WorkDir, "docker-compose.yml")},
			}
			args := []string{"down", "--remove-orphans"}
			if removeVolumes {
				args = append(args, "-v")
			}
			if cerr := docker.Compose(r.Context(), ctrl, proj, args, nil); cerr != nil {
				writeErr(w, http.StatusBadGateway, "卸载 Compose 应用失败："+cerr.Error())
				return
			}
		}
	}
	if err := a.store.DeleteInstalledApp(r.Context(), orgID, app.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "删除应用台账失败："+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed_volumes": removeVolumes})
}

func (a *API) wave5aSyncAppCatalog(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	var req struct {
		URL string `json:"url"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := apps.SyncCatalog(r.Context(), req.URL, nil)
	if err != nil {
		if errors.Is(err, apps.ErrSSRFBlocked) {
			httpkit.WriteError(w, r, httpkit.Forbidden(err.Error()))
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// ============================================================================
// 3. Database CE P1 Handlers (SQL Console, Schema Explorer, MongoDB Users, Redis SCAN, Metrics & Slow Logs)
// ============================================================================

func (a *API) wave5aDBQueryConsole(w http.ResponseWriter, r *http.Request) {
	// Read permission required for all queries; write permission enforced below for mutating SQL.
	if !a.authorizeRequest(w, r, "databases", "read") {
		return
	}
	var req struct {
		Database string `json:"database"`
		SQL      string `json:"sql"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	d, ok := a.dbInstanceParam(w, r)
	if !ok {
		return
	}
	if !a.wave5aHasPermission(r, "databases", "read", d.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	canWrite := a.wave5aHasPermission(r, "databases", "write", d.ServerID)

	// Validate SQL & viewer read-only red line BEFORE touching the remote database!
	if _, _, err := database.PrepareBoundedSQL(req.SQL, canWrite, database.MaxSQLConsoleRows); err != nil {
		if errors.Is(err, database.ErrSQLViewerWriteDenied) {
			httpkit.WriteError(w, r, httpkit.Forbidden(err.Error()))
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	c, err := a.bk.DBClient(r.Context(), d.ID)
	if err != nil {
		agentErr(w, err)
		return
	}
	res, err := c.ExecuteSQLConsole(r.Context(), strings.TrimSpace(req.Database), req.SQL, canWrite)
	if err != nil {
		if errors.Is(err, database.ErrSQLViewerWriteDenied) {
			httpkit.WriteError(w, r, httpkit.Forbidden(err.Error()))
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.EqualFold(r.URL.Query().Get("format"), "csv") {
		csvBytes := database.FormatSQLResultCSV(res)
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="query-result.csv"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(csvBytes)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *API) wave5aDBListTables(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "databases", "read") {
		return
	}
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	if !a.wave5aHasPermission(r, "databases", "read", c.Inst.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	tables, err := c.Tables(r.Context(), r.PathValue("db"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tables)
}

func (a *API) wave5aDBListTableColumns(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "databases", "read") {
		return
	}
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	if !a.wave5aHasPermission(r, "databases", "read", c.Inst.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	cols, err := c.TableColumns(r.Context(), r.PathValue("db"), r.PathValue("table"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cols)
}

func (a *API) wave5aDBCreateUser(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "databases", "write") {
		return
	}
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	if !a.wave5aHasPermission(r, "databases", "write", c.Inst.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	var req struct {
		Database string   `json:"database"`
		User     string   `json:"user"`
		Host     string   `json:"host"`
		Password string   `json:"password"`
		Roles    []string `json:"roles"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := c.CreateUser(r.Context(), req.Database, req.User, req.Host, req.Password, req.Roles); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.auditDB(r, c, "create user", "db_user", req.User, "database", req.Database)
	writeJSON(w, http.StatusCreated, map[string]bool{"ok": true})
}

func (a *API) wave5aRedisKeysBrowse(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "databases", "read") {
		return
	}
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	if !a.wave5aHasPermission(r, "databases", "read", c.Inst.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	q := r.URL.Query()
	dbIdx, _ := strconv.Atoi(q.Get("db"))
	if exactKey := q.Get("key"); exactKey != "" {
		detail, err := c.RedisGetKey(r.Context(), dbIdx, exactKey)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, detail)
		return
	}
	count, _ := strconv.Atoi(q.Get("count"))
	res, err := c.RedisScanKeys(r.Context(), dbIdx, q.Get("cursor"), q.Get("pattern"), count)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *API) wave5aRedisKeysSet(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "databases", "write") {
		return
	}
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	if !a.wave5aHasPermission(r, "databases", "write", c.Inst.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	var req database.RedisSetKeyRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := c.RedisSetKey(r.Context(), req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.auditDB(r, c, "redis set key", "key", req.Key, "db", req.DB)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) wave5aRedisKeysDelete(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "databases", "write") {
		return
	}
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	if !a.wave5aHasPermission(r, "databases", "write", c.Inst.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	q := r.URL.Query()
	dbIdx, _ := strconv.Atoi(q.Get("db"))
	key := q.Get("key")
	if key == "" && r.Body != nil {
		var body struct {
			DB  int    `json:"db"`
			Key string `json:"key"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err == nil {
			key = body.Key
			if body.DB > 0 {
				dbIdx = body.DB
			}
		}
	}
	deleted, err := c.RedisDeleteKey(r.Context(), dbIdx, key)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.auditDB(r, c, "redis delete key", "key", key, "db", dbIdx)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": deleted})
}

func (a *API) wave5aDBMetrics(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "databases", "read") {
		return
	}
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	if !a.wave5aHasPermission(r, "databases", "read", c.Inst.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	metrics, err := c.Metrics(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, metrics)
}

func (a *API) wave5aDBSlowLogs(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "databases", "read") {
		return
	}
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	if !a.wave5aHasPermission(r, "databases", "read", c.Inst.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	logs, err := c.SlowLogs(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

// ============================================================================
// 4. Site Live Logs & Full-Site Backup/Restore Handlers
// ============================================================================

func (a *API) wave5aSiteLogsStream(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "sites", "read") {
		return
	}
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	if !a.wave5aHasPermission(r, "sites", "read", s.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	q := r.URL.Query()
	logType := q.Get("type")
	if logType == "" {
		logType = q.Get("kind")
	}
	lines, _ := strconv.Atoi(q.Get("lines"))
	follow := q.Get("follow") != "0" && !strings.EqualFold(q.Get("follow"), "false")
	filter := web.LogStreamFilter{
		Type:   logType,
		Query:  q.Get("q"),
		Status: q.Get("status"),
		Lines:  lines,
		Follow: follow,
	}

	// Support WebSocket upgrade when requested; otherwise stream NDJSON lines.
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		ctx := ws.CloseRead(r.Context())
		err = a.web.StreamLogs(ctx, s, filter, func(line string) error {
			payload, _ := json.Marshal(map[string]string{"type": "line", "line": line})
			return ws.Write(ctx, websocket.MessageText, payload)
		})
		endMsg := map[string]string{"type": "end"}
		if err != nil && ctx.Err() == nil {
			endMsg = map[string]string{"type": "error", "message": err.Error()}
		}
		b, _ := json.Marshal(endMsg)
		_ = ws.Write(ctx, websocket.MessageText, b)
		ws.Close(websocket.StatusNormalClosure, "")
		return
	}

	out := newNDJSON(w)
	err := a.web.StreamLogs(r.Context(), s, filter, func(line string) error {
		out.send(map[string]string{"type": "line", "line": line})
		return nil
	})
	if err != nil && r.Context().Err() == nil {
		out.send(map[string]string{"type": "error", "message": err.Error()})
	}
	out.send(map[string]string{"type": "end"})
}

func (a *API) wave5aSiteLogsRotate(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "sites", "write") {
		return
	}
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	if !a.wave5aHasPermission(r, "sites", "write", s.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	var cfg web.LogRotateConfig
	if err := readJSON(r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	confPath, err := a.web.ConfigureLogRotate(r.Context(), s, cfg)
	if err != nil {
		webErr(w, r, err)
		return
	}
	a.auditSite(r, "logs-rotate", s, "config", confPath)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config_path": confPath})
}

func (a *API) wave5aSiteBackup(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "backups", "write") {
		return
	}
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	if !a.wave5aHasPermission(r, "backups", "write", s.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	var req struct {
		StorageID int64 `json:"storage_id"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.StorageID > 0 {
		st, err := a.store.GetStorage(r.Context(), req.StorageID)
		if err != nil || normOrgID(st.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
			writeErr(w, http.StatusNotFound, "存储目标不存在")
			return
		}
	}
	rec, manifest, err := a.bk.BackupSite(r.Context(), s, req.StorageID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "整站备份失败："+err.Error())
		return
	}
	a.auditSite(r, "full-backup", s, "record_id", rec.ID, "sha256", rec.SHA256)
	writeJSON(w, http.StatusCreated, map[string]any{
		"record":   rec,
		"manifest": manifest,
	})
}

func matchesSiteConfirmTarget(s *store.Site, confirm string) bool {
	c := strings.ToLower(strings.TrimSpace(confirm))
	if c == "" || s == nil {
		return false
	}
	for _, d := range s.Domains {
		if strings.ToLower(strings.TrimSpace(d)) == c {
			return true
		}
	}
	return strings.ToLower(strings.TrimSpace(s.Name)) == c
}

func (a *API) wave5aSiteRestore(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "backups", "write") {
		return
	}
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	if !a.wave5aHasPermission(r, "backups", "write", s.ServerID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	var req struct {
		RecordID      int64  `json:"record_id"`
		ConfirmTarget string `json:"confirm_target"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.RecordID <= 0 {
		writeErr(w, http.StatusBadRequest, "record_id 不能为空")
		return
	}
	confirm := strings.TrimSpace(req.ConfirmTarget)
	if confirm == "" {
		confirm = strings.TrimSpace(r.Header.Get("X-OpsHub-Confirm-Target"))
	}
	// Hard QA red line: L2 confirmation target MUST match the site's domain!
	if !matchesSiteConfirmTarget(s, confirm) {
		expectedDomain := s.Name
		if len(s.Domains) > 0 {
			expectedDomain = s.Domains[0]
		}
		httpkit.WriteError(w, r, httpkit.ValidationError("L2 整站恢复二次确认失败：confirm_target 必须与站点域名一致", map[string]any{
			"expected_domain": expectedDomain,
			"site_id":         s.ID,
		}))
		return
	}
	rec, err := a.store.GetRecord(r.Context(), req.RecordID)
	if err != nil || normOrgID(rec.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
		writeErr(w, http.StatusNotFound, "备份记录不存在")
		return
	}
	if err := a.bk.RestoreSite(r.Context(), s, rec); err != nil {
		if errors.Is(err, backup.ErrBackupDigestMismatch) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "整站恢复失败："+err.Error())
		return
	}
	a.auditSite(r, "full-restore", s, "record_id", rec.ID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "record_id": rec.ID, "site_id": s.ID})
}

// Keep unused import check satisfied if agentv1 is referenced via type assertions in extensions.
var _ agentv1.AgentControlServiceClient
