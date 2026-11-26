package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"

	agentv1 "opshub/gen/opshub/agent/v1"
	auditdomain "opshub/internal/modules/audit/domain"
	"opshub/internal/server/docker"
	"opshub/internal/server/store"
)

// ---- helpers ----

// dockerErr writes Docker-related errors with sensible status codes.
func dockerErr(w http.ResponseWriter, err error) {
	var apiErr *docker.APIError
	switch {
	case errors.Is(err, docker.ErrUnavailable):
		writeErr(w, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, docker.ErrComposeProjectIdentity), errors.Is(err, docker.ErrComposeUnqualified):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.As(err, &apiErr):
		code := apiErr.Status
		if code < 400 || code >= 600 {
			code = http.StatusBadGateway
		}
		writeErr(w, code, "Docker："+apiErr.Message)
	default:
		agentErr(w, err)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (a *API) dockerClient(w http.ResponseWriter, r *http.Request) (docker.Client, agentv1.AgentControlServiceClient, bool) {
	c, ok := a.control(w, r)
	if !ok {
		return docker.Client{}, nil, false
	}
	return docker.New(c), c, true
}

// ndjson streams newline-delimited JSON events (for long-running operations
// like image pulls and compose). Safe for concurrent use.
type ndjson struct {
	mu sync.Mutex
	w  http.ResponseWriter
	rc *http.ResponseController
}

func newNDJSON(w http.ResponseWriter) *ndjson {
	h := w.Header()
	h.Set("Content-Type", "application/x-ndjson; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no") // don't let nginx buffer the stream
	w.WriteHeader(http.StatusOK)
	return &ndjson{w: w, rc: http.NewResponseController(w)}
}

func (n *ndjson) send(v any) {
	b, _ := json.Marshal(v)
	n.mu.Lock()
	defer n.mu.Unlock()
	_, _ = n.w.Write(append(b, '\n'))
	_ = n.rc.Flush()
}

func (n *ndjson) log(serverID string, data []byte) {
	n.send(map[string]string{"type": "log", "server_id": serverID, "data": string(data)})
}

func (n *ndjson) done(serverID string, err error) {
	n.send(map[string]any{"type": "done", "server_id": serverID, "ok": err == nil, "error": errString(err)})
}

// ---- overview ----

type serverDocker struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Online bool   `json:"online"`
	Docker bool   `json:"docker"` // Docker reachable
	Error  string `json:"error,omitempty"`
}

type containerView struct {
	docker.Container
	ServerID   string `json:"server_id"`
	ServerName string `json:"server_name"`
}

type composeProjectView struct {
	ID          string `json:"id,omitempty"`
	ServerID    string `json:"server_id"`
	ServerName  string `json:"server_name"`
	Name        string `json:"name"`
	WorkDir     string `json:"work_dir"`
	ComposeFile string `json:"compose_file"`
	Managed     bool   `json:"managed"`
	Status      string `json:"status"`
	Total       int    `json:"total"`
	Running     int    `json:"running"`
	Revision    int    `json:"revision"`
	UpdatedAt   int64  `json:"updated_at,omitempty"`
}

// dockerOverview lists containers and persisted managed Compose projects across all servers (or ?server_id=).
func (a *API) dockerOverview(w http.ResponseWriter, r *http.Request) {
	actorOrg := normOrgID(a.actorFromRequest(r).OrgID)
	allServers, err := a.store.ListServers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	servers := make([]*store.Server, 0, len(allServers))
	for _, s := range allServers {
		if normOrgID(s.OrgID) == actorOrg {
			servers = append(servers, s)
		}
	}
	results, containers := collectDockerOverview(r.Context(), servers, r.URL.Query().Get("server_id"), func(serverID string) (dockerContainerReader, error) {
		ctrl, err := a.agentRouter().DialControl(r.Context(), serverID)
		if err != nil {
			return nil, err
		}
		return docker.New(ctrl).Containers, nil
	})
	composeProjects := a.collectManagedComposeProjects(r.Context(), actorOrg, results, containers)
	writeJSON(w, http.StatusOK, map[string]any{
		"servers":          results,
		"containers":       containers,
		"compose_projects": composeProjects,
	})
}

func (a *API) collectManagedComposeProjects(ctx context.Context, orgID string, servers []serverDocker, containers []containerView) []composeProjectView {
	out := []composeProjectView{}
	w2c := a.ensureWave2C()
	if w2c == nil || w2c.composeSvc == nil {
		return out
	}
	type counts struct{ total, running int }
	byKey := make(map[string]counts)
	for _, c := range containers {
		if c.Project == "" {
			continue
		}
		k := c.ServerID + "\x00" + c.Project
		st := byKey[k]
		st.total++
		if c.State == "running" {
			st.running++
		}
		byKey[k] = st
	}
	for _, s := range servers {
		projs, err := w2c.composeSvc.ListProjectsByServer(ctx, orgID, s.ID)
		if err != nil {
			continue
		}
		for _, p := range projs {
			c := byKey[s.ID+"\x00"+p.Name]
			status := "stopped"
			if c.total > 0 {
				if c.running == c.total {
					status = "running"
				} else if c.running > 0 {
					status = "partial"
				}
			}
			out = append(out, composeProjectView{
				ID:          p.ID,
				ServerID:    s.ID,
				ServerName:  s.Name,
				Name:        p.Name,
				WorkDir:     p.WorkDir,
				ComposeFile: p.ComposeFile,
				Managed:     true,
				Status:      status,
				Total:       c.total,
				Running:     c.running,
				Revision:    p.Revision,
				UpdatedAt:   p.UpdatedAt,
			})
		}
	}
	return out
}

// resolveComposeProject resolves a project's working directory and compose files from live
// container labels first, and falls back to persisted compose_projects metadata ONLY when
// no live containers exist for that project (e.g. after `down` or `deploy: false`).
// Identity conflicts (ErrComposeProjectIdentity) and Docker errors are never masked.
func (a *API) resolveComposeProject(ctx context.Context, serverID, name string, d docker.Client) (*docker.Project, error) {
	p, err := d.Project(ctx, name)
	if err == nil {
		return p, nil
	}
	if errors.Is(err, docker.ErrComposeProjectNotFound) {
		if w2c := a.ensureWave2C(); w2c != nil && w2c.composeSvc != nil {
			managed, merr := w2c.composeSvc.GetProject(ctx, "default", serverID, name)
			if merr == nil && managed != nil {
				cfgPath := managed.ComposeFile
				if !path.IsAbs(cfgPath) {
					cfgPath = path.Join(managed.WorkDir, managed.ComposeFile)
				}
				return &docker.Project{
					Name:        managed.Name,
					WorkingDir:  managed.WorkDir,
					ConfigFiles: []string{cfgPath},
				}, nil
			}
		}
	}
	return nil, err
}

type dockerContainerReader func(context.Context) ([]docker.Container, error)

// Workers own distinct slots for the entire query. Merge only after all
// readers finish, in the same server order even when results arrive out of order.
func collectDockerOverview(ctx context.Context, servers []*store.Server, only string, control func(string) (dockerContainerReader, error)) ([]serverDocker, []containerView) {
	type result struct {
		server     serverDocker
		containers []docker.Container
	}
	slots := make([]result, len(servers))
	n := 0
	var wg sync.WaitGroup
	for _, s := range servers {
		if only != "" && s.ID != only {
			continue
		}
		slot := &slots[n]
		n++
		slot.server = serverDocker{ID: s.ID, Name: s.Name}
		read, err := control(s.ID)
		if err != nil {
			slot.server.Error = err.Error()
			continue
		}
		slot.server.Online = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			cs, err := read(readCtx)
			if err != nil {
				slot.server.Error = err.Error()
				return
			}
			slot.server.Docker = true
			slot.containers = cs
		}()
	}
	wg.Wait()
	results := make([]serverDocker, 0, n)
	containers := []containerView{}
	for _, slot := range slots[:n] {
		results = append(results, slot.server)
		for _, c := range slot.containers {
			containers = append(containers, containerView{Container: c, ServerID: slot.server.ID, ServerName: slot.server.Name})
		}
	}
	return results, containers
}

// ---- per-server ----

func (a *API) dockerInfo(w http.ResponseWriter, r *http.Request) {
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	info, err := d.Info(r.Context())
	if err != nil {
		dockerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (a *API) dockerInspect(w http.ResponseWriter, r *http.Request) {
	unmasked := wantsUnmaskedDockerSecrets(r)
	var finishAudit func(int)
	if unmasked {
		var ok bool
		ok, finishAudit = a.authorizeDockerInspectSecrets(w, r)
		if !ok {
			return
		}
	}
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		if finishAudit != nil {
			finishAudit(http.StatusServiceUnavailable)
		}
		return
	}
	raw, err := d.Inspect(r.Context(), r.PathValue("cid"))
	if err != nil {
		dockerErr(w, err)
		if finishAudit != nil {
			finishAudit(http.StatusBadGateway)
		}
		return
	}
	if !unmasked {
		masked, merr := docker.MaskInspectJSON(raw)
		if merr != nil {
			writeErr(w, http.StatusInternalServerError, "无法脱敏容器环境变量")
			return
		}
		raw = masked
	} else {
		a.auditDocker(r, "inspect-secrets", "container", r.PathValue("cid"))
		if finishAudit != nil {
			finishAudit(http.StatusOK)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (a *API) auditDocker(r *http.Request, op string, args ...any) {
	a.log.Info("docker "+op, append([]any{"server", r.PathValue("id"), "user", userFrom(r.Context()).Username}, args...)...)
}

func (a *API) dockerContainerAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if !docker.ContainerActions[action] {
		writeErr(w, http.StatusBadRequest, "unknown action")
		return
	}
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	if err := d.ContainerAction(r.Context(), r.PathValue("cid"), action); err != nil {
		dockerErr(w, err)
		return
	}
	a.auditDocker(r, action, "container", r.PathValue("cid"))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) dockerRemoveContainer(w http.ResponseWriter, r *http.Request) {
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	if err := d.RemoveContainer(r.Context(), r.PathValue("cid"), q.Get("force") == "1", q.Get("volumes") == "1"); err != nil {
		dockerErr(w, err)
		return
	}
	a.auditDocker(r, "remove", "container", r.PathValue("cid"), "volumes", q.Get("volumes") == "1")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) dockerStats(w http.ResponseWriter, r *http.Request) {
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	cs, err := d.Containers(r.Context())
	if err != nil {
		dockerErr(w, err)
		return
	}
	var ids []string
	for _, c := range cs {
		if c.State == "running" {
			ids = append(ids, c.ID)
		}
	}
	writeJSON(w, http.StatusOK, d.Stats(r.Context(), ids))
}

// dockerLogs streams container logs over a WebSocket (binary frames), then
// a final text frame {"type":"end"} or {"type":"error","message":...}.
func (a *API) dockerLogs(w http.ResponseWriter, r *http.Request) {
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ctx := ws.CloseRead(r.Context()) // cancelled when the browser closes
	tail, _ := strconv.Atoi(r.URL.Query().Get("tail"))
	if tail <= 0 || tail > 10000 {
		tail = 500
	}
	err = d.Logs(ctx, r.PathValue("cid"), tail, true, func(b []byte) error {
		return ws.Write(ctx, websocket.MessageBinary, docker.MaskLogChunk(b))
	})
	msg := map[string]string{"type": "end"}
	if err != nil && ctx.Err() == nil {
		msg = map[string]string{"type": "error", "message": errString(err)}
	}
	b, _ := json.Marshal(msg)
	_ = ws.Write(ctx, websocket.MessageText, b)
	ws.Close(websocket.StatusNormalClosure, "")
}

// ---- images ----

func (a *API) dockerImages(w http.ResponseWriter, r *http.Request) {
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	imgs, err := d.Images(r.Context())
	if err != nil {
		dockerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, imgs)
}

func (a *API) dockerRemoveImage(w http.ResponseWriter, r *http.Request) {
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	if err := d.RemoveImage(r.Context(), r.PathValue("iid"), r.URL.Query().Get("force") == "1"); err != nil {
		dockerErr(w, err)
		return
	}
	a.auditDocker(r, "remove-image", "image", r.PathValue("iid"))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) dockerPruneImages(w http.ResponseWriter, r *http.Request) {
	d, _, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	n, err := d.PruneImages(r.Context())
	if err != nil {
		dockerErr(w, err)
		return
	}
	a.auditDocker(r, "prune-images", "reclaimed", n)
	writeJSON(w, http.StatusOK, map[string]int64{"reclaimed": n})
}

// dockerPull pulls an image on several servers at once (NDJSON progress),
// automatically injecting X-Registry-Auth from any matching private registry.
func (a *API) dockerPull(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Image      string   `json:"image"`
		ServerIDs  []string `json:"server_ids"`
		RegistryID string   `json:"registry_id,omitempty"`
	}
	if err := readJSON(r, &req); err != nil || req.Image == "" || len(req.ServerIDs) == 0 {
		writeErr(w, http.StatusBadRequest, "image and server_ids required")
		return
	}
	authHeader := a.resolveRegistryAuthHeader(r.Context(), a.actorFromRequest(r).OrgID, req.Image, req.RegistryID)
	out := newNDJSON(w)
	var wg sync.WaitGroup
	for _, id := range req.ServerIDs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctrl, err := a.agentRouter().DialControl(r.Context(), id)
			if err == nil {
				err = docker.New(ctrl).PullWithAuth(r.Context(), req.Image, authHeader, func(line string) {
					out.log(id, []byte(line+"\n"))
				})
			}
			out.done(id, err)
		}()
	}
	wg.Wait()
	a.log.Info("docker pull", "image", req.Image, "servers", req.ServerIDs, "user", userFrom(r.Context()).Username)
	out.send(map[string]string{"type": "end"})
}

// ---- batch ----

type batchTarget struct {
	ServerID    string `json:"server_id"`
	ContainerID string `json:"container_id"`
}

// dockerBatch applies one action to containers across servers.
func (a *API) dockerBatch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action  string        `json:"action"`
		Targets []batchTarget `json:"targets"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !docker.ContainerActions[req.Action] && req.Action != "remove" {
		writeErr(w, http.StatusBadRequest, "unknown action")
		return
	}
	type result struct {
		batchTarget
		OK    bool   `json:"ok"`
		Error string `json:"error,omitempty"`
	}
	results := make([]result, len(req.Targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i, t := range req.Targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctrl, err := a.agentRouter().DialControl(r.Context(), t.ServerID)
			if err == nil {
				d := docker.New(ctrl)
				if req.Action == "remove" {
					err = d.RemoveContainer(r.Context(), t.ContainerID, true, false)
				} else {
					err = d.ContainerAction(r.Context(), t.ContainerID, req.Action)
				}
			}
			results[i] = result{batchTarget: t, OK: err == nil, Error: errString(err)}
		}()
	}
	wg.Wait()
	a.log.Info("docker batch", "action", req.Action, "targets", len(req.Targets), "user", userFrom(r.Context()).Username)
	writeJSON(w, http.StatusOK, results)
}

// ---- compose ----

var composeActions = map[string][][]string{
	"up":      {{"up", "-d"}},
	"down":    {{"down"}},
	"start":   {{"start"}},
	"stop":    {{"stop"}},
	"restart": {{"restart"}},
	"update":  {{"pull"}, {"up", "-d"}}, // pull newer images, recreate changed services
}

func (a *API) composeAction(w http.ResponseWriter, r *http.Request) {
	// UI clients bind an explicitly disabled capability decision to their
	// later legacy POST. Header-free direct clients keep the prior contract.
	if expected := r.Header.Values(composeTicketActorHeader); len(expected) > 0 {
		if len(expected) != 1 || expected[0] != strconv.FormatInt(userFrom(r.Context()).ID, 10) || a.cfg.ComposeTicketPreview {
			writeErr(w, http.StatusConflict, "Compose 能力或操作者已变化，本次未执行")
			return
		}
	}
	steps, known := composeActions[r.PathValue("action")]
	if !known {
		writeErr(w, http.StatusBadRequest, "unknown action")
		return
	}
	id, name := r.PathValue("id"), r.PathValue("project")
	if !store.ValidComposeOperationScope(id, name) {
		writeErr(w, http.StatusBadRequest, "Compose 项目或服务器标识无效")
		return
	}
	act := r.PathValue("action")
	payload, _ := json.Marshal(map[string]any{"server_id": id, "project": name, "action": act})
	if !a.EvaluateChangeGate(w, r, auditdomain.ChangeProposal{
		Action:       "compose." + act,
		ResourceType: "compose_project",
		ResourceID:   id + "/" + name,
		Summary:      "Docker Compose " + act + " on " + name,
		Payload:      payload,
	}) {
		return
	}
	d, ctrl, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	// Resolve paths from live container labels, falling back to persisted
	// compose_projects metadata when a managed project has 0 containers.
	p, err := a.resolveComposeProject(r.Context(), id, name, d)
	if err != nil {
		dockerErr(w, err)
		return
	}
	run, err := docker.PrepareGuardedCompose(r.Context(), ctrl, p)
	if err != nil {
		dockerErr(w, err)
		return // known pre-dispatch rejection: do not reserve an operation
	}
	a.executeGuardedCompose(w, r, func(out *ndjson) error {
		defer a.auditDocker(r, "compose "+r.PathValue("action"), "project", p.Name)
		for _, args := range steps {
			out.log(id, []byte("$ compose "+joinArgs(args)+"\n"))
			if err := run(r.Context(), args, func(b []byte) { out.log(id, b) }); err != nil {
				return err
			}
		}
		return nil
	})
}

func joinArgs(args []string) string {
	s := ""
	for i, a := range args {
		if i > 0 {
			s += " "
		}
		s += a
	}
	return s
}

// ---- install docker ----

var dockerMirrors = map[string]bool{"": true, "Aliyun": true, "AzureChinaCloud": true}

// installDocker runs Docker's official convenience script on the server.
func (a *API) installDocker(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mirror string `json:"mirror"`
	}
	if err := readJSON(r, &req); err != nil || !dockerMirrors[req.Mirror] {
		writeErr(w, http.StatusBadRequest, "invalid mirror")
		return
	}
	_, ctrl, ok := a.dockerClient(w, r)
	if !ok {
		return
	}
	mirrorArg := ""
	if req.Mirror != "" {
		mirrorArg = " --mirror " + req.Mirror
	}
	script := `set -e
f=/tmp/opshub-get-docker.sh
if command -v curl >/dev/null 2>&1; then curl -fsSL https://get.docker.com -o $f; else wget -qO $f https://get.docker.com; fi
sh $f` + mirrorArg + `
rm -f $f
if command -v systemctl >/dev/null 2>&1; then systemctl enable --now docker; fi
docker version`
	id := r.PathValue("id")
	a.auditDocker(r, "install", "mirror", req.Mirror)
	out := newNDJSON(w)
	err := docker.Run(r.Context(), ctrl, "/", []string{"sh", "-c", script}, 30*time.Minute, func(b []byte) { out.log(id, b) })
	out.done(id, err)
	out.send(map[string]string{"type": "end"})
}
