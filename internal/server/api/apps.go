package api

import (
	"context"
	"net/http"
	"path"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/apps"
	"opshub/internal/server/docker"
	"opshub/internal/server/store"
)

func (a *API) listApps(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"apps_dir": a.cfg.AppsDir, "apps": apps.List()})
}

func writeRemoteFile(ctx context.Context, c agentv1.AgentControlServiceClient, p, content string, mode uint32) error {
	s, err := c.WriteFile(ctx)
	if err != nil {
		return err
	}
	if err := s.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Header{Header: &agentv1.WriteFileHeader{Path: p, Mode: mode}}}); err != nil {
		return err
	}
	if err := s.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Data{Data: []byte(content)}}); err != nil {
		return err
	}
	_, err = s.CloseAndRecv()
	return err
}

// deployApp writes the app's compose file and .env to
// <apps_dir>/<name>/ on each selected server and runs `compose up -d`,
// streaming output as NDJSON.
func (a *API) deployApp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		App       string            `json:"app"`
		Name      string            `json:"name"`
		ServerIDs []string          `json:"server_ids"`
		Params    map[string]string `json:"params"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	t, ok := apps.Get(req.App)
	if !ok {
		writeErr(w, http.StatusNotFound, "应用不存在")
		return
	}
	if !apps.ValidName(req.Name) {
		writeErr(w, http.StatusBadRequest, "名称只能包含小写字母、数字、- 和 _，且以字母或数字开头")
		return
	}
	if len(req.ServerIDs) == 0 {
		writeErr(w, http.StatusBadRequest, "请选择服务器")
		return
	}
	for _, id := range req.ServerIDs {
		if !a.serverBelongsToActor(r, id) {
			writeErr(w, http.StatusForbidden, "permission denied")
			return
		}
	}
	// Validate once up front so bad input fails before anything is written.
	// Random secrets are resolved here, so every server gets the same values.
	env, resolved, err := t.Env(req.Params)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	dir := path.Join(a.cfg.AppsDir, req.Name)
	orgID := a.actorFromRequest(r).OrgID
	a.log.Info("app deploy", "app", t.ID, "name", req.Name, "servers", req.ServerIDs, "user", userFrom(r.Context()).Username)
	out := newNDJSON(w)
	out.send(map[string]any{"type": "params", "params": resolved, "dir": dir})

	var wg sync.WaitGroup
	for _, id := range req.ServerIDs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			logf := func(s string) { out.log(id, []byte(s+"\n")) }
			var ctrl agentv1.AgentControlServiceClient
			composeFile := path.Join(dir, "docker-compose.yml")
			p := &docker.Project{Name: req.Name, WorkingDir: dir, ConfigFiles: []string{composeFile}}
			created := false // we own dir (and may clean it up) once the compose file is written
			err := func() error {
				var err error
				if ctrl, err = a.agentRouter().DialControl(r.Context(), id); err != nil {
					return err
				}
				ctx := r.Context()
				// Never adopt an existing compose project: `up` would take over
				// its containers and a rollback `down -v` would delete its data.
				existing, err := docker.New(ctrl).Containers(ctx)
				if err != nil {
					return err
				}
				for _, c := range existing {
					if c.Project == req.Name {
						return errAppExists(req.Name, "已有同名 Compose 项目")
					}
				}
				logf("$ mkdir -p " + dir)
				if err := docker.Run(ctx, ctrl, "/", []string{"mkdir", "-p", dir}, time.Minute, func(b []byte) { out.log(id, b) }); err != nil {
					return err
				}
				if err := writeRemoteFile(ctx, ctrl, composeFile, t.Compose, 0o644); err != nil {
					if status.Code(err) == codes.AlreadyExists {
						return errAppExists(req.Name, dir)
					}
					return err
				}
				created = true
				if err := writeRemoteFile(ctx, ctrl, path.Join(dir, ".env"), env, 0o600); err != nil {
					return err
				}
				logf("已写入 " + composeFile + " 和 .env")
				logf("$ compose up -d（首次部署需要下载镜像，可能需要几分钟）")
				return docker.Compose(ctx, ctrl, p, []string{"up", "-d"}, func(b []byte) { out.log(id, b) })
			}()
			if err == nil && a.store != nil {
				// Auto-record deployed application into the Installed App Ledger.
				ledger := &store.InstalledApp{
					OrgID:          orgID,
					ServerID:       id,
					AppKey:         t.ID,
					Name:           req.Name,
					Version:        t.Version,
					ComposeProject: req.Name,
					WorkDir:        dir,
					Status:         "running",
				}
				if lerr := a.store.CreateInstalledApp(context.Background(), ledger, resolved); lerr != nil {
					a.log.Warn("record installed app ledger failed", "app", t.ID, "server", id, "err", lerr)
				}
			}
			if err != nil && created {
				// Roll back so the same name can be retried (e.g. after a port conflict).
				logf("部署失败，正在清理…")
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				_ = docker.Compose(ctx, ctrl, p, []string{"down", "-v", "--remove-orphans"}, nil)
				_, _ = ctrl.Remove(ctx, &agentv1.RemoveRequest{Paths: []string{dir}})
				cancel()
			}
			out.done(id, err)
		}()
	}
	wg.Wait()
	out.send(map[string]string{"type": "end"})
}

type appExistsError struct{ name, dir string }

func (e appExistsError) Error() string {
	return "应用名 " + e.name + " 在该服务器上已存在（" + e.dir + "），请换一个名称"
}

func errAppExists(name, dir string) error { return appExistsError{name, dir} }
