package api

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"path"
	"strconv"
	"strings"

	automationapp "opshub/internal/modules/automation/app"
	automationdomain "opshub/internal/modules/automation/domain"
	automationhttp "opshub/internal/modules/automation/http"
	automationinfra "opshub/internal/modules/automation/infra"
	containerapp "opshub/internal/modules/container/app"
	containerdomain "opshub/internal/modules/container/domain"
	containerhttp "opshub/internal/modules/container/http"
	containerinfra "opshub/internal/modules/container/infra"
	nodedomain "opshub/internal/modules/node/domain"
	nodeinfra "opshub/internal/modules/node/infra"
	"opshub/internal/platform/httpkit"
	platformsecret "opshub/internal/platform/secret"
	"opshub/internal/server/backup"
	"opshub/internal/server/docker"
)

type wave2cModules struct {
	cronSvc       *automationapp.CronService
	cronHTTP      *automationhttp.CronHandler
	composeSvc    *containerapp.ComposeService
	composeHTTP   *containerhttp.ComposeHandler
	uploadGrants  automationdomain.UploadGrantProvider
}

type hubComposeRunner struct {
	router nodedomain.AgentRouter
}

func (r hubComposeRunner) UpDetached(ctx context.Context, serverID, projectName, workDir, composeFile string, out func([]byte)) error {
	if r.router == nil {
		return errors.New("agent router unavailable")
	}
	ctrl, err := r.router.DialControl(ctx, serverID)
	if err != nil {
		return err
	}
	return docker.ComposeUpManaged(ctx, ctrl, projectName, workDir, composeFile, out)
}

func (r hubComposeRunner) DiscoverProject(ctx context.Context, serverID, projectName string) (string, string, error) {
	if r.router == nil {
		return "", "", errors.New("agent router unavailable")
	}
	ctrl, err := r.router.DialControl(ctx, serverID)
	if err != nil {
		return "", "", err
	}
	proj, err := docker.New(ctrl).Project(ctx, projectName)
	if err != nil {
		return "", "", err
	}
	cfgFile := containerdomain.DefaultComposeFile
	if len(proj.ConfigFiles) > 0 && proj.ConfigFiles[0] != "" {
		cfgFile = proj.ConfigFiles[0]
		if strings.HasPrefix(cfgFile, strings.TrimSuffix(proj.WorkingDir, "/")+"/") {
			cfgFile = path.Base(cfgFile)
		}
	}
	return proj.WorkingDir, cfgFile, nil
}

func (a *API) ensureWave2C() *wave2cModules {
	a.wave2cMu.Lock()
	defer a.wave2cMu.Unlock()
	if a.wave2c != nil {
		return a.wave2c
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

	var execPort nodedomain.NodeExecutor = a.cfg.NodeExecutor
	if execPort == nil && (a.hub != nil || a.cfg.AgentRouter != nil) {
		execPort = nodeinfra.NewHubExecutor(a.agentRouter())
	}

	var backupTrigger automationdomain.BackupTrigger
	if a.bk != nil {
		backupTrigger = a.bk
	}

	cronRepo := automationinfra.NewSQLCronRepository(pdb)
	cronSvc := automationapp.NewCronService(cronRepo, execPort, backupTrigger, a.cfg.EventBus, a.log)
	cronHandler := automationhttp.NewCronHandler(cronSvc)

	var runner containerdomain.ComposeRunner = a.cfg.ComposeRunner
	if runner == nil && (a.hub != nil || a.cfg.AgentRouter != nil) {
		runner = hubComposeRunner{router: a.agentRouter()}
	}
	composeRepo := containerinfra.NewSQLComposeRepository(pdb)
	composeSvc := containerapp.NewComposeService(composeRepo, execPort, runner, secBox)
	composeHandler := containerhttp.NewComposeHandler(composeSvc)

	var grants automationdomain.UploadGrantProvider
	if a.box != nil {
		grants = backup.NewS3UploadGrantProvider(a.store, a.box)
	}

	a.wave2c = &wave2cModules{
		cronSvc:      cronSvc,
		cronHTTP:     cronHandler,
		composeSvc:   composeSvc,
		composeHTTP:  composeHandler,
		uploadGrants: grants,
	}
	return a.wave2c
}

// StartCronScheduler launches the Host Scheduled Tasks (Cron) background scheduler loop.
func (a *API) StartCronScheduler(ctx context.Context) {
	w := a.ensureWave2C()
	if w == nil || w.cronSvc == nil {
		return
	}
	w.cronSvc.Start(ctx)
}

// PauseAndDrainCron pauses the background cron scheduler and drains any in-flight jobs.
func (a *API) PauseAndDrainCron(ctx context.Context) error {
	a.wave2cMu.Lock()
	w := a.wave2c
	a.wave2cMu.Unlock()
	if w == nil || w.cronSvc == nil {
		return nil
	}
	return w.cronSvc.PauseAndDrain(ctx)
}

// ResumeCron resumes the background cron scheduler after maintenance mode ends.
func (a *API) ResumeCron() {
	a.wave2cMu.Lock()
	w := a.wave2c
	a.wave2cMu.Unlock()
	if w == nil || w.cronSvc == nil {
		return
	}
	w.cronSvc.Resume()
}

func (a *API) registerWave2AutomationContainerRoutes(mux *http.ServeMux) {
	// Host Scheduled Tasks (Cron)
	mux.Handle("POST /api/cron/preview", a.authed(a.wave2cCronPreview))
	mux.Handle("GET /api/cron/jobs", a.authed(a.wave2cCronListJobs))
	mux.Handle("POST /api/cron/jobs", a.authed(a.wave2cCronCreateJob))
	mux.Handle("PATCH /api/cron/jobs/{id}", a.authed(a.wave2cCronUpdateJob))
	mux.Handle("DELETE /api/cron/jobs/{id}", a.authed(a.wave2cCronDeleteJob))
	mux.Handle("POST /api/cron/jobs/{id}/toggle", a.authed(a.wave2cCronToggleJob))
	mux.Handle("POST /api/cron/jobs/{id}/run", a.authed(a.wave2cCronRunJob))
	mux.Handle("GET /api/cron/jobs/{id}/executions", a.authed(a.wave2cCronListExecutions))

	// Docker Compose Online Editor
	// Note: GET uses /{project}/{sub} (dispatching sub == "files") so it never
	// conflicts in Go 1.22+ ServeMux with GET /api/servers/{id}/docker/compose/receipts/{audit}.
	mux.Handle("GET /api/servers/{id}/docker/compose/projects", a.authed(a.wave2cComposeListProjects))
	mux.Handle("POST /api/servers/{id}/docker/compose/projects", a.authed(a.wave2cComposeCreateProject))
	mux.Handle("DELETE /api/servers/{id}/docker/compose/projects/{project}", a.authed(a.wave2cComposeDeleteProject))
	mux.Handle("GET /api/servers/{id}/docker/compose/{project}/{sub}", a.authed(a.wave2cComposeGetSubresource))
	mux.Handle("PUT /api/servers/{id}/docker/compose/{project}/files", a.authed(a.wave2cComposeUpdateFiles))
}

func (a *API) wave2cCronPreview(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "cron", "write") {
		return
	}
	m := a.ensureWave2C()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("automation module unavailable"))
		return
	}
	m.cronHTTP.Preview(w, r)
}

func (a *API) wave2cCronListJobs(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "cron", "read") {
		return
	}
	m := a.ensureWave2C()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("automation module unavailable"))
		return
	}
	m.cronHTTP.ListJobs(w, r)
}

func (a *API) wave2cCronCreateJob(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "cron", "write") {
		return
	}
	m := a.ensureWave2C()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("automation module unavailable"))
		return
	}
	m.cronHTTP.CreateJob(w, r)
}

func (a *API) wave2cCronUpdateJob(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "cron", "write") {
		return
	}
	m := a.ensureWave2C()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("automation module unavailable"))
		return
	}
	m.cronHTTP.UpdateJob(w, r)
}

func (a *API) wave2cCronDeleteJob(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "cron", "write") {
		return
	}
	m := a.ensureWave2C()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("automation module unavailable"))
		return
	}
	m.cronHTTP.DeleteJob(w, r)
}

func (a *API) wave2cCronToggleJob(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "cron", "write") {
		return
	}
	m := a.ensureWave2C()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("automation module unavailable"))
		return
	}
	m.cronHTTP.ToggleJob(w, r)
}

func (a *API) wave2cCronRunJob(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "cron", "write") {
		return
	}
	m := a.ensureWave2C()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("automation module unavailable"))
		return
	}
	m.cronHTTP.RunJob(w, r)
}

func (a *API) wave2cCronListExecutions(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "cron", "read") {
		return
	}
	m := a.ensureWave2C()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("automation module unavailable"))
		return
	}
	m.cronHTTP.ListExecutions(w, r)
}

func (a *API) wave2cComposeListProjects(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "read") {
		return
	}
	m := a.ensureWave2C()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("container module unavailable"))
		return
	}
	m.composeHTTP.ListProjects(w, r)
}

func (a *API) wave2cComposeCreateProject(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	m := a.ensureWave2C()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("container module unavailable"))
		return
	}
	m.composeHTTP.CreateProject(w, r)
}

func (a *API) wave2cComposeDeleteProject(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	m := a.ensureWave2C()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("container module unavailable"))
		return
	}
	m.composeHTTP.DeleteProject(w, r)
}

func (a *API) wave2cComposeGetSubresource(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.PathValue("sub")) != "files" {
		httpkit.WriteError(w, r, httpkit.NotFound("compose resource not found"))
		return
	}
	// Reading unmasked .env secrets requires write privilege; masked-only reads allow docker:read.
	maskOnly, _ := strconv.ParseBool(r.URL.Query().Get("masked"))
	action := "write"
	if maskOnly {
		action = "read"
	}
	if !a.authorizeRequest(w, r, "docker", action) {
		return
	}
	m := a.ensureWave2C()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("container module unavailable"))
		return
	}
	m.composeHTTP.GetProjectFiles(w, r)
}

func (a *API) wave2cComposeUpdateFiles(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "docker", "write") {
		return
	}
	m := a.ensureWave2C()
	if m == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("container module unavailable"))
		return
	}
	m.composeHTTP.UpdateProjectFiles(w, r)
}
