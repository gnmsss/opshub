package api

import (
	"bytes"
	"context"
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

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	containerdomain "opshub/internal/modules/container/domain"
	nodedomain "opshub/internal/modules/node/domain"
	"opshub/internal/platform/eventbus"
	"opshub/internal/server/backup"
	"opshub/internal/server/docker"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

type apiWave2CMemExec struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (m *apiWave2CMemExec) Exec(_ context.Context, _ string, req nodedomain.ExecRequest) (*nodedomain.ExecResult, error) {
	return &nodedomain.ExecResult{Stdout: []byte("executed:" + strings.Join(req.Args, " ")), ExitCode: 0}, nil
}
func (m *apiWave2CMemExec) ReadFile(_ context.Context, _ string, p string, _ int64) ([]byte, *nodedomain.FileMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.files[p]
	if !ok {
		return nil, nil, status.Error(codes.NotFound, "not found")
	}
	return append([]byte(nil), b...), &nodedomain.FileMeta{Path: p, Size: int64(len(b))}, nil
}
func (m *apiWave2CMemExec) WriteFile(_ context.Context, _ string, p string, data []byte, mode uint32, overwrite bool) (*nodedomain.FileMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !overwrite {
		if _, exists := m.files[p]; exists {
			return nil, status.Error(codes.AlreadyExists, "already exists")
		}
	}
	m.files[p] = append([]byte(nil), data...)
	return &nodedomain.FileMeta{Path: p, Size: int64(len(data)), Mode: mode}, nil
}
func (m *apiWave2CMemExec) ListDir(context.Context, string, string) ([]nodedomain.FileMeta, error) {
	return nil, nil
}
func (m *apiWave2CMemExec) MakeDir(context.Context, string, string) error         { return nil }
func (m *apiWave2CMemExec) Rename(context.Context, string, string, string) error  { return nil }
func (m *apiWave2CMemExec) Remove(context.Context, string, []string) error        { return nil }
func (m *apiWave2CMemExec) Chmod(context.Context, string, string, uint32) error   { return nil }

type apiWave2CComposeRunner struct {
	mu      sync.Mutex
	upCalls int
}

func (r *apiWave2CComposeRunner) UpDetached(_ context.Context, _, projectName, _, _ string, out func([]byte)) error {
	r.mu.Lock()
	r.upCalls++
	r.mu.Unlock()
	if out != nil {
		out([]byte("Starting " + projectName + " ... done\n"))
	}
	return nil
}
func (r *apiWave2CComposeRunner) DiscoverProject(context.Context, string, string) (string, string, error) {
	return "", "", containerdomain.ErrComposeNotFound
}

func newWave2CTestAPI(t *testing.T) (http.Handler, *store.Store, string, *http.Cookie) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	box, err := secret.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("secret.New: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	bk := backup.NewManager(st, h, box, log)
	bus := eventbus.New(16, 1, log)
	t.Cleanup(func() { _ = bus.Shutdown(context.Background()) })

	u, err := st.CreateUser(context.Background(), "admin", "hash")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	sessTok, err := st.CreateSession(context.Background(), u.ID, time.Hour)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	enrollTok, _, err := st.CreateEnrollToken(context.Background(), u.ID, time.Hour)
	if err != nil {
		t.Fatalf("create enroll token: %v", err)
	}
	srv, _, err := st.RegisterServer(context.Background(), enrollTok, store.HostInfo{Hostname: "wave2c-host"})
	if err != nil {
		t.Fatalf("register server: %v", err)
	}

	memExec := &apiWave2CMemExec{files: map[string][]byte{}}
	runner := &apiWave2CComposeRunner{}

	a := New(Config{
		EventBus:      bus,
		NodeExecutor:  memExec,
		ComposeRunner: runner,
	}, st, h, nil, bk, box, log)

	return a.Handler(), st, srv.ID, &http.Cookie{Name: sessionCookie, Value: sessTok}
}

func doAuthedJSON(t *testing.T, handler http.Handler, cookie *http.Cookie, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = bytes.NewBufferString(body)
	}
	req := httptest.NewRequest(method, target, r)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestWave2CCronHTTPEndpoints(t *testing.T) {
	handler, _, srvID, cookie := newWave2CTestAPI(t)

	// 1. POST /api/cron/preview valid & invalid (422 VALIDATION_ERROR)
	rec := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/cron/preview", `{"cron_expr":"*/5 * * * *"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview valid status=%d body=%s", rec.Code, rec.Body.String())
	}
	var preview struct {
		Valid       bool     `json:"valid"`
		Description string   `json:"description"`
		NextRuns    []string `json:"next_runs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &preview); err != nil || !preview.Valid || len(preview.NextRuns) != 5 || preview.Description == "" {
		t.Fatalf("unexpected preview response: %s", rec.Body.String())
	}

	recBad := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/cron/preview", `{"cron_expr":"not a cron"}`)
	if recBad.Code != http.StatusUnprocessableEntity || !strings.Contains(recBad.Body.String(), "VALIDATION_ERROR") {
		t.Fatalf("expected 422 VALIDATION_ERROR for bad cron, got %d %s", recBad.Code, recBad.Body.String())
	}

	// 2. POST /api/cron/jobs
	createBody := `{"server_id":"` + srvID + `","name":"Nightly Cleanup","task_type":"shell","cron_expr":"0 3 * * *","payload":{"script":"echo clean"}}`
	recCreate := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/cron/jobs", createBody)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("create cron job status=%d body=%s", recCreate.Code, recCreate.Body.String())
	}
	var created struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.Unmarshal(recCreate.Body.Bytes(), &created); err != nil || created.ID == "" || !created.Enabled {
		t.Fatalf("unexpected created cron job: %s", recCreate.Body.String())
	}

	// 3. GET /api/cron/jobs with filters
	recList := doAuthedJSON(t, handler, cookie, http.MethodGet, "/api/cron/jobs?server_id="+srvID+"&task_type=shell&enabled=true&q=Nightly", "")
	if recList.Code != http.StatusOK || !strings.Contains(recList.Body.String(), created.ID) {
		t.Fatalf("list cron jobs status=%d body=%s", recList.Code, recList.Body.String())
	}

	// 4. PATCH /api/cron/jobs/{id}
	recPatch := doAuthedJSON(t, handler, cookie, http.MethodPatch, "/api/cron/jobs/"+created.ID, `{"cron_expr":"*/15 * * * *"}`)
	if recPatch.Code != http.StatusOK || !strings.Contains(recPatch.Body.String(), "*/15 * * * *") {
		t.Fatalf("patch cron job status=%d body=%s", recPatch.Code, recPatch.Body.String())
	}

	// 5. POST /api/cron/jobs/{id}/toggle
	recToggle := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/cron/jobs/"+created.ID+"/toggle", `{}`)
	if recToggle.Code != http.StatusOK || !strings.Contains(recToggle.Body.String(), `"enabled":false`) {
		t.Fatalf("toggle cron job status=%d body=%s", recToggle.Code, recToggle.Body.String())
	}

	// 6. POST /api/cron/jobs/{id}/run (manual immediate execution)
	recRun := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/cron/jobs/"+created.ID+"/run", `{}`)
	if recRun.Code != http.StatusOK || !strings.Contains(recRun.Body.String(), `"status":"succeeded"`) {
		t.Fatalf("run cron job status=%d body=%s", recRun.Code, recRun.Body.String())
	}

	// 7. GET /api/cron/jobs/{id}/executions
	recExecs := doAuthedJSON(t, handler, cookie, http.MethodGet, "/api/cron/jobs/"+created.ID+"/executions?page=1&page_size=10", "")
	if recExecs.Code != http.StatusOK || !strings.Contains(recExecs.Body.String(), `"total":1`) {
		t.Fatalf("list cron executions status=%d body=%s", recExecs.Code, recExecs.Body.String())
	}

	// 8. DELETE /api/cron/jobs/{id}
	recDel := doAuthedJSON(t, handler, cookie, http.MethodDelete, "/api/cron/jobs/"+created.ID, "")
	if recDel.Code != http.StatusOK {
		t.Fatalf("delete cron job status=%d body=%s", recDel.Code, recDel.Body.String())
	}
}

func TestWave2CComposeOnlineEditorHTTPEndpoints(t *testing.T) {
	handler, _, srvID, cookie := newWave2CTestAPI(t)

	// 1. Create with deploy=true streams NDJSON
	createPayload := `{"name":"demo-app","work_dir":"/opt/stacks/demo-app","compose_yaml":"services:\n  web:\n    image: nginx:alpine\n","env_content":"SECRET_TOKEN=topsecret\n","deploy":true}`
	recCreate := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srvID+"/docker/compose/projects", createPayload)
	if recCreate.Code != http.StatusOK {
		t.Fatalf("create compose project status=%d body=%s", recCreate.Code, recCreate.Body.String())
	}
	if !strings.Contains(recCreate.Header().Get("Content-Type"), "application/x-ndjson") ||
		!strings.Contains(recCreate.Body.String(), `"type":"log"`) ||
		!strings.Contains(recCreate.Body.String(), `"ok":true`) {
		t.Fatalf("expected NDJSON deploy stream, ct=%q body=%s", recCreate.Header().Get("Content-Type"), recCreate.Body.String())
	}

	// 2. GET /api/servers/{id}/docker/compose/{project}/files (verifies no ServeMux conflict with receipts/{audit}!)
	recGet := doAuthedJSON(t, handler, cookie, http.MethodGet, "/api/servers/"+srvID+"/docker/compose/demo-app/files", "")
	if recGet.Code != http.StatusOK {
		t.Fatalf("get compose files status=%d body=%s", recGet.Code, recGet.Body.String())
	}
	var view struct {
		Revision    int    `json:"revision"`
		ComposeYAML string `json:"compose_yaml"`
		EnvContent  string `json:"env_content"`
		EnvMasked   string `json:"env_masked"`
	}
	if err := json.Unmarshal(recGet.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode view: %v", err)
	}
	if view.Revision != 1 || !strings.Contains(view.ComposeYAML, "nginx:alpine") ||
		!strings.Contains(view.EnvMasked, "SECRET_TOKEN=********") ||
		!strings.Contains(view.EnvContent, "SECRET_TOKEN=topsecret") {
		t.Fatalf("unexpected compose files view: %+v", view)
	}

	// 3. PUT with invalid YAML returns 422 VALIDATION_ERROR
	recBadYAML := doAuthedJSON(t, handler, cookie, http.MethodPut, "/api/servers/"+srvID+"/docker/compose/demo-app/files",
		`{"compose_yaml":"not: [valid: yaml","revision":1}`)
	if recBadYAML.Code != http.StatusUnprocessableEntity || !strings.Contains(recBadYAML.Body.String(), "VALIDATION_ERROR") {
		t.Fatalf("expected 422 VALIDATION_ERROR for invalid YAML, got %d %s", recBadYAML.Code, recBadYAML.Body.String())
	}

	// 4. PUT with valid revision 1 succeeds and bumps revision to 2
	recPut := doAuthedJSON(t, handler, cookie, http.MethodPut, "/api/servers/"+srvID+"/docker/compose/demo-app/files",
		`{"compose_yaml":"services:\n  web:\n    image: nginx:1.27\n","env_content":"SECRET_TOKEN=rotated\n","revision":1,"redeploy":false}`)
	if recPut.Code != http.StatusOK || !strings.Contains(recPut.Body.String(), `"revision":2`) {
		t.Fatalf("update compose files status=%d body=%s", recPut.Code, recPut.Body.String())
	}

	// 5. PUT with stale revision 1 returns 409 CONFLICT
	recStale := doAuthedJSON(t, handler, cookie, http.MethodPut, "/api/servers/"+srvID+"/docker/compose/demo-app/files",
		`{"compose_yaml":"services:\n  web:\n    image: nginx:1.27\n","revision":1}`)
	if recStale.Code != http.StatusConflict || !strings.Contains(recStale.Body.String(), "CONFLICT") {
		t.Fatalf("expected 409 CONFLICT for stale revision, got %d %s", recStale.Code, recStale.Body.String())
	}

	// 6. NEW-04: Create project with deploy=false -> persists in GET /api/servers/{id}/docker/compose/projects
	//    and appears in BOTH /api/docker/overview and /api/docker/containers as status="stopped", total=0, running=0, managed=true,
	//    and can be deleted via DELETE /api/servers/{id}/docker/compose/projects/{project}.
	recStopped := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/servers/"+srvID+"/docker/compose/projects",
		`{"name":"stopped-stack","work_dir":"/opt/stacks/stopped-stack","compose_yaml":"services:\n  cache:\n    image: redis:alpine\n","deploy":false}`)
	if recStopped.Code != http.StatusCreated {
		t.Fatalf("create stopped compose project status=%d body=%s", recStopped.Code, recStopped.Body.String())
	}

	recProjList := doAuthedJSON(t, handler, cookie, http.MethodGet, "/api/servers/"+srvID+"/docker/compose/projects", "")
	if recProjList.Code != http.StatusOK || !strings.Contains(recProjList.Body.String(), `"stopped-stack"`) {
		t.Fatalf("list compose projects status=%d body=%s", recProjList.Code, recProjList.Body.String())
	}

	for _, overviewURL := range []string{
		"/api/docker/overview?server_id=" + srvID,
		"/api/docker/containers?server_id=" + srvID,
	} {
		recOv := doAuthedJSON(t, handler, cookie, http.MethodGet, overviewURL, "")
		if recOv.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", overviewURL, recOv.Code, recOv.Body.String())
		}
		var ov struct {
			ComposeProjects []struct {
				ServerID    string `json:"server_id"`
				Name        string `json:"name"`
				WorkDir     string `json:"work_dir"`
				ComposeFile string `json:"compose_file"`
				Managed     bool   `json:"managed"`
				Status      string `json:"status"`
				Total       int    `json:"total"`
				Running     int    `json:"running"`
			} `json:"compose_projects"`
		}
		if err := json.Unmarshal(recOv.Body.Bytes(), &ov); err != nil {
			t.Fatalf("decode %s: %v", overviewURL, err)
		}
		found := false
		for _, p := range ov.ComposeProjects {
			if p.ServerID == srvID && p.Name == "stopped-stack" {
				found = true
				if !p.Managed || p.Status != "stopped" || p.Total != 0 || p.Running != 0 || p.WorkDir != "/opt/stacks/stopped-stack" || p.ComposeFile != "docker-compose.yml" {
					t.Fatalf("unexpected stopped compose_projects entry in %s: %+v", overviewURL, p)
				}
			}
		}
		if !found {
			t.Fatalf("stopped-stack missing from %s compose_projects: %s", overviewURL, recOv.Body.String())
		}
	}

	// Delete stopped-stack metadata
	recDelProj := doAuthedJSON(t, handler, cookie, http.MethodDelete, "/api/servers/"+srvID+"/docker/compose/projects/stopped-stack", "")
	if recDelProj.Code != http.StatusOK {
		t.Fatalf("delete compose project status=%d body=%s", recDelProj.Code, recDelProj.Body.String())
	}
	recOvAfter := doAuthedJSON(t, handler, cookie, http.MethodGet, "/api/docker/overview?server_id="+srvID, "")
	if strings.Contains(recOvAfter.Body.String(), `"stopped-stack"`) {
		t.Fatalf("stopped-stack still present after delete: %s", recOvAfter.Body.String())
	}
}

func TestWave2CBackupCustomCronAndL2RestoreGuard(t *testing.T) {
	handler, st, srvID, cookie := newWave2CTestAPI(t)

	// 1. Create backup job with custom 5-field cron_expr
	storages, err := st.ListStorages(context.Background())
	if err != nil || len(storages) == 0 {
		t.Fatalf("list storages: %v", err)
	}
	sid := storages[0].ID

	jobBody := `{"name":"Custom Cron Dir Backup","server_id":"` + srvID + `","kind":"dir","source":{"path":"/opt/data"},"storage_id":` + strconv.FormatInt(sid, 10) + `,"schedule":{"kind":"cron","cron_expr":"30 4 * * 1-5"},"keep":7,"enabled":true}`
	recJob := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/backup/jobs", jobBody)
	if recJob.Code != http.StatusOK || !strings.Contains(recJob.Body.String(), `"cron_expr":"30 4 * * 1-5"`) {
		t.Fatalf("create custom cron backup job status=%d body=%s", recJob.Code, recJob.Body.String())
	}

	// 2. L2 Restore guard rejects mismatched confirm_target with 422 VALIDATION_ERROR
	rec := &store.BackupRecord{
		ServerID:  srvID,
		Kind:      "dir",
		Source:    store.BackupSource{Path: "/opt/data"},
		Label:     "/opt/data",
		StorageID: sid,
		Status:    "running",
		StartedAt: 1000,
	}
	if err := st.SaveRecord(context.Background(), rec); err != nil {
		t.Fatalf("save running record: %v", err)
	}
	rec.Location = "/opt/opshub/backups/data.tar.gz"
	rec.Size = 100
	rec.Status = "success"
	rec.FinishedAt = 1005
	if err := st.SaveRecord(context.Background(), rec); err != nil {
		t.Fatalf("complete record: %v", err)
	}

	recGuard := doAuthedJSON(t, handler, cookie, http.MethodPost, "/api/backup/records/"+strconv.FormatInt(rec.ID, 10)+"/restore",
		`{"confirm_target":"wrong-target"}`)
	if recGuard.Code != http.StatusUnprocessableEntity || !strings.Contains(recGuard.Body.String(), "VALIDATION_ERROR") {
		t.Fatalf("expected 422 VALIDATION_ERROR for L2 confirm_target mismatch, got %d %s", recGuard.Code, recGuard.Body.String())
	}
}

func TestResolveComposeProjectFallbackOnZeroContainers(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "compose-fallback.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	box, err := secret.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("secret.New: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	u, err := st.CreateUser(context.Background(), "admin", "hash")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	enrollTok, _, err := st.CreateEnrollToken(context.Background(), u.ID, time.Hour)
	if err != nil {
		t.Fatalf("create enroll token: %v", err)
	}
	srv, _, err := st.RegisterServer(context.Background(), enrollTok, store.HostInfo{Hostname: "compose-node"})
	if err != nil {
		t.Fatalf("register server: %v", err)
	}

	memExec := &apiWave2CMemExec{files: map[string][]byte{}}
	a := New(Config{NodeExecutor: memExec, ComposeRunner: &apiWave2CComposeRunner{}}, st, h, nil, nil, box, log)

	// Use HTTP endpoint to create the managed project with deploy=false (0 containers on host).
	sessTok, err := st.CreateSession(context.Background(), u.ID, time.Hour)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	cookie := &http.Cookie{Name: sessionCookie, Value: sessTok}
	rec := doAuthedJSON(t, a.Handler(), cookie, http.MethodPost, "/api/servers/"+srv.ID+"/docker/compose/projects",
		`{"name":"reup-stack","work_dir":"/opt/stacks/reup-stack","compose_file":"compose.yaml","compose_yaml":"services:\n  web:\n    image: nginx:alpine\n","deploy":false}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create project status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Verify resolveComposeProject returns persisted work_dir/compose_file when Docker has 0 containers.
	fakeCtrl := &stubDockerContainersControl{containersJSON: `[]`}
	proj, err := a.resolveComposeProject(context.Background(), srv.ID, "reup-stack", docker.New(fakeCtrl))
	if err != nil {
		t.Fatalf("resolveComposeProject fallback failed: %v", err)
	}
	if proj.Name != "reup-stack" || proj.WorkingDir != "/opt/stacks/reup-stack" || len(proj.ConfigFiles) != 1 || proj.ConfigFiles[0] != "/opt/stacks/reup-stack/compose.yaml" {
		t.Fatalf("unexpected fallback project: %+v", proj)
	}

	// Verify resolveComposeProject does NOT mask ErrComposeProjectIdentity when live containers have conflicting labels.
	conflictCtrl := &stubDockerContainersControl{
		containersJSON: `[
			{"Id":"c1","Names":["/a"],"State":"running","Labels":{"com.docker.compose.project":"reup-stack","com.docker.compose.project.working_dir":"/opt/a","com.docker.compose.project.config_files":"/opt/a/docker-compose.yml"}},
			{"Id":"c2","Names":["/b"],"State":"running","Labels":{"com.docker.compose.project":"reup-stack","com.docker.compose.project.working_dir":"/opt/b","com.docker.compose.project.config_files":"/opt/b/docker-compose.yml"}}
		]`,
	}
	if _, err := a.resolveComposeProject(context.Background(), srv.ID, "reup-stack", docker.New(conflictCtrl)); err != docker.ErrComposeProjectIdentity {
		t.Fatalf("expected ErrComposeProjectIdentity not to be masked, got %v", err)
	}
}

type stubDockerContainersControl struct {
	agentv1.AgentControlServiceClient
	containersJSON string
}

func (s *stubDockerContainersControl) Docker(_ context.Context, _ *agentv1.DockerRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_DockerClient, error) {
	return &stubDockerStream{data: []byte(s.containersJSON)}, nil
}

type stubDockerStream struct {
	grpc.ClientStream
	data []byte
	sent bool
}

func (s *stubDockerStream) Recv() (*agentv1.DockerResponse, error) {
	if s.sent {
		return nil, io.EOF
	}
	s.sent = true
	return &agentv1.DockerResponse{
		Status:      200,
		ContentType: "application/json",
		Data:        s.data,
	}, nil
}
