package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/backup"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

// wave5aFakeAgentControl provides a real-disk-backed fake AgentControlServiceClient
// routed via AgentRouter so Wave 5A HTTP handlers can be verified end-to-end.
type wave5aFakeAgentControl struct {
	agentv1.AgentControlServiceClient
	mu             sync.Mutex
	rootDir        string
	dockerCalls    []wave5aDockerReq
	execCalls      [][]string
	redisCommands  [][]string
	failNginxTest  bool
	accessLogLines string
}

type wave5aDockerReq struct {
	Method       string
	Path         string
	RegistryAuth string
}

type wave5aDockerStream struct {
	grpc.ClientStream
	msgs []*agentv1.DockerResponse
	idx  int
}

func (s *wave5aDockerStream) Recv() (*agentv1.DockerResponse, error) {
	if s.idx >= len(s.msgs) {
		return nil, io.EOF
	}
	m := s.msgs[s.idx]
	s.idx++
	return m, nil
}

type wave5aExecStream struct {
	grpc.ClientStream
	msgs []*agentv1.ExecResponse
	idx  int
}

func (s *wave5aExecStream) Recv() (*agentv1.ExecResponse, error) {
	if s.idx >= len(s.msgs) {
		return nil, io.EOF
	}
	m := s.msgs[s.idx]
	s.idx++
	return m, nil
}

type wave5aReadFileStream struct {
	grpc.ClientStream
	msgs []*agentv1.ReadFileResponse
	idx  int
}

func (s *wave5aReadFileStream) Recv() (*agentv1.ReadFileResponse, error) {
	if s.idx >= len(s.msgs) {
		return nil, io.EOF
	}
	m := s.msgs[s.idx]
	s.idx++
	return m, nil
}

type wave5aWriteFileStream struct {
	grpc.ClientStream
	rootDir string
	path    string
	mode    os.FileMode
	buf     bytes.Buffer
}

func (s *wave5aWriteFileStream) Send(req *agentv1.WriteFileRequest) error {
	switch p := req.GetPayload().(type) {
	case *agentv1.WriteFileRequest_Header:
		s.path = p.Header.GetPath()
		s.mode = os.FileMode(p.Header.GetMode())
		if s.mode == 0 {
			s.mode = 0o644
		}
	case *agentv1.WriteFileRequest_Data:
		s.buf.Write(p.Data)
	}
	return nil
}

func (s *wave5aWriteFileStream) CloseAndRecv() (*agentv1.WriteFileResponse, error) {
	full := s.path
	if !strings.HasPrefix(full, s.rootDir) {
		full = filepath.Join(s.rootDir, strings.TrimPrefix(s.path, "/"))
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(full, s.buf.Bytes(), s.mode); err != nil {
		return nil, err
	}
	return &agentv1.WriteFileResponse{Info: &agentv1.FileInfo{Path: s.path, Size: int64(s.buf.Len())}}, nil
}

func (f *wave5aFakeAgentControl) mapPath(p string) string {
	if strings.HasPrefix(p, f.rootDir) {
		return p
	}
	return filepath.Join(f.rootDir, strings.TrimPrefix(p, "/"))
}

func (f *wave5aFakeAgentControl) WriteFile(_ context.Context, _ ...grpc.CallOption) (agentv1.AgentControlService_WriteFileClient, error) {
	return &wave5aWriteFileStream{rootDir: f.rootDir}, nil
}

func (f *wave5aFakeAgentControl) ReadFile(_ context.Context, req *agentv1.ReadFileRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_ReadFileClient, error) {
	data, err := os.ReadFile(f.mapPath(req.GetPath()))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, status.Error(codes.NotFound, "not found")
		}
		return nil, err
	}
	return &wave5aReadFileStream{
		msgs: []*agentv1.ReadFileResponse{
			{Info: &agentv1.FileInfo{Path: req.GetPath(), Size: int64(len(data))}, Data: data},
		},
	}, nil
}

func (f *wave5aFakeAgentControl) Remove(_ context.Context, req *agentv1.RemoveRequest, _ ...grpc.CallOption) (*agentv1.RemoveResponse, error) {
	for _, p := range req.GetPaths() {
		_ = os.RemoveAll(f.mapPath(p))
	}
	return &agentv1.RemoveResponse{}, nil
}

func (f *wave5aFakeAgentControl) ListDir(_ context.Context, req *agentv1.ListDirRequest, _ ...grpc.CallOption) (*agentv1.ListDirResponse, error) {
	if _, err := os.Stat(f.mapPath(req.GetPath())); err != nil {
		return nil, status.Error(codes.NotFound, "not found")
	}
	return &agentv1.ListDirResponse{Path: req.GetPath()}, nil
}

func (f *wave5aFakeAgentControl) Docker(ctx context.Context, req *agentv1.DockerRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_DockerClient, error) {
	var auth string
	if md, ok := metadata.FromOutgoingContext(ctx); ok {
		if vals := md.Get("x-registry-auth"); len(vals) > 0 {
			auth = vals[0]
		}
	}
	f.mu.Lock()
	f.dockerCalls = append(f.dockerCalls, wave5aDockerReq{
		Method:       req.GetMethod(),
		Path:         req.GetPath(),
		RegistryAuth: auth,
	})
	f.mu.Unlock()

	var st int32 = 200
	var ct = "application/json"
	var body []byte
	switch {
	case req.GetMethod() == http.MethodGet && strings.HasPrefix(req.GetPath(), "/containers/json"):
		body = []byte(`[]`)
	case req.GetMethod() == http.MethodPost && strings.HasPrefix(req.GetPath(), "/containers/create"):
		st = 201
		body = []byte(`{"Id":"ct-wave5a-1","Warnings":[]}`)
	case req.GetMethod() == http.MethodPost && strings.HasSuffix(req.GetPath(), "/start"):
		st = 204
	case req.GetMethod() == http.MethodGet && req.GetPath() == "/networks":
		body = []byte(`[{"Id":"n1","Name":"bridge","Driver":"bridge","Scope":"local"}]`)
	case req.GetMethod() == http.MethodPost && req.GetPath() == "/networks/create":
		st = 201
		body = []byte(`{"Id":"n-custom"}`)
	case req.GetMethod() == http.MethodDelete && strings.HasPrefix(req.GetPath(), "/networks/"):
		st = 204
	case req.GetMethod() == http.MethodGet && req.GetPath() == "/volumes":
		body = []byte(`{"Volumes":[{"Name":"v1","Driver":"local","Mountpoint":"/var/lib/docker/volumes/v1"}]}`)
	case req.GetMethod() == http.MethodPost && req.GetPath() == "/volumes/create":
		st = 201
		body = []byte(`{"Name":"v-new","Driver":"local"}`)
	case req.GetMethod() == http.MethodDelete && strings.HasPrefix(req.GetPath(), "/volumes/"):
		st = 204
	case req.GetMethod() == http.MethodPost && (req.GetPath() == "/volumes/prune" || strings.HasPrefix(req.GetPath(), "/volumes/prune?")):
		if strings.Contains(req.GetPath(), "filters=") {
			body = []byte(`{"VolumesDeleted":["old-vol","named-unused"],"SpaceReclaimed":4096}`)
		} else {
			body = []byte(`{"VolumesDeleted":["old-vol"],"SpaceReclaimed":2048}`)
		}
	case req.GetMethod() == http.MethodPost && strings.HasPrefix(req.GetPath(), "/images/create"):
		body = []byte("{\"status\":\"Pull complete\"}\n")
	case req.GetMethod() == http.MethodGet && strings.HasSuffix(req.GetPath(), "/get"):
		ct = "application/x-tar"
		body = []byte("FAKE-IMAGE-TAR")
	case req.GetMethod() == http.MethodPost && strings.HasPrefix(req.GetPath(), "/images/load"):
		body = []byte("{\"stream\":\"Loaded image: demo:1.0\\n\"}\n")
	default:
		st = 404
		body = []byte(`{"message":"not found"}`)
	}
	return &wave5aDockerStream{msgs: []*agentv1.DockerResponse{{Status: st, ContentType: ct, Data: body}}}, nil
}

func (f *wave5aFakeAgentControl) Exec(ctx context.Context, req *agentv1.ExecRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_ExecClient, error) {
	argv := req.GetArgv()
	f.mu.Lock()
	f.execCalls = append(f.execCalls, append([]string(nil), argv...))
	failNginxTest := f.failNginxTest
	f.mu.Unlock()

	joined := strings.Join(argv, " ")
	nginxArgv := argv
	if len(argv) >= 4 && argv[0] == "docker" && argv[1] == "exec" && argv[2] == web.ContainerName {
		nginxArgv = argv[3:]
	}
	var stdout, stderr string
	var exitCode int32

	switch {
	case len(nginxArgv) == 2 && filepath.Base(nginxArgv[0]) == "nginx" && nginxArgv[1] == "-t":
		if failNginxTest {
			exitCode, stderr = 1, "nginx: fixture configuration rejected"
		}
	case len(argv) == 3 && argv[0] == "test" && argv[1] == "-f":
		info, err := os.Stat(f.mapPath(argv[2]))
		if os.IsNotExist(err) {
			exitCode = 1
		} else if err != nil {
			return nil, err
		} else if !info.Mode().IsRegular() {
			exitCode = 1
		}
	case len(argv) >= 2 && argv[0] == "mkdir":
		for _, p := range argv[2:] {
			_ = os.MkdirAll(f.mapPath(p), 0o755)
		}
	case len(argv) >= 2 && argv[0] == "docker" && argv[1] == "compose":
		stdout = "compose ok\n"
	case len(argv) >= 1 && argv[0] == "tail":
		stdout = f.accessLogLines
	case len(argv) >= 1 && argv[0] == "mysql":
		in := string(req.GetStdin())
		if strings.Contains(in, "information_schema.tables") {
			stdout = "users\t42\t16384\tInnoDB\n"
		} else if strings.Contains(in, "information_schema.columns") {
			stdout = "id\tbigint\tNO\tPRI\t\tauto_increment\n"
		} else if strings.Contains(in, "SHOW GLOBAL STATUS") {
			stdout = "Uptime\t1000\nThreads_connected\t7\nQuestions\t5000\nInnodb_buffer_pool_read_requests\t1000\nInnodb_buffer_pool_reads\t10\nTable_locks_waited\t0\n"
		} else if strings.Contains(in, "SHOW GLOBAL VARIABLES") {
			stdout = "max_connections\t151\ninnodb_buffer_pool_size\t134217728\n"
		} else if strings.Contains(in, "events_statements_summary_by_digest") {
			stdout = "app\tSELECT * FROM orders\t245.50\t12\n"
		} else if strings.Contains(in, "LIMIT 500") {
			stdout = "id\tname\n1\talice\n2\tbob\n"
		} else {
			stdout = "8.4.0\n"
		}
	case len(argv) >= 1 && argv[0] == "redis-cli":
		f.mu.Lock()
		f.redisCommands = append(f.redisCommands, append([]string(nil), argv...))
		f.mu.Unlock()
		switch {
		case strings.Contains(joined, " SCAN "):
			stdout = "0\nuser:1\nuser:2\n"
		case strings.Contains(joined, " TYPE "):
			stdout = "string\n"
		case strings.Contains(joined, " TTL "):
			stdout = "120\n"
		case strings.Contains(joined, " GETRANGE "):
			stdout = "cached-value\n"
		case strings.Contains(joined, " STRLEN "):
			stdout = "12\n"
		case strings.Contains(joined, " SET ") || strings.Contains(joined, " EXPIRE "):
			stdout = "OK\n"
		case strings.Contains(joined, " DEL "):
			stdout = "1\n"
		case strings.Contains(joined, " INFO"):
			stdout = "redis_version:7.2.5\nuptime_in_seconds:3600\nconnected_clients:5\ninstantaneous_ops_per_sec:120\nused_memory:1048576\nused_memory_human:1.00M\n"
		case strings.Contains(joined, " SLOWLOG "):
			stdout = "1) 1) (integer) 1\n   2) (integer) 1700000000\n   3) (integer) 15000\n   4) 1) \"HGETALL\"\n      2) \"big:hash\"\n"
		}
	case len(argv) >= 3 && argv[0] == "sh" && argv[1] == "-c":
		// Execute real shell script inside f.rootDir for full-site backup/restore!
		script := argv[2]
		// Rewrite paths inside env and script to stay completely inside f.rootDir.
		env := append(os.Environ(), req.GetEnv()...)
		remappedEnv := make([]string, 0, len(env))
		for _, kv := range env {
			k, v, ok := strings.Cut(kv, "=")
			if ok && strings.HasPrefix(k, "OPSHUB_") && strings.HasPrefix(v, "/") && !strings.HasPrefix(v, f.rootDir) {
				v = f.mapPath(v)
			}
			remappedEnv = append(remappedEnv, k+"="+v)
		}
		// Replace Linux-only `ln -T --` (GNU coreutils) for macOS test host compatibility.
		// Nginx validation is handled as independent argv above, never shell text.
		script = strings.ReplaceAll(script, "ln -T --", "ln --")
		cmd := exec.CommandContext(ctx, "sh", "-c", script)
		cmd.Env = remappedEnv
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		if err := cmd.Run(); err != nil {
			exitCode = 1
			if ee, ok := err.(*exec.ExitError); ok {
				exitCode = int32(ee.ExitCode())
			}
		}
		stdout = outBuf.String()
		stderr = errBuf.String()
	}

	msgs := []*agentv1.ExecResponse{}
	if stdout != "" {
		msgs = append(msgs, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stdout{Stdout: []byte(stdout)}})
	}
	if stderr != "" {
		msgs = append(msgs, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte(stderr)}})
	}
	msgs = append(msgs, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: exitCode}})
	return &wave5aExecStream{msgs: msgs}, nil
}

type wave5aStaticRouter struct {
	serverID string
	ctrl     agentv1.AgentControlServiceClient
}

func (r *wave5aStaticRouter) DialControl(_ context.Context, hostID string) (agentv1.AgentControlServiceClient, error) {
	if hostID != r.serverID {
		return nil, status.Error(codes.NotFound, "offline")
	}
	return r.ctrl, nil
}

func (r *wave5aStaticRouter) DialVerifiedControl(ctx context.Context, hostID string) (agentv1.AgentControlServiceClient, context.Context, error) {
	c, err := r.DialControl(ctx, hostID)
	return c, ctx, err
}

func (r *wave5aStaticRouter) HostStatus(hostID string) hub.Status {
	return hub.Status{Online: hostID == r.serverID, ControlTunnelAttached: hostID == r.serverID}
}

func (r *wave5aStaticRouter) Disconnect(string) {}

func setupWave5ATestEnv(t *testing.T) (*API, http.Handler, *store.Store, *store.Server, *http.Cookie, *http.Cookie, *wave5aFakeAgentControl) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "wave5a.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	box, err := secret.Open(dir)
	if err != nil {
		t.Fatalf("open secret box: %v", err)
	}
	st.SetSecretBox(box)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	issuer, _ := web.NewACMEWithStore(web.LetsEncrypt, "", dir, st, box)
	wm := web.NewManager(st, h, issuer, log)
	bk := backup.NewManager(st, h, box, log)

	ctx := context.Background()
	owner, err := st.CreateUser(ctx, "owner", "hash")
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	ownerTok, err := st.CreateSession(ctx, owner.ID, time.Hour)
	if err != nil {
		t.Fatalf("create owner session: %v", err)
	}
	enrollTok, _, err := st.CreateEnrollToken(ctx, owner.ID, time.Hour)
	if err != nil {
		t.Fatalf("create enroll token: %v", err)
	}
	srv, _, err := st.RegisterServer(ctx, enrollTok, store.HostInfo{Hostname: "wave5a-node"})
	if err != nil {
		t.Fatalf("register server: %v", err)
	}

	fakeCtrl := &wave5aFakeAgentControl{
		rootDir: filepath.Join(dir, "hostfs"),
		accessLogLines: strings.Join([]string{
			`10.0.0.1 - - [26/Nov/2026:00:00:01 +0000] "GET /api/health HTTP/1.1" 200 12 "-" "curl"`,
			`10.0.0.2 - - [26/Nov/2026:00:00:02 +0000] "POST /api/orders HTTP/1.1" 500 84 "-" "curl"`,
			`10.0.0.3 - - [26/Nov/2026:00:00:03 +0000] "GET /static/app.js HTTP/1.1" 502 44 "-" "curl"`,
		}, "\n") + "\n",
	}
	router := &wave5aStaticRouter{serverID: srv.ID, ctrl: fakeCtrl}

	a := New(Config{
		AppsDir:     "/opt/opshub/apps",
		AgentRouter: router,
	}, st, h, wm, bk, box, log)
	handler := a.Handler()

	ownerCookie := &http.Cookie{Name: sessionCookie, Value: ownerTok}

	// Create viewer account via Wave 1 identity API.
	createViewer := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/users",
		`{"username":"viewer5a","password":"ViewerPass123!","role":"viewer"}`)
	if createViewer.Code != http.StatusCreated {
		t.Fatalf("create viewer status=%d body=%s", createViewer.Code, createViewer.Body.String())
	}
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"viewer5a","password":"ViewerPass123!"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	var viewerCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == sessionCookie {
			viewerCookie = c
		}
	}
	if viewerCookie == nil {
		t.Fatalf("viewer login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}

	return a, handler, st, srv, ownerCookie, viewerCookie, fakeCtrl
}

func TestWave5ADockerRegistriesNetworksVolumesAndContainers(t *testing.T) {
	_, handler, st, srv, ownerCookie, viewerCookie, fakeCtrl := setupWave5ATestEnv(t)

	// 1. Private Docker Registry CRUD + encrypted password never returned in JSON.
	const plainSecret = "HarborSuperSecret!2026"
	rec := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/docker/registries",
		`{"name":"Corp Harbor","server_url":"harbor.example.com","username":"ci-bot","password":"`+plainSecret+`","is_default":true}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create registry status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), plainSecret) {
		t.Fatalf("create registry response leaked plaintext password: %s", rec.Body.String())
	}
	var createdReg struct {
		ID          string `json:"id"`
		HasPassword bool   `json:"has_password"`
		Revision    int64  `json:"revision"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &createdReg)
	if !createdReg.HasPassword || createdReg.Revision != 1 {
		t.Fatalf("unexpected registry response: %+v", createdReg)
	}

	// Verify DB row stores EncryptBound ciphertext (not plaintext).
	dbReg, err := st.GetDockerRegistry(context.Background(), "default", createdReg.ID)
	if err != nil || !strings.HasPrefix(dbReg.PasswordEnc, "enc:bound:v1:") || strings.Contains(dbReg.PasswordEnc, plainSecret) {
		t.Fatalf("expected EncryptBound ciphertext in DB, got %q err=%v", dbReg.PasswordEnc, err)
	}

	// List registries must never leak password.
	listRec := doAuthedJSON(t, handler, ownerCookie, http.MethodGet, "/api/docker/registries", "")
	if listRec.Code != http.StatusOK || strings.Contains(listRec.Body.String(), plainSecret) {
		t.Fatalf("list registries failed or leaked password: %d %s", listRec.Code, listRec.Body.String())
	}

	// Pull private image must wire X-Registry-Auth via gRPC metadata!
	pullRec := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/docker/images/pull",
		`{"image":"harbor.example.com/app/web:1.0","server_ids":["`+srv.ID+`"]}`)
	if pullRec.Code != http.StatusOK {
		t.Fatalf("docker pull status=%d body=%s", pullRec.Code, pullRec.Body.String())
	}
	sawAuthHeader := false
	for _, c := range fakeCtrl.dockerCalls {
		if strings.HasPrefix(c.Path, "/images/create") && c.RegistryAuth != "" {
			sawAuthHeader = true
		}
	}
	if !sawAuthHeader {
		t.Fatal("expected docker pull to inject X-Registry-Auth from matching private registry")
	}

	// Single container create, networks, volumes, export/import.
	ctRec := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/servers/"+srv.ID+"/docker/containers",
		`{"image":"nginx:alpine","name":"demo-web","ports":[{"host_port":8080,"container_port":80}],"binds":["data:/var/www"]}`)
	if ctRec.Code != http.StatusCreated {
		t.Fatalf("create container status=%d body=%s", ctRec.Code, ctRec.Body.String())
	}
	badBind := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/servers/"+srv.ID+"/docker/containers",
		`{"image":"nginx:alpine","binds":["/etc/shadow:/pwn:ro"]}`)
	if badBind.Code != http.StatusBadRequest {
		t.Fatalf("expected protected bind mount to return 400, got %d", badBind.Code)
	}

	if r := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/servers/"+srv.ID+"/docker/networks", `{"name":"net-demo","driver":"bridge","subnet":"172.30.0.0/16"}`); r.Code != http.StatusCreated {
		t.Fatalf("create network status=%d body=%s", r.Code, r.Body.String())
	}
	if r := doAuthedJSON(t, handler, ownerCookie, http.MethodGet, "/api/servers/"+srv.ID+"/docker/networks", ""); r.Code != http.StatusOK {
		t.Fatalf("list networks status=%d", r.Code)
	}
	if r := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/servers/"+srv.ID+"/docker/volumes", `{"name":"vol-demo"}`); r.Code != http.StatusCreated {
		t.Fatalf("create volume status=%d body=%s", r.Code, r.Body.String())
	}
	if r := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/servers/"+srv.ID+"/docker/volumes/prune", `{}`); r.Code != http.StatusOK {
		t.Fatalf("prune volumes status=%d body=%s", r.Code, r.Body.String())
	}
	if r := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/servers/"+srv.ID+"/docker/volumes/prune", `{"all":true}`); r.Code != http.StatusOK {
		t.Fatalf("prune volumes all=true status=%d body=%s", r.Code, r.Body.String())
	}

	// QA71-P1-5: Docker Registry server_url scheme & anti-SSRF validation on POST and PATCH (422).
	for _, badURL := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:5000",
		"file:///etc/passwd",
		"http://localhost:5000",
		"http://[::1]:5000",
		"http://100.100.100.200/latest/meta-data/",
		"gopher://127.0.0.1:6379/_INFO",
	} {
		rec := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/docker/registries",
			`{"name":"bad-reg","server_url":"`+badURL+`"}`)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("POST /api/docker/registries server_url=%q expected 422, got %d body=%s", badURL, rec.Code, rec.Body.String())
		}
	}
	okReg := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/docker/registries",
		`{"name":"harbor-prod","server_url":"https://harbor.example.com","username":"ops","password":"secret"}`)
	if okReg.Code != http.StatusCreated {
		t.Fatalf("POST valid registry expected 201, got %d body=%s", okReg.Code, okReg.Body.String())
	}
	var createdReg2 store.DockerRegistry
	_ = json.Unmarshal(okReg.Body.Bytes(), &createdReg2)
	badPatch := doAuthedJSON(t, handler, ownerCookie, http.MethodPatch, "/api/docker/registries/"+createdReg2.ID,
		`{"server_url":"http://169.254.169.254/latest/meta-data/"}`)
	if badPatch.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH /api/docker/registries SSRF expected 422, got %d body=%s", badPatch.Code, badPatch.Body.String())
	}

	// Image export & import.
	expRec := doAuthedJSON(t, handler, ownerCookie, http.MethodGet, "/api/servers/"+srv.ID+"/docker/images/export?image=demo:1.0", "")
	if expRec.Code != http.StatusOK || expRec.Body.String() != "FAKE-IMAGE-TAR" {
		t.Fatalf("export image status=%d body=%q", expRec.Code, expRec.Body.String())
	}
	impReq := httptest.NewRequest(http.MethodPost, "/api/servers/"+srv.ID+"/docker/images/import", strings.NewReader("FAKE-IMAGE-TAR"))
	impReq.AddCookie(ownerCookie)
	impRec := httptest.NewRecorder()
	handler.ServeHTTP(impRec, impReq)
	if impRec.Code != http.StatusOK {
		t.Fatalf("import image status=%d body=%s", impRec.Code, impRec.Body.String())
	}

	// Viewer RBAC enforcement on Docker writes.
	if r := doAuthedJSON(t, handler, viewerCookie, http.MethodPost, "/api/docker/registries", `{"name":"x","server_url":"x.io"}`); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer creating registry, got %d", r.Code)
	}
	if r := doAuthedJSON(t, handler, viewerCookie, http.MethodPost, "/api/servers/"+srv.ID+"/docker/containers", `{"image":"alpine"}`); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer creating container, got %d", r.Code)
	}
}

func TestWave5AAppStore30PlusTemplatesLedgerAndSSRFBlock(t *testing.T) {
	_, handler, st, srv, ownerCookie, viewerCookie, _ := setupWave5ATestEnv(t)

	// 1. Built-in app catalog must have >= 30 templates.
	appsRec := doAuthedJSON(t, handler, ownerCookie, http.MethodGet, "/api/apps", "")
	if appsRec.Code != http.StatusOK {
		t.Fatalf("GET /api/apps status=%d", appsRec.Code)
	}
	var appsResp struct {
		Apps []json.RawMessage `json:"apps"`
	}
	_ = json.Unmarshal(appsRec.Body.Bytes(), &appsResp)
	if len(appsResp.Apps) < 30 {
		t.Fatalf("expected >= 30 apps from GET /api/apps, got %d", len(appsResp.Apps))
	}

	// 2. Deploying an app auto-records it in installed_apps ledger with encrypted params_enc.
	depRec := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/apps/deploy",
		`{"app":"redis","name":"my-redis","server_ids":["`+srv.ID+`"],"params":{"REDIS_PORT":"6379","REDIS_PASSWORD":"SuperRedisPassword123"}}`)
	if depRec.Code != http.StatusOK {
		t.Fatalf("deploy app status=%d body=%s", depRec.Code, depRec.Body.String())
	}

	instRec := doAuthedJSON(t, handler, ownerCookie, http.MethodGet, "/api/apps/installed?server_id="+srv.ID+"&app_key=redis", "")
	if instRec.Code != http.StatusOK {
		t.Fatalf("list installed apps status=%d body=%s", instRec.Code, instRec.Body.String())
	}
	if strings.Contains(instRec.Body.String(), "SuperRedisPassword123") {
		t.Fatalf("installed apps response leaked plaintext params: %s", instRec.Body.String())
	}
	var installed []store.InstalledApp
	_ = json.Unmarshal(instRec.Body.Bytes(), &installed)
	if len(installed) != 1 || installed[0].ComposeProject != "my-redis" {
		t.Fatalf("expected 1 installed app record, got %+v", installed)
	}
	// Verify params_enc in DB is EncryptBound ciphertext.
	dbApp, err := st.GetInstalledApp(context.Background(), "default", installed[0].ID)
	if err != nil || !strings.HasPrefix(dbApp.ParamsEnc, "enc:bound:v1:") {
		t.Fatalf("expected EncryptBound params_enc in DB, got %q err=%v", dbApp.ParamsEnc, err)
	}

	// 3. Upgrade, patch, and delete installed app.
	if r := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/apps/installed/"+installed[0].ID+"/upgrade", `{"version":"7.4-alpine"}`); r.Code != http.StatusOK {
		t.Fatalf("upgrade installed app status=%d body=%s", r.Code, r.Body.String())
	}
	if r := doAuthedJSON(t, handler, ownerCookie, http.MethodPatch, "/api/apps/installed/"+installed[0].ID, `{"name":"my-redis-renamed"}`); r.Code != http.StatusOK {
		t.Fatalf("patch installed app status=%d body=%s", r.Code, r.Body.String())
	}
	if r := doAuthedJSON(t, handler, viewerCookie, http.MethodDelete, "/api/apps/installed/"+installed[0].ID, ""); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer deleting installed app, got %d", r.Code)
	}
	if r := doAuthedJSON(t, handler, ownerCookie, http.MethodDelete, "/api/apps/installed/"+installed[0].ID, ""); r.Code != http.StatusOK {
		t.Fatalf("delete installed app status=%d body=%s", r.Code, r.Body.String())
	}

	// 4. Online catalog sync MUST block IMDS/SSRF URLs with 403!
	ssrfRec := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/apps/catalog/sync",
		`{"url":"https://169.254.169.254/latest/meta-data/"}`)
	if ssrfRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for SSRF catalog sync URL, got %d body=%s", ssrfRec.Code, ssrfRec.Body.String())
	}
}

func TestWave5ADatabaseSQLConsoleViewerRedLineAndRedisSCAN(t *testing.T) {
	a, handler, st, srv, ownerCookie, viewerCookie, fakeCtrl := setupWave5ATestEnv(t)
	ctx := context.Background()

	// Seed MySQL and Redis instances.
	mysqlInst := &store.DBInstance{
		ServerID: srv.ID, Name: "mysql-prod", Type: "mysql", Mode: "host",
		Host: "127.0.0.1", Port: 3306, Username: "root", Password: a.box.Encrypt("MySQLRoot123!"),
	}
	if err := st.SaveDBInstance(ctx, mysqlInst); err != nil {
		t.Fatalf("save mysql: %v", err)
	}
	redisInst := &store.DBInstance{
		ServerID: srv.ID, Name: "redis-cache", Type: "redis", Mode: "host",
		Host: "127.0.0.1", Port: 6379, Password: a.box.Encrypt("RedisPass123!"),
	}
	if err := st.SaveDBInstance(ctx, redisInst); err != nil {
		t.Fatalf("save redis: %v", err)
	}

	mysqlID := strconv.FormatInt(mysqlInst.ID, 10)
	redisID := strconv.FormatInt(redisInst.ID, 10)

	// 1. Viewer CAN run read-only SELECT and gets automatic LIMIT 500!
	selRec := doAuthedJSON(t, handler, viewerCookie, http.MethodPost, "/api/db/instances/"+mysqlID+"/query",
		`{"database":"app","sql":"SELECT id, name FROM users"}`)
	if selRec.Code != http.StatusOK {
		t.Fatalf("viewer SELECT status=%d body=%s", selRec.Code, selRec.Body.String())
	}
	var qRes struct {
		EffectiveSQL string     `json:"effective_sql"`
		RowCount     int        `json:"row_count"`
		Rows         [][]string `json:"rows"`
	}
	_ = json.Unmarshal(selRec.Body.Bytes(), &qRes)
	if !strings.Contains(qRes.EffectiveSQL, "LIMIT 500") || qRes.RowCount != 2 {
		t.Fatalf("unexpected SQL console result: %+v", qRes)
	}

	// 2. HARD QA RED LINE: viewer MUST receive 403 FORBIDDEN on mutating or multi-statement SQL!
	for _, badSQL := range []string{
		"DELETE FROM users",
		"DROP TABLE users",
		"UPDATE users SET name='x'",
		"INSERT INTO users VALUES (1,'x')",
		"SET GLOBAL max_connections=10",
		"SELECT 1; DROP TABLE users",
	} {
		rec := doAuthedJSON(t, handler, viewerCookie, http.MethodPost, "/api/db/instances/"+mysqlID+"/query",
			`{"database":"app","sql":"`+badSQL+`"}`)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer SQL %q: expected 403 FORBIDDEN, got %d body=%s", badSQL, rec.Code, rec.Body.String())
		}
	}

	// 3. Tables, Columns, Metrics, Slow Logs.
	if r := doAuthedJSON(t, handler, viewerCookie, http.MethodGet, "/api/db/instances/"+mysqlID+"/databases/app/tables", ""); r.Code != http.StatusOK {
		t.Fatalf("tables status=%d body=%s", r.Code, r.Body.String())
	}
	if r := doAuthedJSON(t, handler, viewerCookie, http.MethodGet, "/api/db/instances/"+mysqlID+"/databases/app/tables/users/columns", ""); r.Code != http.StatusOK {
		t.Fatalf("columns status=%d body=%s", r.Code, r.Body.String())
	}
	if r := doAuthedJSON(t, handler, viewerCookie, http.MethodGet, "/api/db/instances/"+mysqlID+"/metrics", ""); r.Code != http.StatusOK {
		t.Fatalf("metrics status=%d body=%s", r.Code, r.Body.String())
	}
	if r := doAuthedJSON(t, handler, viewerCookie, http.MethodGet, "/api/db/instances/"+mysqlID+"/slow-logs", ""); r.Code != http.StatusOK {
		t.Fatalf("slow-logs status=%d body=%s", r.Code, r.Body.String())
	}

	// 4. Redis SCAN browser + RBAC write enforcement + NEVER KEYS *!
	scanRec := doAuthedJSON(t, handler, viewerCookie, http.MethodGet, "/api/db/instances/"+redisID+"/redis/keys?cursor=0&pattern=user:*&count=50", "")
	if scanRec.Code != http.StatusOK {
		t.Fatalf("redis scan status=%d body=%s", scanRec.Code, scanRec.Body.String())
	}
	// Viewer cannot mutate Redis keys!
	if r := doAuthedJSON(t, handler, viewerCookie, http.MethodPut, "/api/db/instances/"+redisID+"/redis/keys", `{"db":0,"key":"k1","type":"string","value":"v1"}`); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer PUT redis key, got %d", r.Code)
	}
	if r := doAuthedJSON(t, handler, viewerCookie, http.MethodDelete, "/api/db/instances/"+redisID+"/redis/keys?key=k1", ""); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer DELETE redis key, got %d", r.Code)
	}
	// Owner can mutate Redis keys.
	if r := doAuthedJSON(t, handler, ownerCookie, http.MethodPut, "/api/db/instances/"+redisID+"/redis/keys", `{"db":0,"key":"k1","type":"string","value":"v1","ttl":60}`); r.Code != http.StatusOK {
		t.Fatalf("owner PUT redis key status=%d body=%s", r.Code, r.Body.String())
	}
	if r := doAuthedJSON(t, handler, ownerCookie, http.MethodDelete, "/api/db/instances/"+redisID+"/redis/keys?key=k1", ""); r.Code != http.StatusOK {
		t.Fatalf("owner DELETE redis key status=%d body=%s", r.Code, r.Body.String())
	}
	// Explicitly assert KEYS was NEVER issued!
	sawScan := false
	for _, cmd := range fakeCtrl.redisCommands {
		for _, tok := range cmd {
			if strings.EqualFold(tok, "KEYS") {
				t.Fatalf("FORBIDDEN Redis KEYS command issued: %v", cmd)
			}
			if strings.EqualFold(tok, "SCAN") {
				sawScan = true
			}
		}
	}
	if !sawScan {
		t.Fatal("expected SCAN command to be recorded")
	}
}

func TestWave5ASiteLiveLogsAndFullSiteBackupTamperAbortAndRestore(t *testing.T) {
	_, handler, st, srv, ownerCookie, viewerCookie, fakeCtrl := setupWave5ATestEnv(t)
	ctx := context.Background()

	// Setup native WebEnv and Site with actual files on fakeCtrl.rootDir.
	env := &store.WebEnv{ServerID: srv.ID, Mode: "native", BaseDir: "/opt/opshub", HTTPPort: 80, HTTPSPort: 443}
	if err := st.SaveWebEnv(ctx, env); err != nil {
		t.Fatalf("save web env: %v", err)
	}
	site := &store.Site{
		ServerID: srv.ID,
		Name:     "shop.example.com",
		Domains:  []string{"shop.example.com"},
		Type:     "static",
		Config:   store.SiteConfig{Root: "/var/www/shop.example.com"},
	}
	if err := st.SaveSite(ctx, site); err != nil {
		t.Fatalf("save site: %v", err)
	}
	sid := strconv.FormatInt(site.ID, 10)

	// Populate host filesystem with site root + nginx config + backup dir.
	webRoot := fakeCtrl.mapPath("/var/www/shop.example.com")
	confFile := fakeCtrl.mapPath("/etc/nginx/conf.d/opshub-shop.example.com.conf")
	_ = os.MkdirAll(webRoot, 0o755)
	_ = os.MkdirAll(filepath.Dir(confFile), 0o755)
	_ = os.MkdirAll(fakeCtrl.mapPath("/opt/opshub/backups"), 0o755)
	_ = os.WriteFile(filepath.Join(webRoot, "index.html"), []byte("<h1>Original Shop</h1>"), 0o644)
	_ = os.WriteFile(confFile, []byte("server { server_name shop.example.com; }\n"), 0o644)

	// 1. Live log stream with server-side keyword + 5xx status filtering!
	streamRec := doAuthedJSON(t, handler, viewerCookie, http.MethodGet, "/api/sites/"+sid+"/logs/stream?type=access&q=orders&status=5xx&follow=0", "")
	if streamRec.Code != http.StatusOK {
		t.Fatalf("logs stream status=%d body=%s", streamRec.Code, streamRec.Body.String())
	}
	streamBody := streamRec.Body.String()
	if !strings.Contains(streamBody, "/api/orders") || strings.Contains(streamBody, "/api/health") || strings.Contains(streamBody, "/static/app.js") {
		t.Fatalf("expected only filtered 5xx+orders line, got: %s", streamBody)
	}

	// 2. Logrotate configuration (viewer denied, owner succeeds).
	if r := doAuthedJSON(t, handler, viewerCookie, http.MethodPost, "/api/sites/"+sid+"/logs/rotate", `{"frequency":"daily","keep_days":7,"compress":true}`); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer logs rotate, got %d", r.Code)
	}
	rotRec := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/sites/"+sid+"/logs/rotate", `{"frequency":"daily","keep_days":7,"max_size_mb":50,"compress":true}`)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("logs rotate status=%d body=%s", rotRec.Code, rotRec.Body.String())
	}

	// 3. Full-site backup creates SHA-256 verified .tar.gz!
	bkRec := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/sites/"+sid+"/backup", `{}`)
	if bkRec.Code != http.StatusCreated {
		t.Fatalf("site backup status=%d body=%s", bkRec.Code, bkRec.Body.String())
	}
	var bkResp struct {
		Record   store.BackupRecord        `json:"record"`
		Manifest backup.SiteBackupManifest `json:"manifest"`
	}
	if err := json.Unmarshal(bkRec.Body.Bytes(), &bkResp); err != nil {
		t.Fatalf("decode backup resp: %v", err)
	}
	if bkResp.Record.SHA256 == "" || bkResp.Record.Status != "success" || bkResp.Manifest.SiteName != "shop.example.com" {
		t.Fatalf("unexpected site backup response: %+v", bkResp)
	}

	// 4. L2 confirm_target mismatch MUST be rejected (422 VALIDATION_ERROR)!
	wrongConfirm := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/sites/"+sid+"/restore",
		`{"record_id":`+strconv.FormatInt(bkResp.Record.ID, 10)+`,"confirm_target":"wrong.example.com"}`)
	if wrongConfirm.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on wrong L2 confirm_target, got %d body=%s", wrongConfirm.Code, wrongConfirm.Body.String())
	}

	// 5. HARD QA RED LINE: 1-byte tamper in archive MUST fail closed (409 Conflict) and NOT touch site files!
	archivePath := fakeCtrl.mapPath(bkResp.Record.Location)
	origArchiveBytes, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatalf("read backup archive: %v", err)
	}
	tampered := append([]byte(nil), origArchiveBytes...)
	tampered[len(tampered)-1] ^= 0xFF
	_ = os.WriteFile(archivePath, tampered, 0o600)
	_ = os.WriteFile(filepath.Join(webRoot, "index.html"), []byte("<h1>CORRUPTED</h1>"), 0o644)

	tamperRes := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/sites/"+sid+"/restore",
		`{"record_id":`+strconv.FormatInt(bkResp.Record.ID, 10)+`,"confirm_target":"shop.example.com"}`)
	if tamperRes.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on 1-byte tampered archive, got %d body=%s", tamperRes.Code, tamperRes.Body.String())
	}
	stillCorrupted, _ := os.ReadFile(filepath.Join(webRoot, "index.html"))
	if string(stillCorrupted) != "<h1>CORRUPTED</h1>" {
		t.Fatalf("tampered restore must abort before modifying web root!")
	}

	// 6. Clean archive restore succeeds and restores both web root and nginx config!
	_ = os.WriteFile(archivePath, origArchiveBytes, 0o600)
	_ = os.WriteFile(confFile, []byte("# broken"), 0o644)
	okRes := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/sites/"+sid+"/restore",
		`{"record_id":`+strconv.FormatInt(bkResp.Record.ID, 10)+`,"confirm_target":"shop.example.com"}`)
	if okRes.Code != http.StatusOK {
		t.Fatalf("clean site restore status=%d body=%s", okRes.Code, okRes.Body.String())
	}
	restoredHTML, _ := os.ReadFile(filepath.Join(webRoot, "index.html"))
	restoredConf, _ := os.ReadFile(confFile)
	if string(restoredHTML) != "<h1>Original Shop</h1>" || !strings.Contains(string(restoredConf), "shop.example.com") {
		t.Fatalf("site restore mismatch: html=%q conf=%q", string(restoredHTML), string(restoredConf))
	}
	assertNginxCommands := func(want string) {
		t.Helper()
		fakeCtrl.mu.Lock()
		calls := append([][]string(nil), fakeCtrl.execCalls...)
		fakeCtrl.mu.Unlock()
		var commands []string
		for _, argv := range calls {
			if len(argv) > 0 && argv[0] == "nginx" {
				commands = append(commands, strings.Join(argv, " "))
			}
			if len(argv) == 3 && argv[0] == "sh" && (strings.Contains(argv[2], "nginx -t") || strings.Contains(argv[2], "nginx -s reload")) {
				t.Fatal("restore placed Nginx commands in shell text")
			}
		}
		if got := strings.Join(commands, ";"); got != want {
			t.Fatalf("restore Nginx argv: got %q, want %q", got, want)
		}
	}
	assertNginxCommands("nginx -t;nginx -s reload")

	// 7. When nginx -t pre-check fails during restore, previous nginx config MUST be rolled back!
	_ = os.WriteFile(confFile, []byte("# known-good-prior-config\n"), 0o644)
	fakeCtrl.mu.Lock()
	fakeCtrl.failNginxTest = true
	fakeCtrl.mu.Unlock()
	failNginxRes := doAuthedJSON(t, handler, ownerCookie, http.MethodPost, "/api/sites/"+sid+"/restore",
		`{"record_id":`+strconv.FormatInt(bkResp.Record.ID, 10)+`,"confirm_target":"shop.example.com"}`)
	if failNginxRes.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when nginx -t pre-check fails, got %d body=%s", failNginxRes.Code, failNginxRes.Body.String())
	}
	rolledBackConf, _ := os.ReadFile(confFile)
	if string(rolledBackConf) != "# known-good-prior-config\n" {
		t.Fatalf("expected nginx config rollback on nginx -t failure, got %q", string(rolledBackConf))
	}
	assertNginxCommands("nginx -t;nginx -s reload;nginx -t")
}
