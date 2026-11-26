package runtime_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	runtimeapp "opshub/internal/modules/runtime/app"
	"opshub/internal/modules/runtime/domain"
	"opshub/internal/modules/runtime/infra"
	platformdb "opshub/internal/platform/db"
	platformsecret "opshub/internal/platform/secret"
	"opshub/internal/server/store"
)

type fakeExecutor struct {
	online map[string]bool
	files  map[string]string
	execs  [][]string
	onExec func(serverID string, argv []string) (*domain.ExecOutput, error)
}

func newFakeExecutor(serverID string) *fakeExecutor {
	return &fakeExecutor{
		online: map[string]bool{serverID: true},
		files:  map[string]string{},
	}
}

func (f *fakeExecutor) IsOnline(serverID string) bool { return f.online[serverID] }

func (f *fakeExecutor) Exec(_ context.Context, serverID string, argv []string, _ time.Duration) (*domain.ExecOutput, error) {
	cp := append([]string(nil), argv...)
	f.execs = append(f.execs, cp)
	if f.onExec != nil {
		return f.onExec(serverID, cp)
	}
	return &domain.ExecOutput{ExitCode: 0}, nil
}

func (f *fakeExecutor) ReadFile(_ context.Context, _, filePath string) ([]byte, bool, error) {
	v, ok := f.files[filePath]
	if !ok {
		return nil, false, nil
	}
	return []byte(v), true, nil
}

func (f *fakeExecutor) WriteFile(_ context.Context, _, filePath string, data []byte, _ uint32) error {
	f.files[filePath] = string(data)
	return nil
}

func (f *fakeExecutor) MkdirAll(_ context.Context, _ string, _ ...string) error { return nil }
func (f *fakeExecutor) Remove(_ context.Context, _ string, paths ...string) error {
	for _, p := range paths {
		delete(f.files, p)
	}
	return nil
}

func openTestRuntimeEnv(t *testing.T) (*store.Store, *infra.Repository, *platformsecret.Box, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "opshub.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	// Seed a server row so foreign keys pass.
	ctx := context.Background()
	u, err := st.CreateUser(ctx, "admin", "hash")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	tok, _, err := st.CreateEnrollToken(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatalf("create enroll token: %v", err)
	}
	srv, _, err := st.RegisterServer(ctx, tok, store.HostInfo{Hostname: "web-01"})
	if err != nil {
		t.Fatalf("register server: %v", err)
	}

	box, err := platformsecret.Open(dir)
	if err != nil {
		t.Fatalf("open secret box: %v", err)
	}
	pdb := platformdb.Wrap(st.DB(), platformdb.DialectSQLite)
	return st, infra.NewRepository(pdb, box), box, srv.ID
}

func TestHybridRuntimeProviderCatalogAndUpstreamTarget(t *testing.T) {
	p := domain.NewHybridRuntimeProvider()
	cat := p.Catalog()
	if !cat.CompilationFree {
		t.Fatal("catalog must advertise compilation_free=true")
	}
	if len(cat.Languages) != 4 {
		t.Fatalf("expected 4 languages, got %d", len(cat.Languages))
	}
	if len(cat.DefaultPHPExtensions) < 6 {
		t.Fatalf("expected default php extensions, got %v", cat.DefaultPHPExtensions)
	}

	// Verify supported versions across all 4 languages.
	for _, tc := range []struct {
		lang domain.Language
		ver  string
		mode domain.Mode
	}{
		{domain.LangPHP, "7.4", domain.ModeDocker},
		{domain.LangPHP, "8.3", domain.ModeNative},
		{domain.LangPHP, "8.4", domain.ModeDocker},
		{domain.LangNode, "20", domain.ModeDocker},
		{domain.LangNode, "22", domain.ModeNative},
		{domain.LangPython, "3.12", domain.ModeNative},
		{domain.LangJava, "21", domain.ModeDocker},
		{domain.LangJava, "17", domain.ModeNative},
	} {
		if !p.Supported(tc.lang, tc.ver, tc.mode) {
			t.Errorf("expected supported: %+v", tc)
		}
	}
	if p.Supported(domain.LangPHP, "5.6", domain.ModeDocker) {
		t.Fatal("PHP 5.6 should not be supported")
	}

	// Verify UpstreamTarget for all languages & modes.
	cases := []struct {
		name string
		inst *domain.AppInstance
		want string
	}{
		{
			name: "php docker port",
			inst: &domain.AppInstance{Name: "blog", Language: domain.LangPHP, RuntimeVersion: "8.3", Mode: domain.ModeDocker, RootDir: "/www/wwwroot/blog", Port: 9083},
			want: "fastcgi://127.0.0.1:9083",
		},
		{
			name: "php native unix socket",
			inst: &domain.AppInstance{Name: "wp", Language: domain.LangPHP, RuntimeVersion: "8.2", Mode: domain.ModeNative, RootDir: "/www/wwwroot/wp", Port: 0},
			want: "fastcgi://unix:/run/php/php8.2-fpm.sock",
		},
		{
			name: "node http",
			inst: &domain.AppInstance{Name: "web", Language: domain.LangNode, RuntimeVersion: "22", Mode: domain.ModeNative, RootDir: "/www/wwwroot/web", StartArgv: []string{"node", "server.js"}, Port: 3000},
			want: "http://127.0.0.1:3000",
		},
		{
			name: "python http",
			inst: &domain.AppInstance{Name: "api", Language: domain.LangPython, RuntimeVersion: "3.12", Mode: domain.ModeDocker, RootDir: "/www/wwwroot/api", StartArgv: []string{"uvicorn", "main:app"}, Port: 8000},
			want: "http://127.0.0.1:8000",
		},
		{
			name: "java http",
			inst: &domain.AppInstance{Name: "svc", Language: domain.LangJava, RuntimeVersion: "21", Mode: domain.ModeNative, RootDir: "/www/wwwroot/svc", StartArgv: []string{"java", "-Xmx512m", "-jar", "app.jar"}, Port: 8080},
			want: "http://127.0.0.1:8080",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := p.UpstreamTarget(tc.inst)
			if err != nil {
				t.Fatalf("UpstreamTarget error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAppInstanceSecurityValidationRejectsControlCharsAndInvalidInputs(t *testing.T) {
	base := func() domain.AppInstance {
		return domain.AppInstance{
			Name:           "my-app",
			Language:       domain.LangNode,
			RuntimeVersion: "22",
			Mode:           domain.ModeNative,
			RootDir:        "/www/wwwroot/my-app",
			StartArgv:      []string{"node", "index.js"},
			Port:           3000,
			RunAsUser:      "www",
			Env:            map[string]string{"NODE_ENV": "production"},
		}
	}

	badCases := []struct {
		name   string
		mutate func(*domain.AppInstance)
	}{
		{"name newline", func(a *domain.AppInstance) { a.Name = "app\nExecStart=/bin/sh" }},
		{"name cr", func(a *domain.AppInstance) { a.Name = "app\rbad" }},
		{"name nul", func(a *domain.AppInstance) { a.Name = "app\x00bad" }},
		{"root_dir newline", func(a *domain.AppInstance) { a.RootDir = "/www/wwwroot/app\nUser=root" }},
		{"root_dir nul", func(a *domain.AppInstance) { a.RootDir = "/www/wwwroot/app\x00" }},
		{"root_dir traversal", func(a *domain.AppInstance) { a.RootDir = "/www/wwwroot/../etc" }},
		{"root_dir slash", func(a *domain.AppInstance) { a.RootDir = "/" }},
		{"run_as_user newline", func(a *domain.AppInstance) { a.RunAsUser = "www\nroot" }},
		{"run_as_user nul", func(a *domain.AppInstance) { a.RunAsUser = "www\x00" }},
		{"start_argv empty for node", func(a *domain.AppInstance) { a.StartArgv = nil }},
		{"start_argv newline", func(a *domain.AppInstance) { a.StartArgv = []string{"node", "index.js\n--eval"} }},
		{"start_argv cr", func(a *domain.AppInstance) { a.StartArgv = []string{"node", "index.js\r"} }},
		{"start_argv nul", func(a *domain.AppInstance) { a.StartArgv = []string{"node", "index.js\x00"} }},
		{"start_argv shell sh", func(a *domain.AppInstance) { a.StartArgv = []string{"sh", "-c", "id"} }},
		{"start_argv shell /bin/bash", func(a *domain.AppInstance) { a.StartArgv = []string{"/bin/bash", "-c", "id"} }},
		{"start_argv shell cmd", func(a *domain.AppInstance) { a.StartArgv = []string{"cmd", "/c", "whoami"} }},
		{"start_argv shell powershell", func(a *domain.AppInstance) { a.StartArgv = []string{"powershell", "-Command", "id"} }},
		{"start_argv wrapper /usr/bin/env sh", func(a *domain.AppInstance) { a.StartArgv = []string{"/usr/bin/env", "sh"} }},
		{"start_argv wrapper /usr/bin/env bash -c", func(a *domain.AppInstance) { a.StartArgv = []string{"/usr/bin/env", "bash", "-c", "id"} }},
		{"start_argv wrapper sudo", func(a *domain.AppInstance) { a.StartArgv = []string{"sudo", "node", "app.js"} }},
		{"start_argv wrapper nohup", func(a *domain.AppInstance) { a.StartArgv = []string{"nohup", "node", "app.js"} }},
		{"start_argv wrapper timeout", func(a *domain.AppInstance) { a.StartArgv = []string{"timeout", "10", "sh"} }},
		{"start_argv wrapper xargs", func(a *domain.AppInstance) { a.StartArgv = []string{"xargs", "sh"} }},
		{"start_argv wrapper setsid", func(a *domain.AppInstance) { a.StartArgv = []string{"/usr/bin/setsid", "node", "app.js"} }},
		{"start_argv wrapper expect", func(a *domain.AppInstance) { a.StartArgv = []string{"expect", "-c", "spawn sh"} }},
		{"start_argv leading dash", func(a *domain.AppInstance) { a.StartArgv = []string{"--bad-flag"} }},
		{"start_argv single dash", func(a *domain.AppInstance) { a.StartArgv = []string{"-c", "id"} }},
		{"start_argv bare dot", func(a *domain.AppInstance) { a.StartArgv = []string{"."} }},
		{"start_argv dot segment suffix", func(a *domain.AppInstance) { a.StartArgv = []string{"/usr/bin/."} }},
		{"start_argv trailing dot", func(a *domain.AppInstance) { a.StartArgv = []string{"node."} }},
		{"start_argv space in exe", func(a *domain.AppInstance) { a.StartArgv = []string{"node index.js"} }},
		{"start_argv command substitution", func(a *domain.AppInstance) { a.StartArgv = []string{"node", "$(id)"} }},
		{"start_argv var brace expansion", func(a *domain.AppInstance) { a.StartArgv = []string{"node", "${HOME}/app.js"} }},
		{"start_argv backtick", func(a *domain.AppInstance) { a.StartArgv = []string{"node", "`id`"} }},
		{"env key newline", func(a *domain.AppInstance) { a.Env = map[string]string{"BAD\nKEY": "1"} }},
		{"env val newline", func(a *domain.AppInstance) { a.Env = map[string]string{"SECRET": "val\nINJECT=1"} }},
		{"env val cr", func(a *domain.AppInstance) { a.Env = map[string]string{"SECRET": "val\r1"} }},
		{"env val nul", func(a *domain.AppInstance) { a.Env = map[string]string{"SECRET": "val\x001"} }},
		{"zero port for node", func(a *domain.AppInstance) { a.Port = 0 }},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			inst := base()
			tc.mutate(&inst)
			if err := domain.ValidateAppInstance(&inst); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}

	validArgvCases := []struct {
		name string
		lang domain.Language
		argv []string
	}{
		{"node relative", domain.LangNode, []string{"node", "server.js"}},
		{"java absolute", domain.LangJava, []string{"/opt/opshub/runtimes/java/21/bin/java", "-jar", "app.jar"}},
		{"python uvicorn", domain.LangPython, []string{"python3", "-m", "uvicorn", "main:app"}},
	}
	for _, tc := range validArgvCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			inst := base()
			inst.Language = tc.lang
			inst.StartArgv = tc.argv
			if err := domain.ValidateAppInstance(&inst); err != nil {
				t.Fatalf("expected valid start_argv %v to pass, got error: %v", tc.argv, err)
			}
		})
	}
}

func TestDockerAndSystemdSpecGenerationAcrossLanguages(t *testing.T) {
	p := domain.NewHybridRuntimeProvider()

	// PHP Docker spec: /www/wwwroot + php.ini mount, no shell interpolation.
	phpInst := &domain.AppInstance{
		Name:           "php83-pool",
		Language:       domain.LangPHP,
		RuntimeVersion: "8.3",
		Mode:           domain.ModeDocker,
		RootDir:        "/www/wwwroot/shop",
		Port:           9083,
		AutoRestart:    true,
	}
	phpSpec, err := p.BuildDockerSpec(phpInst, "/opt/opshub/runtimes/env/php.env")
	if err != nil {
		t.Fatalf("BuildDockerSpec php: %v", err)
	}
	joined := strings.Join(phpSpec.RunArgv, " ")
	for _, want := range []string{
		"php:8.3-fpm-alpine",
		"127.0.0.1:9083:9000",
		"/www/wwwroot:/www/wwwroot",
		"/opt/opshub/runtimes/php/8.3/conf.d/99-opshub.ini:/usr/local/etc/php/conf.d/99-opshub.ini:ro",
		"--env-file /opt/opshub/runtimes/env/php.env",
		"--restart unless-stopped",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("php docker spec missing %q in %q", want, joined)
		}
	}

	// Node native systemd unit.
	nodeInst := &domain.AppInstance{
		Name:           "node-web",
		Language:       domain.LangNode,
		RuntimeVersion: "22",
		Mode:           domain.ModeNative,
		RootDir:        "/www/wwwroot/node-web",
		StartArgv:      []string{"node", "dist/main.js", "--host", "127.0.0.1"},
		Port:           3000,
		RunAsUser:      "www-data",
		AutoRestart:    true,
	}
	nodeUnit, err := p.BuildSystemdUnit(nodeInst, "/opt/opshub/runtimes/env/node.env")
	if err != nil {
		t.Fatalf("BuildSystemdUnit node: %v", err)
	}
	for _, want := range []string{
		"WorkingDirectory=/www/wwwroot/node-web",
		"User=www-data",
		"EnvironmentFile=-/opt/opshub/runtimes/env/node.env",
		"ExecStart=/opt/opshub/runtimes/node/22/bin/node dist/main.js --host 127.0.0.1",
		"Restart=on-failure",
		"NoNewPrivileges=true",
	} {
		if !strings.Contains(nodeUnit, want) {
			t.Errorf("node systemd unit missing %q:\n%s", want, nodeUnit)
		}
	}
	if strings.Contains(nodeUnit, "/bin/sh") || strings.Contains(nodeUnit, "sh -c") {
		t.Fatalf("systemd unit must never use shell interpolation:\n%s", nodeUnit)
	}

	// Python native systemd unit uses project venv.
	pyInst := &domain.AppInstance{
		Name:           "py-api",
		Language:       domain.LangPython,
		RuntimeVersion: "3.12",
		Mode:           domain.ModeNative,
		RootDir:        "/www/wwwroot/py-api",
		StartArgv:      []string{"uvicorn", "app:app", "--port", "8000"},
		Port:           8000,
		AutoRestart:    true,
	}
	pyUnit, err := p.BuildSystemdUnit(pyInst, "/opt/opshub/runtimes/env/py.env")
	if err != nil {
		t.Fatalf("BuildSystemdUnit python: %v", err)
	}
	if !strings.Contains(pyUnit, "ExecStart=/www/wwwroot/py-api/.venv/bin/uvicorn app:app --port 8000") ||
		!strings.Contains(pyUnit, "VIRTUAL_ENV=/www/wwwroot/py-api/.venv") {
		t.Fatalf("python systemd unit missing venv wiring:\n%s", pyUnit)
	}

	// Java native systemd unit uses Temurin JAVA_HOME + JVM flags + JAR.
	javaInst := &domain.AppInstance{
		Name:           "order-svc",
		Language:       domain.LangJava,
		RuntimeVersion: "21",
		Mode:           domain.ModeNative,
		RootDir:        "/www/wwwroot/order-svc",
		StartArgv:      []string{"java", "-Xms256m", "-Xmx512m", "-jar", "order-svc.jar"},
		Port:           8080,
		AutoRestart:    true,
	}
	javaUnit, err := p.BuildSystemdUnit(javaInst, "/opt/opshub/runtimes/env/java.env")
	if err != nil {
		t.Fatalf("BuildSystemdUnit java: %v", err)
	}
	if !strings.Contains(javaUnit, "JAVA_HOME=/opt/opshub/runtimes/java/21") ||
		!strings.Contains(javaUnit, "ExecStart=/opt/opshub/runtimes/java/21/bin/java -Xms256m -Xmx512m -jar order-svc.jar") {
		t.Fatalf("java systemd unit incorrect:\n%s", javaUnit)
	}

	// Systemd ExecStart quoting must escape both $ -> $$ and % -> %% (NEW-05).
	dollarInst := &domain.AppInstance{
		Name:           "dollar-app",
		Language:       domain.LangNode,
		RuntimeVersion: "22",
		Mode:           domain.ModeNative,
		RootDir:        "/www/wwwroot/dollar-app",
		StartArgv:      []string{"node", "app.js", "--prefix=$FOO", "--fmt=%s"},
		Port:           3005,
	}
	dollarUnit, err := p.BuildSystemdUnit(dollarInst, "")
	if err != nil {
		t.Fatalf("BuildSystemdUnit dollar: %v", err)
	}
	if !strings.Contains(dollarUnit, `"--prefix=$$FOO"`) || !strings.Contains(dollarUnit, `"--fmt=%%s"`) {
		t.Fatalf("expected $$ and %%%% escaping in ExecStart, got:\n%s", dollarUnit)
	}
}

func TestRuntimeServiceFullLifecycleAndEncryptedEnv(t *testing.T) {
	ctx := context.Background()
	st, repo, _, srvID := openTestRuntimeEnv(t)
	exec := newFakeExecutor(srvID)
	exec.onExec = func(_ string, argv []string) (*domain.ExecOutput, error) {
		joined := strings.Join(argv, " ")
		switch {
		case strings.HasPrefix(joined, "systemctl list-unit-files php8.3-fpm"):
			return &domain.ExecOutput{Stdout: "php8.3-fpm.service enabled\n", ExitCode: 0}, nil
		case joined == "node --version":
			return &domain.ExecOutput{Stdout: "v20.18.0\n", ExitCode: 0}, nil
		case joined == "docker images --format {{.Repository}}:{{.Tag}}":
			return &domain.ExecOutput{Stdout: "php:8.3-fpm-alpine\neclipse-temurin:21-jre-alpine\n", ExitCode: 0}, nil
		case strings.HasPrefix(joined, "docker run "):
			return &domain.ExecOutput{Stdout: "abcdef1234567890\n", ExitCode: 0}, nil
		case strings.HasPrefix(joined, "systemctl show -p MainPID"):
			return &domain.ExecOutput{Stdout: "4242\n", ExitCode: 0}, nil
		case strings.HasPrefix(joined, "docker logs "):
			return &domain.ExecOutput{Stdout: "listening on :3000\n", ExitCode: 0}, nil
		default:
			return &domain.ExecOutput{ExitCode: 0}, nil
		}
	}

	svc := runtimeapp.NewService(domain.NewHybridRuntimeProvider(), repo, exec)

	// 1. Install PHP 8.3 Docker runtime & edit php.ini
	phpRT, err := svc.InstallRuntime(ctx, "default", srvID, runtimeapp.InstallRuntimeInput{
		Language: domain.LangPHP,
		Version:  "8.3",
		Mode:     domain.ModeDocker,
	})
	if err != nil {
		t.Fatalf("InstallRuntime php: %v", err)
	}
	if phpRT.Status != domain.InstallStatusInstalled {
		t.Fatalf("expected installed, got %s", phpRT.Status)
	}
	updatedIni, iniPath, err := svc.UpdatePHPIni(ctx, "default", srvID, phpRT.ID, domain.PHPIniConfig{
		MemoryLimit:       "512M",
		UploadMaxFilesize: "128M",
		PostMaxSize:       "128M",
		MaxExecutionTime:  120,
	})
	if err != nil {
		t.Fatalf("UpdatePHPIni: %v", err)
	}
	if updatedIni.MemoryLimit != "512M" || !strings.Contains(exec.files[iniPath], "memory_limit = 512M") {
		t.Fatalf("php.ini not written: %q", exec.files[iniPath])
	}

	// 2. Detect runtimes on host
	detected, err := svc.DetectRuntimes(ctx, "default", srvID)
	if err != nil {
		t.Fatalf("DetectRuntimes: %v", err)
	}
	if len(detected) < 3 {
		t.Fatalf("expected >=3 detected/installed runtimes, got %d", len(detected))
	}

	// 3. Create Node Docker instance with encrypted env_enc
	inst, err := svc.CreateInstance(ctx, "default", runtimeapp.CreateInstanceInput{
		ServerID:       srvID,
		Name:           "next-app",
		Language:       domain.LangNode,
		RuntimeVersion: "22",
		Mode:           domain.ModeDocker,
		RootDir:        "/www/wwwroot/next-app",
		StartArgv:      []string{"node", "server.js"},
		Port:           3000,
		Env:            map[string]string{"DATABASE_PASSWORD": "super-secret-value"},
	})
	if err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}
	if inst.UpstreamTarget != "http://127.0.0.1:3000" {
		t.Fatalf("unexpected upstream target: %q", inst.UpstreamTarget)
	}

	// Verify DB column is AEAD-encrypted and never contains plaintext secret.
	var rawEnc string
	var rev int64
	if err := st.DB().QueryRow(`SELECT env_enc, revision FROM app_instances WHERE id = ?`, inst.ID).Scan(&rawEnc, &rev); err != nil {
		t.Fatalf("query raw env_enc: %v", err)
	}
	if !strings.HasPrefix(rawEnc, "enc:v2:") || strings.Contains(rawEnc, "super-secret-value") {
		t.Fatalf("env_enc was not AEAD-encrypted: %q", rawEnc)
	}
	if rev != 1 {
		t.Fatalf("expected revision 1, got %d", rev)
	}

	// 4. Patch instance -> revision increments to 2 & decrypts cleanly
	inst, err = svc.UpdateInstance(ctx, "default", inst.ID, runtimeapp.UpdateInstanceInput{
		Env: map[string]string{"DATABASE_PASSWORD": "rotated-secret-value"},
	})
	if err != nil {
		t.Fatalf("UpdateInstance: %v", err)
	}
	if inst.Revision != 2 || inst.Env["DATABASE_PASSWORD"] != "rotated-secret-value" {
		t.Fatalf("expected rotated env at revision 2, got rev=%d env=%v", inst.Revision, inst.Env)
	}

	// 5. Start instance & fetch logs
	started, err := svc.ControlInstance(ctx, "default", inst.ID, domain.ActionStart)
	if err != nil {
		t.Fatalf("ControlInstance start: %v", err)
	}
	if started.Status != domain.InstanceStatusRunning || started.PIDOrContainerID != "abcdef123456" {
		t.Fatalf("unexpected started state: %+v", started)
	}
	logs, err := svc.InstanceLogs(ctx, "default", inst.ID, 50)
	if err != nil || !strings.Contains(logs, "listening on :3000") {
		t.Fatalf("InstanceLogs failed: %q err=%v", logs, err)
	}

	// 6. Stop & delete
	stopped, err := svc.ControlInstance(ctx, "default", inst.ID, domain.ActionStop)
	if err != nil || stopped.Status != domain.InstanceStatusStopped {
		t.Fatalf("ControlInstance stop failed: %+v err=%v", stopped, err)
	}
	if err := svc.DeleteInstance(ctx, "default", inst.ID); err != nil {
		t.Fatalf("DeleteInstance: %v", err)
	}
}

func TestDetectRHELPHPFPMAndPHPIniPath(t *testing.T) {
	ctx := context.Background()
	_, repo, _, srvID := openTestRuntimeEnv(t)
	exec := newFakeExecutor(srvID)
	exec.onExec = func(_ string, argv []string) (*domain.ExecOutput, error) {
		joined := strings.Join(argv, " ")
		switch {
		case joined == "systemctl list-unit-files php-fpm.service --no-legend":
			return &domain.ExecOutput{Stdout: "php-fpm.service enabled enabled\n", ExitCode: 0}, nil
		case joined == "php-fpm -v":
			return &domain.ExecOutput{Stdout: "PHP 8.0.30 (fpm-fcgi)\n", ExitCode: 0}, nil
		case strings.HasPrefix(joined, "systemctl reload php-fpm"):
			return &domain.ExecOutput{ExitCode: 0}, nil
		default:
			return &domain.ExecOutput{ExitCode: 1}, nil
		}
	}

	provider := domain.NewHybridRuntimeProvider()
	svc := runtimeapp.NewService(provider, repo, exec)

	detected, err := svc.DetectRuntimes(ctx, "default", srvID)
	if err != nil {
		t.Fatalf("DetectRuntimes: %v", err)
	}
	var phpRT *domain.RuntimeInstallation
	for _, rt := range detected {
		if rt.Language == domain.LangPHP {
			phpRT = rt
			break
		}
	}
	if phpRT == nil {
		t.Fatalf("expected RHEL php-fpm to be detected, got %+v", detected)
	}
	if phpRT.Version != "8.0" || phpRT.Meta.SystemdUnit != "php-fpm" || phpRT.Meta.FPMSocket != "/run/php-fpm/www.sock" || phpRT.InstallPath != "/etc/php-fpm.d" {
		t.Fatalf("unexpected RHEL php runtime metadata: %+v", phpRT)
	}
	if got := provider.PHPIniHostPath(phpRT); got != "/etc/php.d/99-opshub.ini" {
		t.Fatalf("expected RHEL php.ini path /etc/php.d/99-opshub.ini, got %q", got)
	}
	_, iniPath, err := svc.UpdatePHPIni(ctx, "default", srvID, phpRT.ID, domain.PHPIniConfig{
		MemoryLimit:       "384M",
		UploadMaxFilesize: "64M",
		PostMaxSize:       "64M",
		MaxExecutionTime:  90,
	})
	if err != nil {
		t.Fatalf("UpdatePHPIni on RHEL php-fpm: %v", err)
	}
	if iniPath != "/etc/php.d/99-opshub.ini" || !strings.Contains(exec.files[iniPath], "memory_limit = 384M") {
		t.Fatalf("expected RHEL ini written to /etc/php.d/99-opshub.ini, path=%q content=%q", iniPath, exec.files[iniPath])
	}
}

func TestCEBatch2_DockerRuntimeInstallReusesLocalImageOffline(t *testing.T) {
	ctx := context.Background()
	_, repo, _, srvID := openTestRuntimeEnv(t)

	// Case 1: Image already exists locally -> docker image inspect succeeds, docker pull MUST NOT be called.
	var cmds []string
	offlineExec := newFakeExecutor(srvID)
	offlineExec.onExec = func(_ string, argv []string) (*domain.ExecOutput, error) {
		joined := strings.Join(argv, " ")
		cmds = append(cmds, joined)
		switch {
		case joined == "docker image inspect php:8.2-fpm-alpine":
			return &domain.ExecOutput{Stdout: "[{\"Id\":\"sha256:local\"}]\n", ExitCode: 0}, nil
		case strings.HasPrefix(joined, "docker pull "):
			return &domain.ExecOutput{Stderr: "lookup registry-1.docker.io: no such host\n", ExitCode: 1}, nil
		default:
			return &domain.ExecOutput{ExitCode: 0}, nil
		}
	}
	svc := runtimeapp.NewService(domain.NewHybridRuntimeProvider(), repo, offlineExec)
	inst, err := svc.InstallRuntime(ctx, "default", srvID, runtimeapp.InstallRuntimeInput{
		Language: domain.LangPHP,
		Version:  "8.2",
		Mode:     domain.ModeDocker,
	})
	if err != nil {
		t.Fatalf("CE-BUG-08 regression: offline Docker install failed despite local image: %v", err)
	}
	if inst.Status != domain.InstallStatusInstalled {
		t.Fatalf("expected installed status, got %s", inst.Status)
	}
	for _, c := range cmds {
		if strings.HasPrefix(c, "docker pull ") {
			t.Fatalf("docker pull should be skipped when local image exists; commands=%v", cmds)
		}
	}

	// Case 2: Image missing locally -> docker image inspect returns 1, so docker pull IS invoked.
	var missCmds []string
	onlineExec := newFakeExecutor(srvID)
	onlineExec.onExec = func(_ string, argv []string) (*domain.ExecOutput, error) {
		joined := strings.Join(argv, " ")
		missCmds = append(missCmds, joined)
		if joined == "docker image inspect node:20-alpine" {
			return &domain.ExecOutput{Stderr: "Error: No such image: node:20-alpine\n", ExitCode: 1}, nil
		}
		return &domain.ExecOutput{ExitCode: 0}, nil
	}
	svcOnline := runtimeapp.NewService(domain.NewHybridRuntimeProvider(), repo, onlineExec)
	if _, err := svcOnline.InstallRuntime(ctx, "default", srvID, runtimeapp.InstallRuntimeInput{
		Language: domain.LangNode,
		Version:  "20",
		Mode:     domain.ModeDocker,
	}); err != nil {
		t.Fatalf("online Docker install failed: %v", err)
	}
	sawPull := false
	for _, c := range missCmds {
		if c == "docker pull node:20-alpine" {
			sawPull = true
		}
	}
	if !sawPull {
		t.Fatalf("expected docker pull when local image is missing; commands=%v", missCmds)
	}
}
