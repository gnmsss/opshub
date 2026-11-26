package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"opshub/internal/modules/automation/app"
	"opshub/internal/modules/automation/domain"
	"opshub/internal/modules/automation/infra"
	nodedomain "opshub/internal/modules/node/domain"
	platformdb "opshub/internal/platform/db"
	"opshub/internal/platform/eventbus"
	"opshub/internal/server/store"
)

type stubNodeExecutor struct {
	mu       sync.Mutex
	requests []nodedomain.ExecRequest
	hostIDs  []string
	fn       func(ctx context.Context, hostID string, req nodedomain.ExecRequest) (*nodedomain.ExecResult, error)
}

func (e *stubNodeExecutor) Exec(ctx context.Context, hostID string, req nodedomain.ExecRequest) (*nodedomain.ExecResult, error) {
	e.mu.Lock()
	e.hostIDs = append(e.hostIDs, hostID)
	e.requests = append(e.requests, req)
	fn := e.fn
	e.mu.Unlock()
	if fn != nil {
		return fn(ctx, hostID, req)
	}
	return &nodedomain.ExecResult{Stdout: []byte("ok\n"), ExitCode: 0}, nil
}

func (e *stubNodeExecutor) ReadFile(context.Context, string, string, int64) ([]byte, *nodedomain.FileMeta, error) {
	return nil, nil, errors.New("not implemented")
}
func (e *stubNodeExecutor) WriteFile(context.Context, string, string, []byte, uint32, bool) (*nodedomain.FileMeta, error) {
	return nil, errors.New("not implemented")
}
func (e *stubNodeExecutor) ListDir(context.Context, string, string) ([]nodedomain.FileMeta, error) {
	return nil, errors.New("not implemented")
}
func (e *stubNodeExecutor) MakeDir(context.Context, string, string) error  { return nil }
func (e *stubNodeExecutor) Rename(context.Context, string, string, string) error { return nil }
func (e *stubNodeExecutor) Remove(context.Context, string, []string) error { return nil }
func (e *stubNodeExecutor) Chmod(context.Context, string, string, uint32) error { return nil }

type stubBackupTrigger struct {
	mu      sync.Mutex
	jobIDs  []int64
	retID   int64
	retErr  error
}

func (b *stubBackupTrigger) TriggerBackupJob(_ context.Context, id int64) (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.jobIDs = append(b.jobIDs, id)
	return b.retID, b.retErr
}

func openCronTestStore(t *testing.T) (*store.Store, *infra.SQLCronRepository, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	u, err := st.CreateUser(context.Background(), "admin", "hash")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	tok, _, err := st.CreateEnrollToken(context.Background(), u.ID, time.Hour)
	if err != nil {
		t.Fatalf("create enroll token: %v", err)
	}
	srv, _, err := st.RegisterServer(context.Background(), tok, store.HostInfo{Hostname: "web-1"})
	if err != nil {
		t.Fatalf("register server: %v", err)
	}
	repo := infra.NewSQLCronRepository(platformdb.Wrap(st.DB(), platformdb.DialectSQLite))
	return st, repo, srv.ID
}

func TestCronServiceSchedulerExecutesDueJobsAndPublishesFailedEvent(t *testing.T) {
	_, repo, srvID := openCronTestStore(t)

	nowMu := sync.Mutex{}
	curTime := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curTime
	}

	bus := eventbus.New(16, 1, nil)
	defer func() { _ = bus.Shutdown(context.Background()) }()

	failedCh := make(chan domain.CronFailedEvent, 4)
	eventbus.SubscribeTyped(bus, "cron.failed", func(_ context.Context, ev domain.CronFailedEvent) {
		failedCh <- ev
	})

	execStub := &stubNodeExecutor{
		fn: func(_ context.Context, _ string, req nodedomain.ExecRequest) (*nodedomain.ExecResult, error) {
			if strings.Contains(strings.Join(req.Args, " "), "exit 42") {
				return &nodedomain.ExecResult{Stderr: []byte("boom\n"), ExitCode: 42}, nil
			}
			return &nodedomain.ExecResult{Stdout: []byte("hello world\n"), ExitCode: 0}, nil
		},
	}

	svc := app.NewCronService(repo, execStub, nil, bus, nil, app.WithClock(clock))

	okJob, err := svc.CreateJob(context.Background(), app.CronCreateInput{
		ServerID:    srvID,
		Name:        "ok-shell",
		TaskType:    domain.TaskTypeShell,
		CronExpr:    "*/5 * * * *",
		PayloadJSON: json.RawMessage(`{"script":"echo hello"}`),
	})
	if err != nil {
		t.Fatalf("create ok job: %v", err)
	}
	failJob, err := svc.CreateJob(context.Background(), app.CronCreateInput{
		ServerID:    srvID,
		Name:        "fail-shell",
		TaskType:    domain.TaskTypeShell,
		CronExpr:    "*/5 * * * *",
		PayloadJSON: json.RawMessage(`{"script":"exit 42"}`),
	})
	if err != nil {
		t.Fatalf("create fail job: %v", err)
	}

	// Advance clock past next_run_at (10:05:00) and tick.
	nowMu.Lock()
	curTime = time.Date(2026, 6, 1, 10, 5, 1, 0, time.UTC)
	nowMu.Unlock()

	svc.Tick(context.Background(), clock())

	// Wait for cron.failed event from the failing job.
	select {
	case ev := <-failedCh:
		if ev.JobID != failJob.ID || ev.ExitCode != 42 || ev.Trigger != domain.TriggerSchedule {
			t.Fatalf("unexpected CronFailedEvent: %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cron.failed event")
	}

	// Verify both executions were persisted cleanly.
	deadline := time.Now().Add(3 * time.Second)
	for {
		okPage, err := svc.ListExecutions(context.Background(), "default", okJob.ID, 1, 10)
		if err != nil {
			t.Fatalf("list ok executions: %v", err)
		}
		if len(okPage.Items) == 1 && okPage.Items[0].Status == domain.ExecStatusSucceeded {
			if !strings.Contains(okPage.Items[0].OutputText, "hello world") {
				t.Fatalf("unexpected output: %q", okPage.Items[0].OutputText)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ok job execution did not complete: %+v", okPage.Items)
		}
		time.Sleep(20 * time.Millisecond)
	}

	failPage, err := svc.ListExecutions(context.Background(), "default", failJob.ID, 1, 10)
	if err != nil {
		t.Fatalf("list fail executions: %v", err)
	}
	if len(failPage.Items) != 1 || failPage.Items[0].Status != domain.ExecStatusFailed || failPage.Items[0].ExitCode != 42 {
		t.Fatalf("unexpected fail execution: %+v", failPage.Items)
	}
}

func TestCronServiceTaskTypesURLSSRFLogRotateBackupTrigger(t *testing.T) {
	_, repo, srvID := openCronTestStore(t)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect-imds" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		}
		if r.URL.Path == "/redirect-loopback" {
			http.Redirect(w, r, "http://127.0.0.1:8080/secret", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pong"))
	}))
	defer ts.Close()
	tsAddr := ts.Listener.Addr().String()

	execStub := &stubNodeExecutor{}
	backupStub := &stubBackupTrigger{retID: 77}
	svc := app.NewCronService(
		repo,
		execStub,
		backupStub,
		nil,
		nil,
		app.WithURLDialer(
			func(_ context.Context, host string) ([]net.IPAddr, error) {
				switch host {
				case "rfc1918.internal":
					return []net.IPAddr{{IP: net.ParseIP("10.10.10.10")}}, nil
				case "imds-alias.example":
					return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
				case "loopback-alias.example":
					return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
				case "linklocal6-alias.example":
					return []net.IPAddr{{IP: net.ParseIP("fe80::1")}}, nil
				default:
					return []net.IPAddr{{IP: net.ParseIP(host)}}, nil
				}
			},
			func(ctx context.Context, network, addr string) (net.Conn, error) {
				// Route validated RFC1918 test host to the local httptest server.
				host, _, _ := net.SplitHostPort(addr)
				if host == "10.10.10.10" {
					return (&net.Dialer{}).DialContext(ctx, network, tsAddr)
				}
				return nil, errors.New("unexpected dial to " + addr)
			},
		),
	)

	// 1a. Permanently blocked literal IPs/hosts (IMDS, loopback, IPv6 loopback, unspecified, link-local)
	// must be rejected at validation time EVEN when allow_private_net is true.
	for _, forbiddenURL := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8080/health",
		"http://[::1]:8080/health",
		"http://0.0.0.0:8080/health",
		"http://[fe80::1]/health",
		"http://localhost/health",
		"http://metadata.google.internal/computeMetadata/v1/",
	} {
		_, err := svc.CreateJob(context.Background(), app.CronCreateInput{
			ServerID:    srvID,
			Name:        "ssrf-perm-blocked",
			TaskType:    domain.TaskTypeURL,
			CronExpr:    "0 * * * *",
			PayloadJSON: json.RawMessage(`{"url":"` + forbiddenURL + `","allow_private_net":true}`),
		})
		if !errors.Is(err, domain.ErrCronInvalidInput) {
			t.Fatalf("expected ErrCronInvalidInput for %s with allow_private_net=true, got %v", forbiddenURL, err)
		}
	}

	// 1b. DNS-resolved IMDS, loopback, and IPv6 link-local must ALSO be blocked at runtime
	// even when allow_private_net is true.
	for _, host := range []string{"imds-alias.example", "loopback-alias.example", "linklocal6-alias.example"} {
		job, err := svc.CreateJob(context.Background(), app.CronCreateInput{
			ServerID:    srvID,
			Name:        "ssrf-dns-" + host,
			TaskType:    domain.TaskTypeURL,
			CronExpr:    "0 * * * *",
			PayloadJSON: json.RawMessage(`{"url":"http://` + host + `/probe","allow_private_net":true}`),
		})
		if err != nil {
			t.Fatalf("create dns ssrf job (%s): %v", host, err)
		}
		rec, err := svc.RunNow(context.Background(), "default", job.ID)
		if err != nil {
			t.Fatalf("RunNow dns ssrf (%s): %v", host, err)
		}
		if rec.Status != domain.ExecStatusFailed || !strings.Contains(rec.OutputText, "SSRF blocked") {
			t.Fatalf("expected SSRF block for %s with allow_private_net=true, got status=%s output=%q", host, rec.Status, rec.OutputText)
		}
	}

	// 1c. RFC1918 without allow_private_net must be blocked at runtime.
	blockedPrivateJob, err := svc.CreateJob(context.Background(), app.CronCreateInput{
		ServerID:    srvID,
		Name:        "ssrf-private-blocked",
		TaskType:    domain.TaskTypeURL,
		CronExpr:    "0 * * * *",
		PayloadJSON: json.RawMessage(`{"url":"http://rfc1918.internal/health"}`),
	})
	if err != nil {
		t.Fatalf("create blocked private url job: %v", err)
	}
	rec, err := svc.RunNow(context.Background(), "default", blockedPrivateJob.ID)
	if err != nil {
		t.Fatalf("RunNow blocked private url: %v", err)
	}
	if rec.Status != domain.ExecStatusFailed || !strings.Contains(rec.OutputText, "SSRF blocked") {
		t.Fatalf("expected SSRF block failure for RFC1918 without allow_private_net, got status=%s output=%q", rec.Status, rec.OutputText)
	}

	// 2a. RFC1918 WITH allow_private_net succeeds.
	allowedURLJob, err := svc.CreateJob(context.Background(), app.CronCreateInput{
		ServerID:    srvID,
		Name:        "url-rfc1918-allowed",
		TaskType:    domain.TaskTypeURL,
		CronExpr:    "0 * * * *",
		PayloadJSON: json.RawMessage(`{"url":"http://rfc1918.internal/health","allow_private_net":true,"expected_status":200}`),
	})
	if err != nil {
		t.Fatalf("create allowed rfc1918 url job: %v", err)
	}
	rec, err = svc.RunNow(context.Background(), "default", allowedURLJob.ID)
	if err != nil {
		t.Fatalf("RunNow allowed rfc1918 url: %v", err)
	}
	if rec.Status != domain.ExecStatusSucceeded || !strings.Contains(rec.OutputText, "pong") {
		t.Fatalf("expected allowed RFC1918 url success, got status=%s output=%q", rec.Status, rec.OutputText)
	}

	// 2b. Redirect from allowed RFC1918 host to IMDS or loopback must be blocked even with allow_private_net=true.
	for _, redirPath := range []string{"/redirect-imds", "/redirect-loopback"} {
		redirJob, err := svc.CreateJob(context.Background(), app.CronCreateInput{
			ServerID:    srvID,
			Name:        "url-redir-" + strings.TrimPrefix(redirPath, "/"),
			TaskType:    domain.TaskTypeURL,
			CronExpr:    "0 * * * *",
			PayloadJSON: json.RawMessage(`{"url":"http://rfc1918.internal` + redirPath + `","allow_private_net":true}`),
		})
		if err != nil {
			t.Fatalf("create redirect job (%s): %v", redirPath, err)
		}
		rec, err = svc.RunNow(context.Background(), "default", redirJob.ID)
		if err != nil {
			t.Fatalf("RunNow redirect job (%s): %v", redirPath, err)
		}
		if rec.Status != domain.ExecStatusFailed || !strings.Contains(rec.OutputText, "SSRF blocked") {
			t.Fatalf("expected SSRF block on redirect %s, got status=%s output=%q", redirPath, rec.Status, rec.OutputText)
		}
	}

	// 3. log_rotate passes path strictly via Env (not interpolated).
	logJob, err := svc.CreateJob(context.Background(), app.CronCreateInput{
		ServerID:    srvID,
		Name:        "rotate-nginx",
		TaskType:    domain.TaskTypeLogRotate,
		CronExpr:    "0 0 * * *",
		PayloadJSON: json.RawMessage(`{"path":"/var/log/nginx/access.log","keep":10,"compress":true}`),
	})
	if err != nil {
		t.Fatalf("create log_rotate job: %v", err)
	}
	rec, err = svc.RunNow(context.Background(), "default", logJob.ID)
	if err != nil {
		t.Fatalf("RunNow log_rotate: %v", err)
	}
	if rec.Status != domain.ExecStatusSucceeded {
		t.Fatalf("expected log_rotate success, got %+v", rec)
	}
	if len(execStub.requests) != 1 || execStub.requests[0].Env["OPSHUB_LOG_PATH"] != "/var/log/nginx/access.log" {
		t.Fatalf("expected OPSHUB_LOG_PATH env var, got %+v", execStub.requests)
	}

	// 4. backup_trigger invokes BackupTrigger port.
	bJob, err := svc.CreateJob(context.Background(), app.CronCreateInput{
		ServerID:    srvID,
		Name:        "trigger-backup",
		TaskType:    domain.TaskTypeBackupTrigger,
		CronExpr:    "0 2 * * *",
		PayloadJSON: json.RawMessage(`{"backup_job_id":9}`),
	})
	if err != nil {
		t.Fatalf("create backup_trigger job: %v", err)
	}
	rec, err = svc.RunNow(context.Background(), "default", bJob.ID)
	if err != nil {
		t.Fatalf("RunNow backup_trigger: %v", err)
	}
	if rec.Status != domain.ExecStatusSucceeded || !strings.Contains(rec.OutputText, "record_id=77") {
		t.Fatalf("expected backup_trigger success, got %+v", rec)
	}
	if len(backupStub.jobIDs) != 1 || backupStub.jobIDs[0] != 9 {
		t.Fatalf("expected backup job 9 triggered, got %v", backupStub.jobIDs)
	}
}

func TestCEBatch2_CronSchedulerStartLoopAutoTriggersEveryMinuteJob(t *testing.T) {
	_, repo, srvID := openCronTestStore(t)

	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatalf("load Asia/Shanghai: %v", err)
	}
	nowMu := sync.Mutex{}
	curTime := time.Date(2026, 11, 26, 9, 43, 44, 0, shanghai)
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curTime
	}
	advanceTo := func(ts time.Time) {
		nowMu.Lock()
		curTime = ts
		nowMu.Unlock()
	}

	execStub := &stubNodeExecutor{
		fn: func(_ context.Context, _ string, _ nodedomain.ExecRequest) (*nodedomain.ExecResult, error) {
			return &nodedomain.ExecResult{Stdout: []byte("OPSHUB_CRON_TICK_OK\n"), ExitCode: 0}, nil
		},
	}

	svc := app.NewCronService(
		repo,
		execStub,
		nil,
		nil,
		nil,
		app.WithClock(clock),
		app.WithTickInterval(20*time.Millisecond),
	)

	// Start the real background scheduler loop (mirroring main.go's StartCronScheduler).
	loopCtx, cancelLoop := context.WithCancel(context.Background())
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		svc.Start(loopCtx)
	}()
	defer func() {
		cancelLoop()
		<-loopDone
	}()

	job, err := svc.CreateJob(context.Background(), app.CronCreateInput{
		ServerID:    srvID,
		Name:        "QA Every-Minute Heartbeat",
		TaskType:    domain.TaskTypeShell,
		CronExpr:    "* * * * *",
		Timezone:    "Asia/Shanghai",
		PayloadJSON: json.RawMessage(`{"script":"echo OPSHUB_CRON_TICK_OK"}`),
	})
	if err != nil {
		t.Fatalf("CreateJob: %v", err)
	}
	wantFirstNext := time.Date(2026, 11, 26, 9, 44, 0, 0, shanghai).UTC().Unix()
	if job.NextRunAt != wantFirstNext {
		t.Fatalf("initial NextRunAt = %d, want %d", job.NextRunAt, wantFirstNext)
	}

	// Execute once manually (exact QA reproduction sequence) and verify next_run_at is preserved.
	manualExec, err := svc.RunNow(context.Background(), "default", job.ID)
	if err != nil || manualExec.Status != domain.ExecStatusSucceeded || manualExec.Trigger != domain.TriggerManual {
		t.Fatalf("manual RunNow failed: exec=%+v err=%v", manualExec, err)
	}
	afterManual, err := svc.GetJob(context.Background(), "default", job.ID)
	if err != nil || afterManual.NextRunAt != wantFirstNext {
		t.Fatalf("manual RunNow altered NextRunAt: got %+v err=%v", afterManual, err)
	}

	// Advance clock right across the minute boundary (09:44:01 Asia/Shanghai) and wait for
	// the background Start() scheduler loop to auto-trigger without calling Tick() manually.
	advanceTo(time.Date(2026, 11, 26, 9, 44, 1, 0, shanghai))

	deadline := time.Now().Add(3 * time.Second)
	for {
		page, err := svc.ListExecutions(context.Background(), "default", job.ID, 1, 10)
		if err != nil {
			t.Fatalf("ListExecutions: %v", err)
		}
		var sawSchedule bool
		for _, item := range page.Items {
			if item.Trigger == domain.TriggerSchedule && item.Status == domain.ExecStatusSucceeded {
				sawSchedule = true
				break
			}
		}
		if sawSchedule {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("CE-BUG-15 regression: background scheduler did not auto-trigger * * * * * job; executions=%+v", page.Items)
		}
		time.Sleep(25 * time.Millisecond)
	}

	updated, err := svc.GetJob(context.Background(), "default", job.ID)
	if err != nil {
		t.Fatalf("GetJob after scheduled run: %v", err)
	}
	wantSecondNext := time.Date(2026, 11, 26, 9, 45, 0, 0, shanghai).UTC().Unix()
	if updated.NextRunAt != wantSecondNext {
		t.Fatalf("NextRunAt after auto-trigger = %d, want %d", updated.NextRunAt, wantSecondNext)
	}
}
