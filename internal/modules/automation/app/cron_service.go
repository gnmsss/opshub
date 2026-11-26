package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"opshub/internal/modules/automation/domain"
	nodedomain "opshub/internal/modules/node/domain"
	"opshub/internal/platform/eventbus"
	"opshub/internal/platform/extension"
)

// CronCreateInput defines parameters for creating a scheduled task.
type CronCreateInput struct {
	OrgID          string
	ServerID       string
	Name           string
	TaskType       string
	CronExpr       string
	Timezone       string
	PayloadJSON    json.RawMessage
	Enabled        *bool
	TimeoutSeconds int
}

// CronPatch defines optional fields for updating a scheduled task.
type CronPatch struct {
	ServerID       *string
	Name           *string
	TaskType       *string
	CronExpr       *string
	Timezone       *string
	PayloadJSON    *json.RawMessage
	Enabled        *bool
	TimeoutSeconds *int
}

// CronPreviewResult holds the parsed cron preview response.
type CronPreviewResult struct {
	Valid       bool     `json:"valid"`
	CronExpr    string   `json:"cron_expr"`
	Timezone    string   `json:"timezone"`
	Description string   `json:"description"`
	NextRuns    []string `json:"next_runs"`
}

// CronService orchestrates cron CRUD, schedule ticking, task execution, and failure events.
type CronService struct {
	repo          domain.CronRepository
	executor      nodedomain.NodeExecutor
	backupTrigger domain.BackupTrigger
	bus           *eventbus.Bus
	log           *slog.Logger
	now          func() time.Time
	tickInterval time.Duration
	urlLookup    func(ctx context.Context, host string) ([]net.IPAddr, error)
	urlDial      func(ctx context.Context, network, addr string) (net.Conn, error)

	runMu   sync.Mutex
	running map[string]bool
	wg      sync.WaitGroup
	drainer extension.LoopDrainer
}

// CronServiceOption customizes CronService construction.
type CronServiceOption func(*CronService)

// WithURLDialer overrides the DNS resolver and TCP dialer used by URL cron tasks (for tests).
func WithURLDialer(
	lookup func(ctx context.Context, host string) ([]net.IPAddr, error),
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
) CronServiceOption {
	return func(s *CronService) {
		if lookup != nil {
			s.urlLookup = lookup
		}
		if dial != nil {
			s.urlDial = dial
		}
	}
}

// WithClock overrides the clock used by CronService (useful in tests).
func WithClock(fn func() time.Time) CronServiceOption {
	return func(s *CronService) {
		if fn != nil {
			s.now = fn
		}
	}
}

// WithTickInterval overrides the scheduler polling interval.
func WithTickInterval(d time.Duration) CronServiceOption {
	return func(s *CronService) {
		if d > 0 {
			s.tickInterval = d
		}
	}
}

// NewCronService constructs a CronService.
func NewCronService(
	repo domain.CronRepository,
	executor nodedomain.NodeExecutor,
	backupTrigger domain.BackupTrigger,
	bus *eventbus.Bus,
	log *slog.Logger,
	opts ...CronServiceOption,
) *CronService {
	if log == nil {
		log = slog.Default()
	}
	s := &CronService{
		repo:          repo,
		executor:      executor,
		backupTrigger: backupTrigger,
		bus:           bus,
		log:           log,
		now:           time.Now,
		tickInterval:  1 * time.Second,
		running:       make(map[string]bool),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func newCronID(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

// PreviewCron validates expr and computes the next count runs in tz.
func (s *CronService) PreviewCron(expr, tz string, count int) (*CronPreviewResult, error) {
	if count <= 0 {
		count = 5
	}
	if count > 20 {
		count = 20
	}
	normTZ, loc, err := domain.NormalizeTimezone(tz)
	if err != nil {
		return nil, err
	}
	sched, err := domain.ParseCron(expr)
	if err != nil {
		return nil, err
	}
	runs, err := domain.NextRuns(sched.Raw, s.now().In(loc), count)
	if err != nil {
		return nil, err
	}
	formatted := make([]string, 0, len(runs))
	for _, r := range runs {
		formatted = append(formatted, r.Format(time.RFC3339))
	}
	return &CronPreviewResult{
		Valid:       true,
		CronExpr:    sched.Raw,
		Timezone:    normTZ,
		Description: sched.DescribeZH(),
		NextRuns:    formatted,
	}, nil
}

func (s *CronService) ListJobs(ctx context.Context, filter domain.CronJobFilter) ([]*domain.CronJob, error) {
	if filter.OrgID == "" {
		filter.OrgID = "default"
	}
	return s.repo.ListJobs(ctx, filter)
}

func (s *CronService) GetJob(ctx context.Context, orgID, id string) (*domain.CronJob, error) {
	if orgID == "" {
		orgID = "default"
	}
	return s.repo.GetJob(ctx, orgID, id)
}

func (s *CronService) CreateJob(ctx context.Context, in CronCreateInput) (*domain.CronJob, error) {
	orgID := in.OrgID
	if orgID == "" {
		orgID = "default"
	}
	if !nodedomain.ValidServerID(in.ServerID) {
		return nil, fmt.Errorf("%w: invalid server_id", domain.ErrCronInvalidInput)
	}
	name, err := domain.ValidateCronJobName(in.Name)
	if err != nil {
		return nil, err
	}
	if err := domain.ValidateTaskType(in.TaskType); err != nil {
		return nil, err
	}
	sched, err := domain.ParseCron(in.CronExpr)
	if err != nil {
		return nil, err
	}
	tz, loc, err := domain.NormalizeTimezone(in.Timezone)
	if err != nil {
		return nil, err
	}
	payload, err := domain.ValidateTaskPayload(in.TaskType, in.PayloadJSON)
	if err != nil {
		return nil, err
	}
	timeout, err := domain.NormalizeTimeout(in.TimeoutSeconds)
	if err != nil {
		return nil, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	now := s.now()
	var nextRunAt int64
	if enabled {
		next := sched.Next(now.In(loc))
		if next.IsZero() {
			return nil, fmt.Errorf("%w: cron expression never matches a valid date", domain.ErrInvalidCronExpr)
		}
		nextRunAt = next.UTC().Unix()
	}

	job := &domain.CronJob{
		ID:             newCronID("cron"),
		OrgID:          orgID,
		ServerID:       in.ServerID,
		Name:           name,
		TaskType:       in.TaskType,
		CronExpr:       sched.Raw,
		Description:    sched.DescribeZH(),
		Timezone:       tz,
		PayloadJSON:    payload,
		Enabled:        enabled,
		TimeoutSeconds: timeout,
		NextRunAt:      nextRunAt,
		CreatedAt:      now.UTC().Unix(),
		UpdatedAt:      now.UTC().Unix(),
	}
	if err := s.repo.CreateJob(ctx, job); err != nil {
		return nil, err
	}
	return job, nil
}

func (s *CronService) UpdateJob(ctx context.Context, orgID, id string, patch CronPatch) (*domain.CronJob, error) {
	if orgID == "" {
		orgID = "default"
	}
	job, err := s.repo.GetJob(ctx, orgID, id)
	if err != nil {
		return nil, err
	}

	if patch.ServerID != nil {
		if !nodedomain.ValidServerID(*patch.ServerID) {
			return nil, fmt.Errorf("%w: invalid server_id", domain.ErrCronInvalidInput)
		}
		job.ServerID = *patch.ServerID
	}
	if patch.Name != nil {
		name, err := domain.ValidateCronJobName(*patch.Name)
		if err != nil {
			return nil, err
		}
		job.Name = name
	}
	if patch.TaskType != nil {
		if err := domain.ValidateTaskType(*patch.TaskType); err != nil {
			return nil, err
		}
		job.TaskType = *patch.TaskType
	}
	if patch.CronExpr != nil {
		sched, err := domain.ParseCron(*patch.CronExpr)
		if err != nil {
			return nil, err
		}
		job.CronExpr = sched.Raw
		job.Description = sched.DescribeZH()
	}
	if patch.Timezone != nil {
		tz, _, err := domain.NormalizeTimezone(*patch.Timezone)
		if err != nil {
			return nil, err
		}
		job.Timezone = tz
	}
	if patch.PayloadJSON != nil {
		payload, err := domain.ValidateTaskPayload(job.TaskType, *patch.PayloadJSON)
		if err != nil {
			return nil, err
		}
		job.PayloadJSON = payload
	} else if patch.TaskType != nil {
		// Re-validate existing payload against new task type.
		payload, err := domain.ValidateTaskPayload(job.TaskType, job.PayloadJSON)
		if err != nil {
			return nil, err
		}
		job.PayloadJSON = payload
	}
	if patch.TimeoutSeconds != nil {
		timeout, err := domain.NormalizeTimeout(*patch.TimeoutSeconds)
		if err != nil {
			return nil, err
		}
		job.TimeoutSeconds = timeout
	}
	if patch.Enabled != nil {
		job.Enabled = *patch.Enabled
	}

	sched, err := domain.ParseCron(job.CronExpr)
	if err != nil {
		return nil, err
	}
	_, loc, err := domain.NormalizeTimezone(job.Timezone)
	if err != nil {
		return nil, err
	}
	now := s.now()
	if job.Enabled {
		next := sched.Next(now.In(loc))
		if next.IsZero() {
			return nil, fmt.Errorf("%w: cron expression never matches a valid date", domain.ErrInvalidCronExpr)
		}
		job.NextRunAt = next.UTC().Unix()
	} else {
		job.NextRunAt = 0
	}
	job.Description = sched.DescribeZH()
	job.UpdatedAt = now.UTC().Unix()

	if err := s.repo.UpdateJob(ctx, job); err != nil {
		return nil, err
	}
	return job, nil
}

func (s *CronService) ToggleJob(ctx context.Context, orgID, id string, enabled *bool) (*domain.CronJob, error) {
	if orgID == "" {
		orgID = "default"
	}
	job, err := s.repo.GetJob(ctx, orgID, id)
	if err != nil {
		return nil, err
	}
	target := !job.Enabled
	if enabled != nil {
		target = *enabled
	}
	return s.UpdateJob(ctx, orgID, id, CronPatch{Enabled: &target})
}

func (s *CronService) DeleteJob(ctx context.Context, orgID, id string) error {
	if orgID == "" {
		orgID = "default"
	}
	return s.repo.DeleteJob(ctx, orgID, id)
}

func (s *CronService) ListExecutions(ctx context.Context, orgID, jobID string, page, pageSize int) (*domain.CronExecutionPage, error) {
	if orgID == "" {
		orgID = "default"
	}
	if _, err := s.repo.GetJob(ctx, orgID, jobID); err != nil {
		return nil, err
	}
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 200 {
		pageSize = 200
	}
	offset := (page - 1) * pageSize
	items, total, err := s.repo.ListExecutions(ctx, orgID, jobID, pageSize, offset)
	if err != nil {
		return nil, err
	}
	return &domain.CronExecutionPage{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

// PauseAndDrain pauses cron scheduler ticks and waits for all in-flight executions to drain.
func (s *CronService) PauseAndDrain(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if err := s.drainer.PauseAndDrain(ctx); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.wg.Wait()
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		// [R2-P1-1] Restore paused=false on timeout so cron scheduler never freezes permanently.
		s.drainer.Resume()
		return ctx.Err()
	}
}

// Resume lifts the maintenance pause on cron scheduler ticks.
func (s *CronService) Resume() {
	if s == nil {
		return
	}
	s.drainer.Resume()
}

// Start runs the background cron scheduler loop until ctx is canceled.
func (s *CronService) Start(ctx context.Context) {
	_ = s.repo.FailStaleRunningExecutions(ctx, s.now().UTC().Unix(), "control plane restarted while cron task was running")
	s.log.Info("cron scheduler started", "tick_interval", s.tickInterval.String())
	s.drainer.RunTick(func() {
		s.Tick(ctx, s.now())
	})
	ticker := time.NewTicker(s.tickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.wg.Wait()
			return
		case <-ticker.C:
			s.drainer.RunTick(func() {
				s.Tick(ctx, s.now())
			})
		}
	}
}

// Tick checks for due enabled jobs at now, advances next_run_at immediately,
// and dispatches each due job asynchronously without overlapping runs.
func (s *CronService) Tick(ctx context.Context, now time.Time) {
	// Self-heal any enabled jobs whose next_run_at was left unset (<= 0) so they
	// are never stranded outside the scheduler index.
	if missing, err := s.repo.ListEnabledJobsMissingNextRun(ctx); err == nil && len(missing) > 0 {
		for _, job := range missing {
			sched, perr := domain.ParseCron(job.CronExpr)
			if perr != nil {
				continue
			}
			_, loc, lerr := domain.NormalizeTimezone(job.Timezone)
			if lerr != nil {
				loc = time.UTC
			}
			next := sched.Next(now.In(loc))
			if !next.IsZero() {
				_ = s.repo.UpdateJobScheduleState(ctx, job.ID, next.UTC().Unix(), job.LastRunAt, job.LastStatus, now.UTC().Unix())
			}
		}
	}

	due, err := s.repo.ListDueJobs(ctx, now.UTC().Unix())
	if err != nil {
		s.log.Warn("cron scheduler failed to query due jobs", "err", err)
		return
	}
	for _, job := range due {
		sched, err := domain.ParseCron(job.CronExpr)
		if err != nil {
			s.log.Warn("skipping cron job with invalid expression", "job_id", job.ID, "err", err)
			continue
		}
		_, loc, err := domain.NormalizeTimezone(job.Timezone)
		if err != nil {
			loc = time.UTC
		}
		next := sched.Next(now.In(loc))
		var nextUnix int64
		if !next.IsZero() {
			nextUnix = next.UTC().Unix()
		}
		// Advance next_run_at right away so the same minute is not dispatched twice.
		if err := s.repo.UpdateJobScheduleState(ctx, job.ID, nextUnix, job.LastRunAt, job.LastStatus, now.UTC().Unix()); err != nil {
			s.log.Warn("failed to advance cron job next_run_at", "job_id", job.ID, "err", err)
			continue
		}
		job.NextRunAt = nextUnix

		if !s.tryLockJob(job.ID) {
			s.log.Warn("cron job already running; skipping overlapping tick", "job_id", job.ID)
			continue
		}
		j := job
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.unlockJob(j.ID)
			if _, runErr := s.executeLocked(ctx, j, domain.TriggerSchedule); runErr != nil {
				s.log.Warn("scheduled cron job execution error", "job_id", j.ID, "err", runErr)
			}
		}()
	}
}

// RunNow triggers an immediate manual execution of a cron job and returns its execution record.
func (s *CronService) RunNow(ctx context.Context, orgID, id string) (*domain.CronExecution, error) {
	if orgID == "" {
		orgID = "default"
	}
	job, err := s.repo.GetJob(ctx, orgID, id)
	if err != nil {
		return nil, err
	}
	if !s.tryLockJob(job.ID) {
		return nil, domain.ErrCronJobRunning
	}
	defer s.unlockJob(job.ID)
	return s.executeLocked(ctx, job, domain.TriggerManual)
}

func (s *CronService) tryLockJob(id string) bool {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if s.running[id] {
		return false
	}
	s.running[id] = true
	return true
}

func (s *CronService) unlockJob(id string) {
	s.runMu.Lock()
	delete(s.running, id)
	s.runMu.Unlock()
}

func (s *CronService) executeLocked(parentCtx context.Context, job *domain.CronJob, trigger string) (*domain.CronExecution, error) {
	started := s.now().UTC()
	execRec := &domain.CronExecution{
		ID:        newCronID("cexec"),
		OrgID:     job.OrgID,
		JobID:     job.ID,
		ServerID:  job.ServerID,
		Trigger:   trigger,
		StartedAt: started.Unix(),
		Status:    domain.ExecStatusRunning,
	}
	if err := s.repo.CreateExecution(parentCtx, execRec); err != nil {
		return nil, err
	}

	timeout := time.Duration(job.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = time.Duration(domain.DefaultCronTimeoutSeconds) * time.Second
	}
	runCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	output, exitCode, runErr := s.dispatchTask(runCtx, job)
	finished := s.now().UTC()
	durMs := finished.Sub(started).Milliseconds()
	if durMs < 0 {
		durMs = 0
	}

	execRec.FinishedAt = finished.Unix()
	execRec.DurationMs = durMs
	execRec.ExitCode = exitCode
	execRec.OutputText = truncateOutput(output, domain.MaxCronOutputBytes)
	if runErr != nil || exitCode != 0 {
		execRec.Status = domain.ExecStatusFailed
		if runErr != nil {
			if execRec.OutputText == "" {
				execRec.OutputText = truncateOutput(runErr.Error(), domain.MaxCronOutputBytes)
			} else if !strings.Contains(execRec.OutputText, runErr.Error()) {
				execRec.OutputText = truncateOutput(execRec.OutputText+"\nerror: "+runErr.Error(), domain.MaxCronOutputBytes)
			}
			if execRec.ExitCode == 0 {
				execRec.ExitCode = 1
			}
		}
	} else {
		execRec.Status = domain.ExecStatusSucceeded
	}

	_ = s.repo.CompleteExecution(context.Background(), execRec)
	// Update only last_run_at / last_status so concurrent schedule updates or
	// manual RunNow calls never clobber next_run_at with a stale snapshot.
	_ = s.repo.UpdateJobLastRun(context.Background(), job.ID, started.Unix(), execRec.Status, finished.Unix())

	if execRec.Status == domain.ExecStatusFailed && s.bus != nil {
		errMsg := ""
		if runErr != nil {
			errMsg = runErr.Error()
		} else {
			errMsg = fmt.Sprintf("exit code %d", execRec.ExitCode)
		}
		_ = s.bus.Publish(context.Background(), domain.CronFailedEvent{
			OrgID:       job.OrgID,
			JobID:       job.ID,
			JobName:     job.Name,
			ServerID:    job.ServerID,
			TaskType:    job.TaskType,
			ExecutionID: execRec.ID,
			Trigger:     trigger,
			ExitCode:    execRec.ExitCode,
			Error:       errMsg,
			At:          finished,
		})
	}
	return execRec, nil
}

func (s *CronService) dispatchTask(ctx context.Context, job *domain.CronJob) (output string, exitCode int, err error) {
	switch job.TaskType {
	case domain.TaskTypeShell:
		return s.runShellTask(ctx, job)
	case domain.TaskTypeLogRotate:
		return s.runLogRotateTask(ctx, job)
	case domain.TaskTypeURL:
		return s.runURLTask(ctx, job)
	case domain.TaskTypeBackupTrigger:
		return s.runBackupTriggerTask(ctx, job)
	default:
		return "", 1, fmt.Errorf("unsupported cron task type %q", job.TaskType)
	}
}

func (s *CronService) runShellTask(ctx context.Context, job *domain.CronJob) (string, int, error) {
	if s.executor == nil {
		return "", 1, errors.New("node executor unavailable")
	}
	var p domain.ShellPayload
	if err := json.Unmarshal(job.PayloadJSON, &p); err != nil {
		return "", 1, fmt.Errorf("invalid shell payload: %w", err)
	}
	res, err := s.executor.Exec(ctx, job.ServerID, nodedomain.ExecRequest{
		Command: "sh",
		Args:    []string{"-c", p.Script},
		WorkDir: p.WorkDir,
	})
	if err != nil {
		return "", 1, err
	}
	return combineOutput(res.Stdout, res.Stderr), int(res.ExitCode), nil
}

const logRotateScript = `set -eu
target="$OPSHUB_LOG_PATH"
keep="$OPSHUB_LOG_KEEP"
compress="$OPSHUB_LOG_COMPRESS"
truncate_mode="$OPSHUB_LOG_TRUNCATE"

if [ ! -f "$target" ] || [ -L "$target" ]; then
  echo "log file not found or symlink: $target" >&2
  exit 1
fi

i="$keep"
while [ "$i" -ge 1 ]; do
  prev=$((i - 1))
  if [ "$i" -eq "$keep" ]; then
    rm -f -- "${target}.${i}" "${target}.${i}.gz"
  fi
  if [ "$prev" -ge 1 ]; then
    if [ -f "${target}.${prev}.gz" ]; then
      mv -f -- "${target}.${prev}.gz" "${target}.${i}.gz"
    elif [ -f "${target}.${prev}" ]; then
      mv -f -- "${target}.${prev}" "${target}.${i}"
    fi
  fi
  i="$prev"
done

if [ "$truncate_mode" = "1" ]; then
  cp -p -- "$target" "${target}.1"
  : > "$target"
else
  mv -f -- "$target" "${target}.1"
  : > "$target"
fi

if [ "$compress" = "1" ]; then
  gzip -f -- "${target}.1"
fi
echo "rotated $target (keep=$keep, compress=$compress, truncate=$truncate_mode)"
`

func (s *CronService) runLogRotateTask(ctx context.Context, job *domain.CronJob) (string, int, error) {
	if s.executor == nil {
		return "", 1, errors.New("node executor unavailable")
	}
	var p domain.LogRotatePayload
	if err := json.Unmarshal(job.PayloadJSON, &p); err != nil {
		return "", 1, fmt.Errorf("invalid log_rotate payload: %w", err)
	}
	if p.Keep <= 0 {
		p.Keep = 7
	}
	compressFlag := "0"
	if p.Compress {
		compressFlag = "1"
	}
	truncateFlag := "0"
	if p.Truncate {
		truncateFlag = "1"
	}
	res, err := s.executor.Exec(ctx, job.ServerID, nodedomain.ExecRequest{
		Command: "sh",
		Args:    []string{"-c", logRotateScript},
		Env: map[string]string{
			"OPSHUB_LOG_PATH":     p.Path,
			"OPSHUB_LOG_KEEP":     strconv.Itoa(p.Keep),
			"OPSHUB_LOG_COMPRESS": compressFlag,
			"OPSHUB_LOG_TRUNCATE": truncateFlag,
		},
	})
	if err != nil {
		return "", 1, err
	}
	return combineOutput(res.Stdout, res.Stderr), int(res.ExitCode), nil
}

func (s *CronService) runURLTask(ctx context.Context, job *domain.CronJob) (string, int, error) {
	var p domain.URLPayload
	if err := json.Unmarshal(job.PayloadJSON, &p); err != nil {
		return "", 1, fmt.Errorf("invalid url payload: %w", err)
	}
	if err := domain.ValidateCronURL(p.URL, p.AllowPrivateNet); err != nil {
		return "", 1, err
	}
	method := p.Method
	if method == "" {
		method = http.MethodGet
	}

	var bodyReader io.Reader
	if p.Body != "" {
		bodyReader = strings.NewReader(p.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.URL, bodyReader)
	if err != nil {
		return "", 1, err
	}
	for k, v := range p.Headers {
		req.Header.Set(k, v)
	}

	client := newSSRFSafeHTTPClientWithDialer(p.AllowPrivateNet, s.urlLookup, s.urlDial)
	resp, err := client.Do(req)
	if err != nil {
		return "", 1, err
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, domain.MaxCronOutputBytes))
	summary := fmt.Sprintf("HTTP %d %s\n%s", resp.StatusCode, http.StatusText(resp.StatusCode), string(bodyBytes))

	if p.ExpectedStatus > 0 {
		if resp.StatusCode != p.ExpectedStatus {
			return summary, 1, fmt.Errorf("unexpected HTTP status %d (expected %d)", resp.StatusCode, p.ExpectedStatus)
		}
		return summary, 0, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return summary, 1, fmt.Errorf("HTTP request failed with status %d", resp.StatusCode)
	}
	return summary, 0, nil
}

func (s *CronService) runBackupTriggerTask(ctx context.Context, job *domain.CronJob) (string, int, error) {
	if s.backupTrigger == nil {
		return "", 1, errors.New("backup trigger unavailable")
	}
	var p domain.BackupTriggerPayload
	if err := json.Unmarshal(job.PayloadJSON, &p); err != nil {
		return "", 1, fmt.Errorf("invalid backup_trigger payload: %w", err)
	}
	recID, err := s.backupTrigger.TriggerBackupJob(ctx, p.BackupJobID)
	if err != nil {
		return "", 1, err
	}
	return fmt.Sprintf("triggered backup job %d (record_id=%d)", p.BackupJobID, recID), 0, nil
}

func newSSRFSafeHTTPClient(allowPrivateNet bool) *http.Client {
	return newSSRFSafeHTTPClientWithDialer(allowPrivateNet, nil, nil)
}

func newSSRFSafeHTTPClientWithDialer(
	allowPrivateNet bool,
	lookup func(ctx context.Context, host string) ([]net.IPAddr, error),
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
) *http.Client {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	if dial == nil {
		d := &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		dial = d.DialContext
	}
	transport := &http.Transport{
		Proxy: nil, // never honor proxy env vars for SSRF-controlled cron requests
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := lookup(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %s", host)
			}
			// Validate EVERY resolved IP before dialing any of them.
			for _, ipAddr := range ips {
				if domain.IsPermanentlyBlockedCronIP(ipAddr.IP) {
					return nil, fmt.Errorf("SSRF blocked: destination IP %s (%s) is loopback, link-local/metadata, or unspecified", ipAddr.IP.String(), host)
				}
				if domain.IsBlockedCronIP(ipAddr.IP, allowPrivateNet) {
					return nil, fmt.Errorf("SSRF blocked: destination IP %s (%s) is in a private or reserved network", ipAddr.IP.String(), host)
				}
			}
			var lastErr error
			for _, ipAddr := range ips {
				conn, err := dial(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("dial failed")
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to disallowed scheme %q", req.URL.Scheme)
			}
			if err := domain.ValidateCronURL(req.URL.String(), allowPrivateNet); err != nil {
				return err
			}
			return nil
		},
	}
}

func isBlockedSSRFIP(ip net.IP) bool {
	return domain.IsBlockedCronIP(ip, false)
}

func combineOutput(stdout, stderr []byte) string {
	stdout = bytes.TrimRight(stdout, "\x00")
	stderr = bytes.TrimRight(stderr, "\x00")
	if len(stderr) == 0 {
		return string(stdout)
	}
	if len(stdout) == 0 {
		return string(stderr)
	}
	return string(stdout) + "\n" + string(stderr)
}

func truncateOutput(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	const marker = "\n...[truncated]"
	if maxBytes <= len(marker) {
		return s[:maxBytes]
	}
	return s[:maxBytes-len(marker)] + marker
}
