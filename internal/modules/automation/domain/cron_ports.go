package domain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	TaskTypeShell         = "shell"
	TaskTypeURL           = "url"
	TaskTypeLogRotate     = "log_rotate"
	TaskTypeBackupTrigger = "backup_trigger"

	TriggerSchedule = "schedule"
	TriggerManual   = "manual"

	ExecStatusRunning   = "running"
	ExecStatusSucceeded = "succeeded"
	ExecStatusFailed    = "failed"

	DefaultCronTimeoutSeconds = 300
	MinCronTimeoutSeconds     = 5
	MaxCronTimeoutSeconds     = 86400
	MaxCronOutputBytes        = 64 * 1024 // 64 KiB
)

var (
	ErrCronInvalidInput = errors.New("automation: invalid cron input")
	ErrCronNotFound     = errors.New("automation: cron job not found")
	ErrCronJobRunning   = errors.New("automation: cron job already running")
)

// CronJob is a scheduled host automation task.
type CronJob struct {
	ID             string          `json:"id"`
	OrgID          string          `json:"org_id"`
	ServerID       string          `json:"server_id"`
	Name           string          `json:"name"`
	TaskType       string          `json:"task_type"`
	CronExpr       string          `json:"cron_expr"`
	Description    string          `json:"description,omitempty"`
	Timezone       string          `json:"timezone"`
	PayloadJSON    json.RawMessage `json:"payload"`
	Enabled        bool            `json:"enabled"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	LastRunAt      int64           `json:"last_run_at"`
	LastStatus     string          `json:"last_status"`
	NextRunAt      int64           `json:"next_run_at"`
	CreatedAt      int64           `json:"created_at"`
	UpdatedAt      int64           `json:"updated_at"`
}

// CronExecution records a single run of a CronJob.
type CronExecution struct {
	ID         string `json:"id"`
	OrgID      string `json:"org_id"`
	JobID      string `json:"job_id"`
	ServerID   string `json:"server_id"`
	Trigger    string `json:"trigger"`
	StartedAt  int64  `json:"started_at"`
	FinishedAt int64  `json:"finished_at"`
	DurationMs int64  `json:"duration_ms"`
	ExitCode   int    `json:"exit_code"`
	Status     string `json:"status"`
	OutputText string `json:"output_text"`
}

// CronJobFilter filters CronJob listings.
type CronJobFilter struct {
	OrgID    string
	ServerID string
	TaskType string
	Enabled  *bool
	Query    string
}

// CronExecutionPage holds paginated CronExecution results.
type CronExecutionPage struct {
	Items    []*CronExecution `json:"items"`
	Total    int              `json:"total"`
	Page     int              `json:"page"`
	PageSize int              `json:"page_size"`
}

// ShellPayload configures a shell script cron task.
type ShellPayload struct {
	Script  string `json:"script"`
	WorkDir string `json:"work_dir,omitempty"`
}

// URLPayload configures an SSRF-checked HTTP request cron task.
type URLPayload struct {
	URL             string            `json:"url"`
	Method          string            `json:"method,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            string            `json:"body,omitempty"`
	ExpectedStatus  int               `json:"expected_status,omitempty"`
	AllowPrivateNet bool              `json:"allow_private_net,omitempty"`
}

// LogRotatePayload configures a host log rotation cron task.
type LogRotatePayload struct {
	Path     string `json:"path"`
	Keep     int    `json:"keep,omitempty"`
	Compress bool   `json:"compress,omitempty"`
	Truncate bool   `json:"truncate,omitempty"`
}

// BackupTriggerPayload configures a backup job trigger cron task.
type BackupTriggerPayload struct {
	BackupJobID int64 `json:"backup_job_id"`
}

// CronFailedEvent is published onto platform/eventbus when a cron execution fails.
type CronFailedEvent struct {
	OrgID       string
	JobID       string
	JobName     string
	ServerID    string
	TaskType    string
	ExecutionID string
	Trigger     string
	ExitCode    int
	Error       string
	At          time.Time
}

func (e CronFailedEvent) Topic() string         { return "cron.failed" }
func (e CronFailedEvent) OccurredAt() time.Time { return e.At }

// CronRepository persists cron jobs and execution records.
type CronRepository interface {
	ListJobs(ctx context.Context, filter CronJobFilter) ([]*CronJob, error)
	GetJob(ctx context.Context, orgID, id string) (*CronJob, error)
	CreateJob(ctx context.Context, job *CronJob) error
	UpdateJob(ctx context.Context, job *CronJob) error
	DeleteJob(ctx context.Context, orgID, id string) error
	ListDueJobs(ctx context.Context, nowUnix int64) ([]*CronJob, error)
	ListEnabledJobsMissingNextRun(ctx context.Context) ([]*CronJob, error)
	UpdateJobScheduleState(ctx context.Context, id string, nextRunAt, lastRunAt int64, lastStatus string, updatedAt int64) error
	UpdateJobLastRun(ctx context.Context, id string, lastRunAt int64, lastStatus string, updatedAt int64) error
	CreateExecution(ctx context.Context, exec *CronExecution) error
	CompleteExecution(ctx context.Context, exec *CronExecution) error
	ListExecutions(ctx context.Context, orgID, jobID string, limit, offset int) ([]*CronExecution, int, error)
	FailStaleRunningExecutions(ctx context.Context, finishedAt int64, message string) error
}

// BackupTrigger triggers an existing backup job from a backup_trigger cron task.
type BackupTrigger interface {
	TriggerBackupJob(ctx context.Context, backupJobID int64) (recordID int64, err error)
}

// ValidateCronJobName trims and checks a cron job name.
func ValidateCronJobName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 128 {
		return "", fmt.Errorf("%w: name must be 1-128 valid UTF-8 characters", ErrCronInvalidInput)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: name contains control characters", ErrCronInvalidInput)
		}
	}
	return name, nil
}

// ValidateTaskType checks whether taskType is one of the 4 supported cron task kinds.
func ValidateTaskType(taskType string) error {
	switch taskType {
	case TaskTypeShell, TaskTypeURL, TaskTypeLogRotate, TaskTypeBackupTrigger:
		return nil
	default:
		return fmt.Errorf("%w: unsupported task_type %q", ErrCronInvalidInput, taskType)
	}
}

// NormalizeTimeout clamps or validates timeout_seconds.
func NormalizeTimeout(seconds int) (int, error) {
	if seconds == 0 {
		return DefaultCronTimeoutSeconds, nil
	}
	if seconds < MinCronTimeoutSeconds || seconds > MaxCronTimeoutSeconds {
		return 0, fmt.Errorf("%w: timeout_seconds must be between %d and %d", ErrCronInvalidInput, MinCronTimeoutSeconds, MaxCronTimeoutSeconds)
	}
	return seconds, nil
}

// NormalizeTimezone validates an IANA timezone name (defaults to UTC).
func NormalizeTimezone(tz string) (string, *time.Location, error) {
	tz = strings.TrimSpace(tz)
	if tz == "" {
		return "UTC", time.UTC, nil
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return "", nil, fmt.Errorf("%w: invalid timezone %q", ErrCronInvalidInput, tz)
	}
	return tz, loc, nil
}

var protectedLogRotateRoots = []string{
	"/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/run", "/sbin", "/sys", "/usr",
}

var (
	cronCGNATPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	cronIPv4ZeroPrefix  = netip.MustParsePrefix("0.0.0.0/8")
	cronIPv4BenchPrefix = netip.MustParsePrefix("198.18.0.0/15")
	cronIPv4ResPrefix   = netip.MustParsePrefix("240.0.0.0/4")
	cronIPv4BcastPrefix = netip.MustParsePrefix("255.255.255.255/32")
)

// IsPermanentlyBlockedCronIP reports whether ip is ALWAYS disallowed for cron URL tasks,
// even when allow_private_net is true: loopback (127.0.0.0/8, ::1), link-local & cloud
// metadata (169.254.0.0/16, fe80::/10), unspecified (0.0.0.0/8, ::), multicast, and reserved.
func IsPermanentlyBlockedCronIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		cronIPv4ZeroPrefix.Contains(addr) ||
		cronIPv4ResPrefix.Contains(addr) ||
		cronIPv4BcastPrefix.Contains(addr) {
		return true
	}
	return false
}

// IsBlockedCronIP reports whether ip is disallowed for a cron URL task.
// Loopback, link-local/IMDS, unspecified, multicast, and reserved ranges are ALWAYS blocked.
// RFC1918/ULA private networks are permitted ONLY when allowPrivateNet is true.
func IsBlockedCronIP(ip net.IP, allowPrivateNet bool) bool {
	if IsPermanentlyBlockedCronIP(ip) {
		return true
	}
	if allowPrivateNet {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if addr.IsPrivate() ||
		!addr.IsGlobalUnicast() ||
		cronCGNATPrefix.Contains(addr) ||
		cronIPv4BenchPrefix.Contains(addr) {
		return true
	}
	return false
}

// ValidateCronURL validates a cron URL task destination and rejects permanently forbidden
// loopback/metadata hosts & IPs (even when allowPrivateNet is true).
func ValidateCronURL(rawURL string, allowPrivateNet bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: url must be a valid http:// or https:// URL", ErrCronInvalidInput)
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return fmt.Errorf("%w: url host is required", ErrCronInvalidInput)
	}
	switch host {
	case "localhost", "ip6-localhost", "ip6-loopback", "0.0.0.0",
		"metadata.google.internal", "metadata.goog", "metadata.azure.internal", "instance-data":
		return fmt.Errorf("%w: SSRF blocked: loopback and metadata hosts are permanently disallowed", ErrCronInvalidInput)
	}
	if strings.HasSuffix(host, ".localhost") {
		return fmt.Errorf("%w: SSRF blocked: loopback host %q is permanently disallowed", ErrCronInvalidInput, host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if IsPermanentlyBlockedCronIP(ip) {
			return fmt.Errorf("%w: SSRF blocked: destination IP %s (loopback/link-local/metadata/unspecified) is permanently disallowed", ErrCronInvalidInput, ip.String())
		}
		if IsBlockedCronIP(ip, allowPrivateNet) {
			return fmt.Errorf("%w: SSRF blocked: destination IP %s is in a private or reserved network", ErrCronInvalidInput, ip.String())
		}
	}
	return nil
}

// ValidateTaskPayload validates and normalizes payload JSON for the given taskType.
func ValidateTaskPayload(taskType string, raw json.RawMessage) (json.RawMessage, error) {
	if err := ValidateTaskType(taskType); err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: payload is required", ErrCronInvalidInput)
	}
	switch taskType {
	case TaskTypeShell:
		var p ShellPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("%w: invalid shell payload", ErrCronInvalidInput)
		}
		if strings.TrimSpace(p.Script) == "" {
			return nil, fmt.Errorf("%w: shell payload requires non-empty script", ErrCronInvalidInput)
		}
		if len(p.Script) > 256*1024 {
			return nil, fmt.Errorf("%w: script exceeds 256 KiB", ErrCronInvalidInput)
		}
		if p.WorkDir != "" {
			p.WorkDir = path.Clean(strings.TrimSpace(p.WorkDir))
			if !path.IsAbs(p.WorkDir) || strings.ContainsAny(p.WorkDir, "\r\n\x00") {
				return nil, fmt.Errorf("%w: invalid work_dir", ErrCronInvalidInput)
			}
		}
		b, _ := json.Marshal(p)
		return b, nil

	case TaskTypeURL:
		var p URLPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("%w: invalid url payload", ErrCronInvalidInput)
		}
		p.URL = strings.TrimSpace(p.URL)
		if err := ValidateCronURL(p.URL, p.AllowPrivateNet); err != nil {
			return nil, err
		}
		if p.Method == "" {
			p.Method = "GET"
		} else {
			p.Method = strings.ToUpper(strings.TrimSpace(p.Method))
			switch p.Method {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD":
			default:
				return nil, fmt.Errorf("%w: unsupported HTTP method %q", ErrCronInvalidInput, p.Method)
			}
		}
		if p.ExpectedStatus < 0 || p.ExpectedStatus > 599 {
			return nil, fmt.Errorf("%w: invalid expected_status", ErrCronInvalidInput)
		}
		b, _ := json.Marshal(p)
		return b, nil

	case TaskTypeLogRotate:
		var p LogRotatePayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("%w: invalid log_rotate payload", ErrCronInvalidInput)
		}
		p.Path = strings.TrimSpace(p.Path)
		if p.Path == "" || !path.IsAbs(p.Path) || strings.Contains(p.Path, "..") || strings.ContainsAny(p.Path, "\r\n\x00") {
			return nil, fmt.Errorf("%w: log_rotate path must be a clean absolute file path", ErrCronInvalidInput)
		}
		cleaned := path.Clean(p.Path)
		for _, root := range protectedLogRotateRoots {
			if cleaned == root || (root != "/" && strings.HasPrefix(cleaned, root+"/")) {
				return nil, fmt.Errorf("%w: log_rotate path %q is inside a protected system directory", ErrCronInvalidInput, cleaned)
			}
		}
		p.Path = cleaned
		if p.Keep <= 0 {
			p.Keep = 7
		}
		if p.Keep > 365 {
			return nil, fmt.Errorf("%w: log_rotate keep must be 1-365", ErrCronInvalidInput)
		}
		b, _ := json.Marshal(p)
		return b, nil

	case TaskTypeBackupTrigger:
		var p BackupTriggerPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("%w: invalid backup_trigger payload", ErrCronInvalidInput)
		}
		if p.BackupJobID <= 0 {
			return nil, fmt.Errorf("%w: backup_trigger requires backup_job_id > 0", ErrCronInvalidInput)
		}
		b, _ := json.Marshal(p)
		return b, nil
	}
	return nil, ErrCronInvalidInput
}
