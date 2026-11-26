package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/remote"
	"opshub/internal/server/store"
)

// LogStreamFilter defines server-side filtering for site live access/error logs.
type LogStreamFilter struct {
	Type   string // access | error
	Query  string // case-insensitive substring match
	Status string // e.g. "2xx", "4xx", "5xx", "500", "404"
	Lines  int    // initial tail lines (default 100, max 2000)
	Follow bool   // true = tail -F, false = one-shot tail -n
}

// MatchLogLine evaluates whether line matches the configured keyword and HTTP status filter.
var accessStatusRe = regexp.MustCompile(`"[^"]*"\s+(\d{3})\b`)

func (f LogStreamFilter) MatchLogLine(line string) bool {
	if q := strings.TrimSpace(f.Query); q != "" {
		if !strings.Contains(strings.ToLower(line), strings.ToLower(q)) {
			return false
		}
	}
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		code := extractHTTPStatus(line)
		if code == 0 {
			return false
		}
		switch st {
		case "2xx":
			return code >= 200 && code <= 299
		case "3xx":
			return code >= 300 && code <= 399
		case "4xx":
			return code >= 400 && code <= 499
		case "5xx":
			return code >= 500 && code <= 599
		default:
			want, err := strconv.Atoi(st)
			if err != nil || code != want {
				return false
			}
		}
	}
	return true
}

func extractHTTPStatus(line string) int {
	if m := accessStatusRe.FindStringSubmatch(line); len(m) == 2 {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// StreamLogs streams a site's access or error log via the AgentRouter control
// channel using `tail -n <lines> [-F] <logPath>`, applying server-side filtering
// before invoking onLine for each matching line. Cancelling ctx terminates the
// remote `tail` process immediately so no orphan processes remain.
func (m *Manager) StreamLogs(ctx context.Context, s *store.Site, filter LogStreamFilter, onLine func(line string) error) error {
	env, c, err := m.env(ctx, s.ServerID)
	if err != nil {
		return err
	}
	logType := "access"
	if strings.EqualFold(strings.TrimSpace(filter.Type), "error") {
		logType = "error"
	}
	lines := filter.Lines
	if lines <= 0 {
		lines = 100
	}
	if lines > 2000 {
		lines = 2000
	}
	logPath := path.Join(env.LogDir, s.Name+"."+logType+".log")

	argv := []string{"tail", "-n", strconv.Itoa(lines)}
	if filter.Follow {
		argv = append(argv, "-F")
	}
	argv = append(argv, logPath)

	stream, err := c.Exec(ctx, &agentv1.ExecRequest{
		Argv:           argv,
		Dir:            "/",
		TimeoutSeconds: 0,
	})
	if err != nil {
		return err
	}

	var pending []byte
	flushLines := func(final bool) error {
		for {
			idx := bytes.IndexByte(pending, '\n')
			if idx < 0 {
				break
			}
			line := strings.TrimRight(string(pending[:idx]), "\r")
			pending = pending[idx+1:]
			if line != "" && filter.MatchLogLine(line) {
				if err := onLine(line); err != nil {
					return err
				}
			}
		}
		if final && len(pending) > 0 {
			line := strings.TrimRight(string(pending), "\r")
			pending = nil
			if line != "" && filter.MatchLogLine(line) {
				if err := onLine(line); err != nil {
					return err
				}
			}
		}
		return nil
	}

	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return flushLines(true)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		switch p := msg.GetPayload().(type) {
		case *agentv1.ExecResponse_Stdout:
			pending = append(pending, p.Stdout...)
			if err := flushLines(false); err != nil {
				return err
			}
		case *agentv1.ExecResponse_Stderr:
			// Ignore benign tail -F "file truncated / waiting" notices; surface hard errors if non-follow.
			if !filter.Follow && len(p.Stderr) > 0 {
				txt := strings.TrimSpace(string(p.Stderr))
				if strings.Contains(txt, "No such file") {
					return nil
				}
			}
		case *agentv1.ExecResponse_ExitCode:
			if err := flushLines(true); err != nil {
				return err
			}
			return nil
		}
	}
}

// LogRotateConfig configures logrotate for a site's access & error logs.
type LogRotateConfig struct {
	Frequency string `json:"frequency"` // daily | weekly | monthly
	KeepDays  int    `json:"keep_days"` // 1..365
	MaxSizeMB int    `json:"max_size_mb,omitempty"`
	Compress  bool   `json:"compress"`
	RotateNow bool   `json:"rotate_now,omitempty"`
}

// ConfigureLogRotate writes a validated logrotate configuration file for a site
// and optionally triggers immediate rotation.
func (m *Manager) ConfigureLogRotate(ctx context.Context, s *store.Site, cfg LogRotateConfig) (string, error) {
	env, c, err := m.env(ctx, s.ServerID)
	if err != nil {
		return "", err
	}
	freq := strings.ToLower(strings.TrimSpace(cfg.Frequency))
	if freq == "" {
		freq = "daily"
	}
	if freq != "daily" && freq != "weekly" && freq != "monthly" {
		return "", errors.New("frequency 必须是 daily、weekly 或 monthly")
	}
	if cfg.KeepDays <= 0 {
		cfg.KeepDays = 14
	}
	if cfg.KeepDays > 365 {
		return "", errors.New("keep_days 必须在 1-365 之间")
	}
	if cfg.MaxSizeMB < 0 || cfg.MaxSizeMB > 102400 {
		return "", errors.New("max_size_mb 无效")
	}

	accessLog := path.Join(env.LogDir, s.Name+".access.log")
	errorLog := path.Join(env.LogDir, s.Name+".error.log")
	var b strings.Builder
	fmt.Fprintf(&b, "# Managed by OpsHub for site %s\n", s.Name)
	fmt.Fprintf(&b, "%s %s {\n", accessLog, errorLog)
	fmt.Fprintf(&b, "    %s\n", freq)
	fmt.Fprintf(&b, "    rotate %d\n", cfg.KeepDays)
	if cfg.MaxSizeMB > 0 {
		fmt.Fprintf(&b, "    maxsize %dM\n", cfg.MaxSizeMB)
	}
	b.WriteString("    missingok\n")
	b.WriteString("    notifempty\n")
	if cfg.Compress {
		b.WriteString("    compress\n    delaycompress\n")
	}
	b.WriteString("    copytruncate\n")
	b.WriteString("}\n")

	confPath := path.Join("/etc/logrotate.d", "opshub-site-"+s.Name)
	if err := remote.WriteFile(ctx, c, confPath, []byte(b.String()), 0o644); err != nil {
		return "", fmt.Errorf("写入 logrotate 配置失败：%w", err)
	}
	if cfg.RotateNow {
		if out, err := remote.Output(ctx, c, []string{"logrotate", "-f", confPath}, 30*time.Second); err != nil {
			return confPath, fmt.Errorf("立即执行日志切割失败：%s", out)
		}
	}
	return confPath, nil
}
