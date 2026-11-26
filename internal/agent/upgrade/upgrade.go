// Package upgrade implements atomic SHA-256 verified online upgrades for
// opshub-agent with a 30-second health-check watchdog and automatic rollback
// to opshub-agent.prev if the upgraded binary crashes or fails to connect.
package upgrade

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	DefaultWatchdogTimeout     = 30 * time.Second
	DefaultHealthCheckInterval = 500 * time.Millisecond
	MaxBinaryBytes             = 256 << 20 // 256 MiB safety cap
)

var (
	ErrChecksumMismatch = errors.New("agent upgrade: sha256 checksum mismatch")
	ErrInvalidChecksum  = errors.New("agent upgrade: invalid expected sha256 checksum")
	ErrInvalidURL       = errors.New("agent upgrade: invalid download URL")
	ErrWatchdogFailed   = errors.New("agent upgrade: new binary failed health watchdog and was rolled back")
	sha256HexRe         = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// Request specifies a single online agent upgrade attempt.
type Request struct {
	DownloadURL    string `json:"download_url"`
	ChecksumURL    string `json:"checksum_url,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	ServiceName    string `json:"service_name,omitempty"`
}

// Result summarizes the outcome of an upgrade attempt.
type Result struct {
	Status          string `json:"status"` // "upgraded" | "rolled_back" | "aborted"
	DownloadedSHA256 string `json:"downloaded_sha256,omitempty"`
	BackupPath      string `json:"backup_path,omitempty"`
	RolledBack      bool   `json:"rolled_back"`
	RollbackError   string `json:"rollback_error,omitempty"`
	FailureReason   string `json:"failure_reason,omitempty"`
	ElapsedMs       int64  `json:"elapsed_ms"`
}

// Upgrader coordinates downloading, verifying, backing up, atomically swapping,
// restarting, and watchdog-monitoring the opshub-agent binary.
type Upgrader struct {
	BinaryPath          string
	BackupPath          string
	ServiceName         string
	WatchdogTimeout     time.Duration
	HealthCheckInterval time.Duration
	HTTPClient          *http.Client
	RestartService      func(ctx context.Context) error
	CheckHealth         func(ctx context.Context) error
}

// NewUpgrader returns an Upgrader with production defaults (30s watchdog).
func NewUpgrader(binaryPath string) *Upgrader {
	if binaryPath == "" {
		if exe, err := os.Executable(); err == nil {
			binaryPath = exe
		} else {
			binaryPath = "/usr/local/bin/opshub-agent"
		}
	}
	u := &Upgrader{
		BinaryPath:          binaryPath,
		BackupPath:          binaryPath + ".prev",
		ServiceName:         "opshub-agent",
		WatchdogTimeout:     DefaultWatchdogTimeout,
		HealthCheckInterval: DefaultHealthCheckInterval,
		HTTPClient: &http.Client{
			Timeout: 5 * time.Minute,
		},
	}
	u.RestartService = u.defaultRestartService
	u.CheckHealth = u.defaultCheckHealth
	return u
}

func (u *Upgrader) httpClient() *http.Client {
	if u.HTTPClient != nil {
		return u.HTTPClient
	}
	return &http.Client{Timeout: 5 * time.Minute}
}

func (u *Upgrader) watchdogTimeout() time.Duration {
	if u.WatchdogTimeout > 0 {
		return u.WatchdogTimeout
	}
	return DefaultWatchdogTimeout
}

func (u *Upgrader) healthInterval() time.Duration {
	if u.HealthCheckInterval > 0 {
		return u.HealthCheckInterval
	}
	return DefaultHealthCheckInterval
}

func (u *Upgrader) backupPath() string {
	if u.BackupPath != "" {
		return u.BackupPath
	}
	return u.BinaryPath + ".prev"
}

func (u *Upgrader) serviceName(req Request) string {
	if strings.TrimSpace(req.ServiceName) != "" {
		return strings.TrimSpace(req.ServiceName)
	}
	if strings.TrimSpace(u.ServiceName) != "" {
		return strings.TrimSpace(u.ServiceName)
	}
	return "opshub-agent"
}

func (u *Upgrader) defaultRestartService(ctx context.Context) error {
	svc := u.ServiceName
	if svc == "" {
		svc = "opshub-agent"
	}
	cmd := exec.CommandContext(ctx, "systemctl", "restart", svc)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart %s: %v (%s)", svc, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (u *Upgrader) defaultCheckHealth(ctx context.Context) error {
	svc := u.ServiceName
	if svc == "" {
		svc = "opshub-agent"
	}
	cmd := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", svc)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("service %s not active: %w", svc, err)
	}
	// Also verify the binary responds cleanly to `version`.
	vcmd := exec.CommandContext(ctx, u.BinaryPath, "version")
	if out, err := vcmd.CombinedOutput(); err != nil {
		return fmt.Errorf("binary version probe failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ParseSHA256Sidecar extracts a 64-char hex digest from a standard `<sha256>  <filename>` sidecar.
func ParseSHA256Sidecar(raw string) (string, error) {
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 1 && sha256HexRe.MatchString(fields[0]) {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", ErrInvalidChecksum
}

func (u *Upgrader) resolveExpectedSHA256(ctx context.Context, req Request) (string, error) {
	if exp := strings.TrimSpace(req.ExpectedSHA256); exp != "" {
		if !sha256HexRe.MatchString(exp) {
			return "", ErrInvalidChecksum
		}
		return strings.ToLower(exp), nil
	}
	csURL := strings.TrimSpace(req.ChecksumURL)
	if csURL == "" {
		csURL = req.DownloadURL + ".sha256"
	}
	parsed, err := url.Parse(csURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", ErrInvalidURL
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, csURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := u.httpClient().Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("fetch checksum sidecar: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("checksum sidecar returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	return ParseSHA256Sidecar(string(body))
}

func (u *Upgrader) downloadAndVerify(ctx context.Context, downloadURL, expectedSHA string, destPath string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(downloadURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", ErrInvalidURL
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := u.httpClient().Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("download agent binary: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download agent binary: HTTP %d", resp.StatusCode)
	}

	tmp, err := os.CreateTemp(filepath.Dir(destPath), ".opshub-agent-new-*")
	if err != nil {
		return "", fmt.Errorf("create staging file: %w", err)
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(resp.Body, MaxBinaryBytes+1))
	if err != nil {
		return "", fmt.Errorf("stream agent binary: %w", err)
	}
	if n == 0 {
		return "", fmt.Errorf("downloaded agent binary is empty")
	}
	if n > MaxBinaryBytes {
		return "", fmt.Errorf("downloaded agent binary exceeds %d byte limit", MaxBinaryBytes)
	}
	if err := tmp.Chmod(0o755); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actualSHA, expectedSHA) {
		return actualSHA, fmt.Errorf("%w: expected %s got %s", ErrChecksumMismatch, expectedSHA, actualSHA)
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		return actualSHA, err
	}
	success = true
	return actualSHA, nil
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".opshub-backup-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := io.Copy(tmp, in); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	ok = true
	return nil
}

// Upgrade downloads, SHA-256 verifies, backs up the current binary to .prev,
// atomically swaps in the new binary, restarts the service, and monitors health
// for WatchdogTimeout (default 30s). If restart fails or health check does not
// pass before the watchdog expires, it automatically restores .prev and restarts
// the previous healthy binary.
func (u *Upgrader) Upgrade(ctx context.Context, req Request) (*Result, error) {
	start := time.Now()
	if strings.TrimSpace(u.BinaryPath) == "" {
		return &Result{Status: "aborted", FailureReason: "binary path required"}, errors.New("binary path required")
	}
	u.ServiceName = u.serviceName(req)

	expectedSHA, err := u.resolveExpectedSHA256(ctx, req)
	if err != nil {
		return &Result{
			Status:        "aborted",
			FailureReason: err.Error(),
			ElapsedMs:     time.Since(start).Milliseconds(),
		}, err
	}

	stagedPath := u.BinaryPath + ".staged"
	_ = os.Remove(stagedPath)
	actualSHA, err := u.downloadAndVerify(ctx, req.DownloadURL, expectedSHA, stagedPath)
	if err != nil {
		_ = os.Remove(stagedPath)
		return &Result{
			Status:           "aborted",
			DownloadedSHA256: actualSHA,
			FailureReason:    err.Error(),
			ElapsedMs:        time.Since(start).Milliseconds(),
		}, err
	}

	backupPath := u.backupPath()
	// Back up the existing live binary before swapping.
	if err := copyFileAtomic(u.BinaryPath, backupPath, 0o755); err != nil {
		_ = os.Remove(stagedPath)
		return &Result{
			Status:           "aborted",
			DownloadedSHA256: actualSHA,
			FailureReason:    fmt.Sprintf("backup current binary: %v", err),
			ElapsedMs:        time.Since(start).Milliseconds(),
		}, fmt.Errorf("backup current binary: %w", err)
	}

	// Atomically swap new binary into place.
	if err := os.Rename(stagedPath, u.BinaryPath); err != nil {
		_ = os.Remove(stagedPath)
		return &Result{
			Status:           "aborted",
			DownloadedSHA256: actualSHA,
			BackupPath:       backupPath,
			FailureReason:    fmt.Sprintf("atomic binary swap: %v", err),
			ElapsedMs:        time.Since(start).Milliseconds(),
		}, fmt.Errorf("atomic binary swap: %w", err)
	}

	restartFn := u.RestartService
	if restartFn == nil {
		restartFn = u.defaultRestartService
	}
	healthFn := u.CheckHealth
	if healthFn == nil {
		healthFn = u.defaultCheckHealth
	}

	// Restart service and run health watchdog.
	restartErr := restartFn(ctx)
	var healthErr error
	if restartErr == nil {
		healthErr = u.waitForHealthy(ctx, healthFn)
	} else {
		healthErr = restartErr
	}

	if healthErr == nil {
		return &Result{
			Status:           "upgraded",
			DownloadedSHA256: actualSHA,
			BackupPath:       backupPath,
			RolledBack:       false,
			ElapsedMs:        time.Since(start).Milliseconds(),
		}, nil
	}

	// HARD QA RED LINE: Watchdog failed or binary crashed -> automatically restore .prev and restart!
	rbErr := u.rollback(context.Background(), backupPath, restartFn)
	res := &Result{
		Status:           "rolled_back",
		DownloadedSHA256: actualSHA,
		BackupPath:       backupPath,
		RolledBack:       rbErr == nil,
		FailureReason:    healthErr.Error(),
		ElapsedMs:        time.Since(start).Milliseconds(),
	}
	if rbErr != nil {
		res.RollbackError = rbErr.Error()
		return res, fmt.Errorf("%w: %v (rollback error: %v)", ErrWatchdogFailed, healthErr, rbErr)
	}
	return res, fmt.Errorf("%w: %v", ErrWatchdogFailed, healthErr)
}

func (u *Upgrader) waitForHealthy(ctx context.Context, check func(context.Context) error) error {
	deadline := time.Now().Add(u.watchdogTimeout())
	interval := u.healthInterval()
	var lastErr error
	for {
		checkCtx, cancel := context.WithTimeout(ctx, min(interval*2, 5*time.Second))
		err := check(checkCtx)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			break
		}
		sleep := min(interval, time.Until(deadline))
		if sleep <= 0 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(sleep):
		}
	}
	if lastErr == nil {
		lastErr = errors.New("health check deadline exceeded")
	}
	return fmt.Errorf("watchdog timed out after %s: %w", u.watchdogTimeout(), lastErr)
}

func (u *Upgrader) rollback(ctx context.Context, backupPath string, restart func(context.Context) error) error {
	if err := copyFileAtomic(backupPath, u.BinaryPath, 0o755); err != nil {
		return fmt.Errorf("restore %s -> %s: %w", backupPath, u.BinaryPath, err)
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := restart(rctx); err != nil {
		return fmt.Errorf("restart restored binary: %w", err)
	}
	return nil
}
