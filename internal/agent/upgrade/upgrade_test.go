package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// mockProcessSupervisor runs the binary at binPath in the background as a real OS process,
// mimicking systemd restart + health probe behavior for integration testing.
type mockProcessSupervisor struct {
	mu      sync.Mutex
	binPath string
	cmd     *exec.Cmd
	done    chan struct{}
}

func (m *mockProcessSupervisor) restart(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()

	cmd := exec.Command("/bin/sh", m.binPath, "run")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	m.cmd = cmd
	m.done = done
	return nil
}

func (m *mockProcessSupervisor) stopLocked() {
	if m.cmd != nil && m.cmd.Process != nil {
		_ = syscall.Kill(-m.cmd.Process.Pid, syscall.SIGKILL)
		_ = m.cmd.Process.Kill()
		<-m.done
		m.cmd = nil
		m.done = nil
	}
}

func (m *mockProcessSupervisor) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}

func (m *mockProcessSupervisor) isAlive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cmd == nil || m.done == nil {
		return false
	}
	select {
	case <-m.done:
		return false
	default:
		return true
	}
}

func TestUpgrader_SHA256MismatchAbortsWithoutTouchingLiveBinary(t *testing.T) {
	dir := t.TempDir()
	liveBin := filepath.Join(dir, "opshub-agent")
	v1Script := []byte("#!/bin/sh\necho v1.0.0\n")
	if err := os.WriteFile(liveBin, v1Script, 0o755); err != nil {
		t.Fatal(err)
	}

	corruptedPayload := []byte("#!/bin/sh\necho corrupted\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/download/opshub-agent-linux-amd64":
			_, _ = w.Write(corruptedPayload)
		case "/download/opshub-agent-linux-amd64.sha256":
			// Return a SHA-256 that does NOT match corruptedPayload.
			fmt.Fprintf(w, "%s  opshub-agent-linux-amd64\n", strings.Repeat("a", 64))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u := NewUpgrader(liveBin)
	u.WatchdogTimeout = 200 * time.Millisecond
	u.HealthCheckInterval = 20 * time.Millisecond
	restarted := false
	u.RestartService = func(context.Context) error {
		restarted = true
		return nil
	}

	res, err := u.Upgrade(context.Background(), Request{
		DownloadURL: srv.URL + "/download/opshub-agent-linux-amd64",
	})
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got err=%v res=%+v", err, res)
	}
	if restarted {
		t.Fatal("service must NOT be restarted when checksum verification fails")
	}
	got, _ := os.ReadFile(liveBin)
	if string(got) != string(v1Script) {
		t.Fatalf("live binary was modified on checksum mismatch: got %q", string(got))
	}
}

func TestUpgrader_HealthyBinaryUpgradesCleanly(t *testing.T) {
	dir := t.TempDir()
	liveBin := filepath.Join(dir, "opshub-agent")
	readyFile := filepath.Join(dir, "healthy.marker")

	v1Script := []byte("#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo v1.0.0; exit 0; fi\nsleep 30\n")
	v2Script := []byte(fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo v2.0.0; exit 0; fi\necho v2 > %q\nsleep 30\n", readyFile))
	if err := os.WriteFile(liveBin, v1Script, 0o755); err != nil {
		t.Fatal(err)
	}

	v2SHA := sha256Hex(v2Script)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/download/opshub-agent-linux-amd64":
			_, _ = w.Write(v2Script)
		case "/download/opshub-agent-linux-amd64.sha256":
			fmt.Fprintf(w, "%s  opshub-agent-linux-amd64\n", v2SHA)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sup := &mockProcessSupervisor{binPath: liveBin}
	defer sup.stop()

	u := NewUpgrader(liveBin)
	u.WatchdogTimeout = 5 * time.Second
	u.HealthCheckInterval = 25 * time.Millisecond
	u.RestartService = sup.restart
	u.CheckHealth = func(context.Context) error {
		if !sup.isAlive() {
			return errors.New("process exited")
		}
		b, err := os.ReadFile(readyFile)
		if err != nil || strings.TrimSpace(string(b)) != "v2" {
			return errors.New("heartbeat not yet established")
		}
		return nil
	}

	res, err := u.Upgrade(context.Background(), Request{
		DownloadURL: srv.URL + "/download/opshub-agent-linux-amd64",
	})
	if err != nil {
		t.Fatalf("expected healthy upgrade to succeed, got err=%v res=%+v", err, res)
	}
	if res.Status != "upgraded" || res.RolledBack {
		t.Fatalf("unexpected result: %+v", res)
	}
	out, err := exec.Command("/bin/sh", liveBin, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != "v2.0.0" {
		t.Fatalf("expected v2.0.0 after upgrade, got %q err=%v", string(out), err)
	}
	// Verify backup .prev holds v1.
	prevOut, err := exec.Command("/bin/sh", liveBin+".prev", "version").Output()
	if err != nil || strings.TrimSpace(string(prevOut)) != "v1.0.0" {
		t.Fatalf("expected .prev backup to hold v1.0.0, got %q err=%v", string(prevOut), err)
	}
}

func TestUpgrader_CrashingBinaryAutoRollsBackToHealthyPrevious(t *testing.T) {
	dir := t.TempDir()
	liveBin := filepath.Join(dir, "opshub-agent")
	heartbeatFile := filepath.Join(dir, "heartbeat.version")

	// Healthy v1 writes "v1" to heartbeatFile and stays running.
	v1Script := []byte(fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo v1.0.0; exit 0; fi\necho v1 > %q\nsleep 30\n", heartbeatFile))
	// Bad v2 has a VALID SHA-256 but crashes immediately on startup (never writes heartbeat).
	badV2Script := []byte("#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo v2.0.0-bad; exit 0; fi\nexit 1\n")

	if err := os.WriteFile(liveBin, v1Script, 0o755); err != nil {
		t.Fatal(err)
	}

	badV2SHA := sha256Hex(badV2Script)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/download/opshub-agent-linux-amd64":
			_, _ = w.Write(badV2Script)
		case "/download/opshub-agent-linux-amd64.sha256":
			fmt.Fprintf(w, "%s  opshub-agent-linux-amd64\n", badV2SHA)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sup := &mockProcessSupervisor{binPath: liveBin}
	defer sup.stop()
	// Start healthy v1 initially.
	if err := sup.restart(context.Background()); err != nil {
		t.Fatalf("start v1: %v", err)
	}
	_ = os.Remove(heartbeatFile) // Clear so v2 must prove its own heartbeat.

	u := NewUpgrader(liveBin)
	u.WatchdogTimeout = 250 * time.Millisecond
	u.HealthCheckInterval = 25 * time.Millisecond
	u.RestartService = sup.restart
	u.CheckHealth = func(context.Context) error {
		if !sup.isAlive() {
			return errors.New("upgraded agent process crashed")
		}
		b, err := os.ReadFile(heartbeatFile)
		if err != nil || strings.TrimSpace(string(b)) != "v2" {
			return errors.New("waiting for upgraded agent heartbeat")
		}
		return nil
	}

	res, err := u.Upgrade(context.Background(), Request{
		DownloadURL: srv.URL + "/download/opshub-agent-linux-amd64",
	})
	if !errors.Is(err, ErrWatchdogFailed) {
		t.Fatalf("expected ErrWatchdogFailed, got err=%v res=%+v", err, res)
	}
	if !res.RolledBack || res.Status != "rolled_back" {
		t.Fatalf("expected automatic rollback, got res=%+v", res)
	}

	// Verify live binary is restored back to healthy v1!
	out, err := exec.Command("/bin/sh", liveBin, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != "v1.0.0" {
		t.Fatalf("expected rolled-back binary to be v1.0.0, got %q err=%v", string(out), err)
	}

	// Verify the restored healthy v1 process was restarted and emitted its heartbeat!
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b, rerr := os.ReadFile(heartbeatFile); rerr == nil && strings.TrimSpace(string(b)) == "v1" && sup.isAlive() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("restored v1 agent did not come back healthy after rollback (alive=%v)", sup.isAlive())
}
