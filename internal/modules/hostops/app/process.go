package app

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"opshub/internal/modules/hostops/domain"
)

// ListProcesses returns running processes on serverID, optionally including listening ports.
func (s *Service) ListProcesses(ctx context.Context, serverID string, includePorts bool) (*domain.ProcessListResult, error) {
	res, err := s.exec.Exec(ctx, serverID, []string{
		"ps", "-eo", "pid,ppid,user,%cpu,%mem,rss,stat,args", "--no-headers",
	}, nil, 20)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		// Fallback for non-GNU ps (e.g. BusyBox / BSD).
		res, err = s.exec.Exec(ctx, serverID, []string{
			"ps", "-eo", "pid,ppid,user,pcpu,pmem,rss,stat,command",
		}, nil, 20)
		if err != nil {
			return nil, err
		}
	}
	out := &domain.ProcessListResult{
		Processes: domain.ParsePSOutput(string(res.Stdout)),
	}
	if includePorts {
		ports, perr := s.ListPorts(ctx, serverID)
		if perr == nil {
			out.Ports = ports
		}
	}
	return out, nil
}

// ListPorts lists listening TCP/UDP ports and their owning processes via `ss` (with `netstat` fallback).
func (s *Service) ListPorts(ctx context.Context, serverID string) ([]domain.ListeningPort, error) {
	res, err := s.exec.Exec(ctx, serverID, []string{"ss", "-tulnpH"}, nil, 20)
	if err == nil && res.ExitCode == 0 {
		return domain.ParseSSOutput(string(res.Stdout)), nil
	}
	nres, nerr := s.exec.Exec(ctx, serverID, []string{"netstat", "-tulnp"}, nil, 20)
	if nerr != nil {
		if err != nil {
			return nil, err
		}
		return nil, nerr
	}
	if nres.ExitCode != 0 {
		return nil, fmt.Errorf("%w: failed to list listening ports: %s", domain.ErrPreconditionFailed, strings.TrimSpace(string(nres.Stderr)))
	}
	return domain.ParseNetstatOutput(string(nres.Stdout)), nil
}

// KillProcess sends a validated signal to pid on serverID, strictly protecting PID 1 and opshub-agent.
func (s *Service) KillProcess(ctx context.Context, actor domain.Actor, serverID string, pid int, signal string) error {
	if err := domain.ValidateKillTarget(pid, ""); err != nil {
		return err
	}
	sig, err := domain.ValidateKillSignal(signal)
	if err != nil {
		return err
	}

	// Inspect target process command line before killing to protect opshub-agent itself.
	pidStr := strconv.Itoa(pid)
	if psRes, psErr := s.exec.Exec(ctx, serverID, []string{"ps", "-p", pidStr, "-o", "comm=,args="}, nil, 10); psErr == nil {
		if psRes.ExitCode != 0 && strings.TrimSpace(string(psRes.Stdout)) == "" {
			return fmt.Errorf("%w: process %d not found", domain.ErrNotFound, pid)
		}
		if err := domain.ValidateKillTarget(pid, string(psRes.Stdout)); err != nil {
			return err
		}
	}

	payloadHash := domain.ComputeActionHash("hostops.process.kill", map[string]any{
		"server_id": serverID,
		"pid":       pid,
		"signal":    sig,
	})
	if err := s.evaluateChangeGate(ctx, actor, "hostops.process.kill", "process", serverID+"/"+pidStr,
		fmt.Sprintf("send SIG%s to pid %d on %s", sig, pid, serverID), payloadHash, map[string]any{
			"server_id": serverID,
			"pid":       pid,
			"signal":    sig,
		}); err != nil {
		return err
	}

	res, err := s.exec.Exec(ctx, serverID, []string{"kill", "-s", sig, "--", pidStr}, nil, 15)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if strings.Contains(strings.ToLower(msg), "no such process") {
			return fmt.Errorf("%w: process %d not found", domain.ErrNotFound, pid)
		}
		if strings.Contains(strings.ToLower(msg), "operation not permitted") {
			return fmt.Errorf("%w: %s", domain.ErrForbidden, msg)
		}
		return fmt.Errorf("%w: kill pid %d failed: %s", domain.ErrPreconditionFailed, pid, msg)
	}
	return nil
}
