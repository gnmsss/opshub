package app

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"opshub/internal/modules/hostops/domain"
)

// ListServices lists systemd services on serverID, merging `list-units` and
// `list-unit-files` and filtering by optional status and search query.
func (s *Service) ListServices(ctx context.Context, serverID, statusFilter, query string) (*domain.ServiceListResult, error) {
	sf := strings.ToLower(strings.TrimSpace(statusFilter))
	if sf != "" && sf != "running" && sf != "active" && sf != "stopped" && sf != "inactive" && sf != "failed" {
		return nil, &domain.ValidationError{
			Message: fmt.Sprintf("invalid status filter %q (allowed: running, stopped, failed)", statusFilter),
		}
	}

	unitsOut, err := s.exec.Exec(ctx, serverID, []string{
		"systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain",
	}, nil, 30)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return &domain.ServiceListResult{SystemdAvailable: false, Units: []domain.SystemdUnit{}}, nil
		}
		return nil, err
	}
	if unitsOut.ExitCode != 0 && strings.Contains(strings.ToLower(string(unitsOut.Stderr)), "system has not been booted with systemd") {
		return &domain.ServiceListResult{SystemdAvailable: false, Units: []domain.SystemdUnit{}}, nil
	}

	unitFilesMap := map[string]string{}
	if filesOut, ferr := s.exec.Exec(ctx, serverID, []string{
		"systemctl", "list-unit-files", "--type=service", "--no-pager", "--no-legend",
	}, nil, 30); ferr == nil && filesOut.ExitCode == 0 {
		unitFilesMap = domain.ParseSystemctlListUnitFiles(string(filesOut.Stdout))
	}

	unitsMap := domain.ParseSystemctlListUnits(string(unitsOut.Stdout))
	merged := domain.MergeAndFilterSystemdUnits(unitsMap, unitFilesMap, sf, query)
	return &domain.ServiceListResult{
		SystemdAvailable: true,
		Units:            merged,
	}, nil
}

// ControlService executes a validated systemd unit lifecycle action.
// Strictly enforces CTO unit regex, protected unit guards, and `--` separator.
func (s *Service) ControlService(ctx context.Context, actor domain.Actor, serverID, unit, action string) (*domain.SystemdUnit, error) {
	if err := domain.ValidateUnitName(unit); err != nil {
		return nil, err
	}
	if err := domain.ValidateUnitAction(action); err != nil {
		return nil, err
	}
	if err := domain.CheckProtectedUnitAction(unit, action); err != nil {
		return nil, err
	}

	payloadHash := domain.ComputeActionHash("hostops.systemd.control", map[string]string{
		"server_id": serverID,
		"unit":      unit,
		"action":    action,
	})
	if err := s.evaluateChangeGate(ctx, actor, "hostops.systemd."+action, "systemd_unit", serverID+"/"+unit,
		fmt.Sprintf("%s %s on %s", action, unit, serverID), payloadHash, map[string]any{
			"server_id": serverID,
			"unit":      unit,
			"action":    action,
		}); err != nil {
		return nil, err
	}

	// CTO security rule: ALWAYS pass `--` before the unit name.
	res, err := s.exec.Exec(ctx, serverID, []string{"systemctl", action, "--", unit}, nil, 60)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(res.Stdout))
		}
		if strings.Contains(strings.ToLower(msg), "not found") || strings.Contains(strings.ToLower(msg), "could not be found") {
			return nil, fmt.Errorf("%w: %s", domain.ErrNotFound, msg)
		}
		return nil, fmt.Errorf("%w: systemctl %s %s failed: %s", domain.ErrPreconditionFailed, action, unit, msg)
	}

	// Refresh post-action unit state.
	showOut, err := s.exec.Exec(ctx, serverID, []string{
		"systemctl", "show",
		"--property=Id,Description,LoadState,ActiveState,SubState,UnitFileState,MainPID,MemoryCurrent",
		"--", unit,
	}, nil, 15)
	if err != nil || showOut.ExitCode != 0 {
		return &domain.SystemdUnit{Name: unit}, nil
	}
	refreshed := domain.ParseSystemctlShow(unit, string(showOut.Stdout))
	return &refreshed, nil
}

// GetServiceLogs fetches bounded journalctl logs for unit.
// Strictly validates unit name, bounds line count & per-line bytes, and passes `--`.
func (s *Service) GetServiceLogs(ctx context.Context, serverID, unit string, lines int, since string) (*domain.ServiceLogsResult, error) {
	if err := domain.ValidateUnitName(unit); err != nil {
		return nil, err
	}
	cleanSince, err := domain.ValidateJournalSince(since)
	if err != nil {
		return nil, err
	}
	n := domain.NormalizeLogLines(lines)

	argv := []string{
		"journalctl",
		"--no-pager",
		"--output=short-iso",
		"-n", strconv.Itoa(n),
	}
	if cleanSince != "" {
		argv = append(argv, "--since="+cleanSince)
	}
	// CTO security rule: pass `--` before unit match argument so no flag injection is possible.
	argv = append(argv, "--", "_SYSTEMD_UNIT="+unit)

	res, err := s.exec.Exec(ctx, serverID, argv, nil, 30)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if msg == "" {
			msg = fmt.Sprintf("journalctl exited with status %d", res.ExitCode)
		}
		return nil, fmt.Errorf("%w: %s", domain.ErrPreconditionFailed, msg)
	}

	parsed := domain.ParseBoundedJournalLogs(unit, string(res.Stdout), n)
	return &parsed, nil
}
