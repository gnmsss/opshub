package app

import (
	"context"
	"fmt"
	"strings"

	"opshub/internal/modules/hostops/domain"
)

// detectPackageManager probes the host for apt, dnf, yum, or apk.
func (s *Service) detectPackageManager(ctx context.Context, serverID string) (string, error) {
	out, err := s.exec.Exec(ctx, serverID, []string{
		"sh", "-c",
		`for m in apt-get dnf yum apk; do if command -v "$m" >/dev/null 2>&1; then echo "$m"; exit 0; fi; done; exit 1`,
	}, nil, 15)
	if err != nil {
		return "", err
	}
	if out.ExitCode != 0 {
		return "", fmt.Errorf("%w: no supported package manager (apt/dnf/yum/apk) detected", domain.ErrPreconditionFailed)
	}
	mgr := strings.TrimSpace(string(out.Stdout))
	if mgr == "apt-get" {
		return "apt", nil
	}
	switch mgr {
	case "apt", "dnf", "yum", "apk":
		return mgr, nil
	default:
		return "", fmt.Errorf("%w: unsupported package manager %q", domain.ErrPreconditionFailed, mgr)
	}
}

// ListPackageUpdates scans the target host for upgradable packages and security patches.
func (s *Service) ListPackageUpdates(ctx context.Context, serverID string) (*domain.PackageUpdatesResult, error) {
	mgr, err := s.detectPackageManager(ctx, serverID)
	if err != nil {
		return nil, err
	}

	var updates []domain.PackageUpdate
	switch mgr {
	case "apt":
		out, err := s.exec.Exec(ctx, serverID, []string{"apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade"}, nil, 60)
		if err != nil {
			return nil, err
		}
		updates = domain.ParseAptListUpgradable(string(out.Stdout))
		if len(updates) == 0 {
			if out2, err2 := s.exec.Exec(ctx, serverID, []string{"apt", "list", "--upgradable"}, nil, 60); err2 == nil {
				updates = domain.ParseAptListUpgradable(string(out2.Stdout))
			}
		}
	case "dnf", "yum":
		// dnf/yum check-update exits with 100 when updates are available and 0 when none.
		out, err := s.exec.Exec(ctx, serverID, []string{mgr, "check-update", "-q"}, nil, 90)
		if err != nil {
			return nil, err
		}
		if out.ExitCode != 0 && out.ExitCode != 100 {
			return nil, fmt.Errorf("%w: %s check-update failed: %s", domain.ErrPreconditionFailed, mgr, strings.TrimSpace(string(out.Stderr)))
		}
		secOut := ""
		if so, serr := s.exec.Exec(ctx, serverID, []string{mgr, "updateinfo", "list", "updates", "security", "-q"}, nil, 60); serr == nil && so.ExitCode == 0 {
			secOut = string(so.Stdout)
		}
		updates = domain.ParseDnfCheckUpdate(string(out.Stdout), secOut)
	case "apk":
		out, err := s.exec.Exec(ctx, serverID, []string{"apk", "version", "-l", "<"}, nil, 60)
		if err != nil {
			return nil, err
		}
		updates = domain.ParseApkUpgradable(string(out.Stdout))
	}

	secCount := 0
	for _, u := range updates {
		if u.IsSecurity {
			secCount++
		}
	}
	return &domain.PackageUpdatesResult{
		ServerID:      serverID,
		Manager:       mgr,
		Updates:       updates,
		TotalCount:    len(updates),
		SecurityCount: secCount,
	}, nil
}

// UpgradePackages upgrades validated packages (or security-only batch) and streams progress via emit.
func (s *Service) UpgradePackages(ctx context.Context, actor domain.Actor, serverID string, req domain.PackageUpgradeRequest, emit func(domain.PackageUpgradeEvent)) (int32, error) {
	if emit == nil {
		emit = func(domain.PackageUpgradeEvent) {}
	}
	pkgs, err := domain.ValidatePackageList(req.Packages)
	if err != nil {
		return 1, err
	}
	if len(pkgs) == 0 && !req.SecurityOnly {
		return 1, &domain.ValidationError{Message: "must specify at least one package or set security_only=true"}
	}

	mgr, err := s.detectPackageManager(ctx, serverID)
	if err != nil {
		return 1, err
	}

	var argv []string
	switch mgr {
	case "apt":
		if req.SecurityOnly && len(pkgs) == 0 {
			listed, lerr := s.ListPackageUpdates(ctx, serverID)
			if lerr != nil {
				return 1, lerr
			}
			for _, u := range listed.Updates {
				if u.IsSecurity {
					pkgs = append(pkgs, u.Name)
				}
			}
			if len(pkgs) == 0 {
				emit(domain.PackageUpgradeEvent{Type: "start", Manager: mgr, Packages: []string{}})
				emit(domain.PackageUpgradeEvent{Type: "output", Stream: "stdout", Data: "No security updates available.\n"})
				emit(domain.PackageUpgradeEvent{Type: "done", Manager: mgr, Packages: []string{}, ExitCode: 0})
				s.recordAudit(ctx, actor, "hostops", "POST /api/servers/{id}/packages/upgrade", serverID, 200, map[string]any{
					"manager": mgr, "security_only": true, "packages": []string{}, "exit_code": 0,
				})
				return 0, nil
			}
		}
		argv = []string{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--only-upgrade"}
		if req.DryRun {
			argv = append(argv, "-s")
		}
		argv = append(argv, "--")
		argv = append(argv, pkgs...)
	case "dnf", "yum":
		if req.SecurityOnly && len(pkgs) == 0 {
			argv = []string{mgr, "upgrade", "--security", "-y"}
		} else {
			argv = []string{mgr, "upgrade", "-y", "--"}
			argv = append(argv, pkgs...)
		}
		if req.DryRun {
			argv = append(argv, "--assumeno")
		}
	case "apk":
		if req.SecurityOnly && len(pkgs) == 0 {
			argv = []string{"apk", "upgrade"}
		} else {
			argv = []string{"apk", "upgrade", "--"}
			argv = append(argv, pkgs...)
		}
		if req.DryRun {
			argv = append(argv, "--simulate")
		}
	}

	emit(domain.PackageUpgradeEvent{Type: "start", Manager: mgr, Packages: pkgs})
	out, execErr := s.exec.Exec(ctx, serverID, argv, nil, 600)
	if execErr != nil {
		emit(domain.PackageUpgradeEvent{Type: "error", Manager: mgr, Error: execErr.Error()})
		s.recordAudit(ctx, actor, "hostops", "POST /api/servers/{id}/packages/upgrade", serverID, 500, map[string]any{
			"manager": mgr, "security_only": req.SecurityOnly, "packages": pkgs, "error": execErr.Error(),
		})
		return 1, execErr
	}
	if len(out.Stdout) > 0 {
		for _, line := range strings.SplitAfter(string(out.Stdout), "\n") {
			if line != "" {
				emit(domain.PackageUpgradeEvent{Type: "output", Stream: "stdout", Data: line})
			}
		}
	}
	if len(out.Stderr) > 0 {
		for _, line := range strings.SplitAfter(string(out.Stderr), "\n") {
			if line != "" {
				emit(domain.PackageUpgradeEvent{Type: "output", Stream: "stderr", Data: line})
			}
		}
	}
	emit(domain.PackageUpgradeEvent{Type: "done", Manager: mgr, Packages: pkgs, ExitCode: out.ExitCode})

	status := 200
	if out.ExitCode != 0 {
		status = 500
	}
	s.recordAudit(ctx, actor, "hostops", "POST /api/servers/{id}/packages/upgrade", serverID, status, map[string]any{
		"manager": mgr, "security_only": req.SecurityOnly, "packages": pkgs, "exit_code": out.ExitCode, "dry_run": req.DryRun,
	})
	return out.ExitCode, nil
}
