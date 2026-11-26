package app

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"opshub/internal/modules/hostops/domain"
)

// GetFail2banStatus inspects whether fail2ban is installed/running, lists active jails,
// policy parameters (maxretry, bantime, findtime, ignoreip), and banned IPs.
func (s *Service) GetFail2banStatus(ctx context.Context, serverID string) (*domain.Fail2banStatus, error) {
	checkOut, err := s.exec.Exec(ctx, serverID, []string{"sh", "-c", "command -v fail2ban-client"}, nil, 10)
	if err != nil {
		return nil, err
	}
	if checkOut.ExitCode != 0 || strings.TrimSpace(string(checkOut.Stdout)) == "" {
		return &domain.Fail2banStatus{
			ServerID:  serverID,
			Installed: false,
			Running:   false,
			Jails:     []domain.Fail2banJail{},
		}, nil
	}

	statusOut, err := s.exec.Exec(ctx, serverID, []string{"fail2ban-client", "status"}, nil, 15)
	if err != nil {
		return nil, err
	}
	if statusOut.ExitCode != 0 {
		return &domain.Fail2banStatus{
			ServerID:  serverID,
			Installed: true,
			Running:   false,
			Jails:     []domain.Fail2banJail{},
		}, nil
	}

	jailNames := domain.ParseFail2banStatusJails(string(statusOut.Stdout))
	jails := make([]domain.Fail2banJail, 0, len(jailNames))
	for _, name := range jailNames {
		jOut, jerr := s.exec.Exec(ctx, serverID, []string{"fail2ban-client", "status", name}, nil, 10)
		if jerr != nil || jOut.ExitCode != 0 {
			continue
		}
		j := domain.ParseFail2banJailStatus(name, string(jOut.Stdout))
		if mr, err := s.fail2banGetInt(ctx, serverID, name, "maxretry"); err == nil {
			j.MaxRetry = mr
		}
		if bt, err := s.fail2banGetInt(ctx, serverID, name, "bantime"); err == nil {
			j.BanTime = bt
		}
		if ft, err := s.fail2banGetInt(ctx, serverID, name, "findtime"); err == nil {
			j.FindTime = ft
		}
		if ig, err := s.fail2banGetIgnoreIP(ctx, serverID, name); err == nil {
			j.IgnoreIPs = ig
		}
		jails = append(jails, j)
	}

	return &domain.Fail2banStatus{
		ServerID:  serverID,
		Installed: true,
		Running:   true,
		Jails:     jails,
	}, nil
}

func (s *Service) fail2banGetInt(ctx context.Context, serverID, jail, param string) (int, error) {
	out, err := s.exec.Exec(ctx, serverID, []string{"fail2ban-client", "get", jail, param}, nil, 10)
	if err != nil || out.ExitCode != 0 {
		return 0, fmt.Errorf("get %s failed", param)
	}
	return strconv.Atoi(strings.TrimSpace(string(out.Stdout)))
}

func (s *Service) fail2banGetIgnoreIP(ctx context.Context, serverID, jail string) ([]string, error) {
	out, err := s.exec.Exec(ctx, serverID, []string{"fail2ban-client", "get", jail, "ignoreip"}, nil, 10)
	if err != nil || out.ExitCode != 0 {
		return []string{}, fmt.Errorf("get ignoreip failed")
	}
	res := []string{}
	for _, line := range strings.Split(string(out.Stdout), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "|-"))
		line = strings.TrimSpace(strings.TrimPrefix(line, "`-"))
		if line == "" || strings.HasPrefix(strings.ToLower(line), "these ip") || strings.HasPrefix(strings.ToLower(line), "no ip") {
			continue
		}
		res = append(res, line)
	}
	return res, nil
}

// UpdateFail2banJail validates jail name and bounds, writes a local jail drop-in, and reloads fail2ban.
func (s *Service) UpdateFail2banJail(ctx context.Context, actor domain.Actor, serverID, rawJail string, req domain.Fail2banJailUpdateRequest) (*domain.Fail2banJail, error) {
	jail, err := domain.ValidateFail2banJailName(rawJail)
	if err != nil {
		return nil, err
	}
	cleanReq, err := domain.ValidateFail2banJailUpdate(req)
	if err != nil {
		return nil, err
	}

	confContent := domain.RenderFail2banJailLocal(jail, cleanReq)
	dropInPath := fmt.Sprintf("/etc/fail2ban/jail.d/opshub-%s.local", jail)
	writeScript := `set -e
mkdir -p /etc/fail2ban/jail.d
tmp="${1}.tmp.$$"
umask 022
cat > "$tmp"
mv -f "$tmp" "$1"`
	wOut, err := s.exec.Exec(ctx, serverID, []string{"sh", "-c", writeScript, "--", dropInPath}, []byte(confContent), 15)
	if err != nil {
		return nil, err
	}
	if wOut.ExitCode != 0 {
		return nil, fmt.Errorf("%w: failed to write fail2ban jail config: %s", domain.ErrPreconditionFailed, strings.TrimSpace(string(wOut.Stderr)))
	}

	rOut, err := s.exec.Exec(ctx, serverID, []string{"fail2ban-client", "reload", jail}, nil, 20)
	if err != nil {
		return nil, err
	}
	if rOut.ExitCode != 0 {
		// Fall back to global reload when a newly enabled jail isn't loaded yet.
		rOut2, err2 := s.exec.Exec(ctx, serverID, []string{"fail2ban-client", "reload"}, nil, 20)
		if err2 != nil {
			return nil, err2
		}
		if rOut2.ExitCode != 0 {
			return nil, fmt.Errorf("%w: fail2ban reload failed: %s", domain.ErrPreconditionFailed, strings.TrimSpace(string(rOut2.Stderr)))
		}
	}

	enabled := true
	if cleanReq.Enabled != nil {
		enabled = *cleanReq.Enabled
	}
	updated := &domain.Fail2banJail{
		Name:      jail,
		Enabled:   enabled,
		MaxRetry:  cleanReq.MaxRetry,
		BanTime:   cleanReq.BanTime,
		FindTime:  cleanReq.FindTime,
		IgnoreIPs: cleanReq.IgnoreIPs,
		BannedIPs: []string{},
	}
	s.recordAudit(ctx, actor, "hostops", "PUT /api/servers/{id}/fail2ban/jails/{jail}", serverID, 200, map[string]any{
		"jail": jail, "enabled": enabled, "maxretry": cleanReq.MaxRetry, "bantime": cleanReq.BanTime, "findtime": cleanReq.FindTime,
	})
	return updated, nil
}

// BanFail2banIP bans a validated IP address in the given validated jail.
func (s *Service) BanFail2banIP(ctx context.Context, actor domain.Actor, serverID, rawJail, rawIP string) error {
	jail, err := domain.ValidateFail2banJailName(rawJail)
	if err != nil {
		return err
	}
	ip, err := domain.ValidateFail2banIP(rawIP)
	if err != nil {
		return err
	}
	out, err := s.exec.Exec(ctx, serverID, []string{"fail2ban-client", "set", jail, "banip", ip}, nil, 15)
	if err != nil {
		return err
	}
	if out.ExitCode != 0 {
		return fmt.Errorf("%w: fail2ban banip failed: %s", domain.ErrPreconditionFailed, strings.TrimSpace(string(out.Stderr)))
	}
	s.recordAudit(ctx, actor, "hostops", "POST /api/servers/{id}/fail2ban/ban", serverID, 200, map[string]any{
		"jail": jail, "ip": ip,
	})
	return nil
}

// UnbanFail2banIP unbans a validated IP address in the given validated jail.
func (s *Service) UnbanFail2banIP(ctx context.Context, actor domain.Actor, serverID, rawJail, rawIP string) error {
	jail, err := domain.ValidateFail2banJailName(rawJail)
	if err != nil {
		return err
	}
	ip, err := domain.ValidateFail2banIP(rawIP)
	if err != nil {
		return err
	}
	out, err := s.exec.Exec(ctx, serverID, []string{"fail2ban-client", "set", jail, "unbanip", ip}, nil, 15)
	if err != nil {
		return err
	}
	if out.ExitCode != 0 {
		return fmt.Errorf("%w: fail2ban unbanip failed: %s", domain.ErrPreconditionFailed, strings.TrimSpace(string(out.Stderr)))
	}
	s.recordAudit(ctx, actor, "hostops", "POST /api/servers/{id}/fail2ban/unban", serverID, 200, map[string]any{
		"jail": jail, "ip": ip,
	})
	return nil
}
