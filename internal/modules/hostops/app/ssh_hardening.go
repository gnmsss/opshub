package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"opshub/internal/modules/hostops/domain"
)

const (
	sshdConfigPath = "/etc/ssh/sshd_config"
)

func (s *Service) resolveAuthorizedKeysPath(ctx context.Context, serverID string) string {
	// Resolve current agent/SSH user's home directory; fallback to /root/.ssh/authorized_keys.
	out, err := s.exec.Exec(ctx, serverID, []string{"sh", "-c", `printf '%s' "${HOME:-/root}/.ssh/authorized_keys"`}, nil, 10)
	if err == nil && out.ExitCode == 0 {
		if p := strings.TrimSpace(string(out.Stdout)); strings.HasPrefix(p, "/") {
			return p
		}
	}
	return "/root/.ssh/authorized_keys"
}

func (s *Service) readAuthorizedKeys(ctx context.Context, serverID string) (string, []domain.SSHAuthorizedKey, error) {
	path := s.resolveAuthorizedKeysPath(ctx, serverID)
	raw, err := s.exec.ReadFile(ctx, serverID, path, 1<<20)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return path, []domain.SSHAuthorizedKey{}, nil
		}
		// Fallback to cat if ReadFile returned a non-NotFound error on non-existent file.
		if out, eerr := s.exec.Exec(ctx, serverID, []string{"cat", path}, nil, 10); eerr == nil && out.ExitCode == 0 {
			return path, domain.ParseAuthorizedKeys(string(out.Stdout)), nil
		}
		return path, []domain.SSHAuthorizedKey{}, nil
	}
	return path, domain.ParseAuthorizedKeys(string(raw)), nil
}

func (s *Service) readRecentSSHLogs(ctx context.Context, serverID string, limit int) []domain.SSHLoginEvent {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	// Prefer journalctl; fall back to /var/log/auth.log and /var/log/secure.
	out, err := s.exec.Exec(ctx, serverID, []string{
		"sh", "-c",
		fmt.Sprintf(`if command -v journalctl >/dev/null 2>&1; then journalctl -u sshd -u ssh -n %d --no-pager -o short-iso 2>/dev/null; elif [ -r /var/log/auth.log ]; then tail -n %d /var/log/auth.log; elif [ -r /var/log/secure ]; then tail -n %d /var/log/secure; fi`, limit*3, limit*4, limit*4),
	}, nil, 15)
	if err != nil || out.ExitCode != 0 {
		return []domain.SSHLoginEvent{}
	}
	return domain.ParseSSHLoginLogs(string(out.Stdout), limit)
}

// GetSSHHardening inspects /etc/ssh/sshd_config, authorized_keys, and recent SSH login logs.
func (s *Service) GetSSHHardening(ctx context.Context, serverID string) (*domain.SSHHardeningState, error) {
	rawConf, err := s.exec.ReadFile(ctx, serverID, sshdConfigPath, 1<<20)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, err
	}
	cfg := domain.ParseSSHDConfig(string(rawConf))
	_, keys, _ := s.readAuthorizedKeys(ctx, serverID)
	logins := s.readRecentSSHLogs(ctx, serverID, 50)
	return &domain.SSHHardeningState{
		ServerID:       serverID,
		Config:         cfg,
		AuthorizedKeys: keys,
		RecentLogins:   logins,
	}, nil
}

// UpdateSSHHardening validates anti-lockout constraints, stages the new sshd_config,
// runs `sshd -t -f <staged>`, and only then atomically replaces /etc/ssh/sshd_config
// and reloads sshd.
func (s *Service) UpdateSSHHardening(ctx context.Context, actor domain.Actor, serverID string, req domain.SSHHardeningUpdateRequest) (*domain.SSHHardeningUpdateResult, error) {
	rawConf, err := s.exec.ReadFile(ctx, serverID, sshdConfigPath, 1<<20)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, err
	}
	currentCfg := domain.ParseSSHDConfig(string(rawConf))
	nextCfg, err := domain.ValidateSSHHardeningUpdate(currentCfg, req)
	if err != nil {
		return nil, err
	}

	// HARD QA RED LINE 1: Reject disabling password_authentication unless at least 1 valid
	// SSH public key is present in authorized_keys (preventing admin lockout).
	if !nextCfg.PasswordAuthentication {
		_, keys, _ := s.readAuthorizedKeys(ctx, serverID)
		if len(keys) == 0 {
			return nil, &domain.ValidationError{
				Message: "cannot disable password authentication without at least one valid SSH public key in authorized_keys",
				Details: map[string]any{
					"reason":               "no_authorized_keys",
					"authorized_key_count": 0,
				},
			}
		}
	}

	rendered := domain.RenderSSHDConfig(string(rawConf), nextCfg, req.ExtraDirectives)
	stagedPath := "/tmp/opshub-sshd-config-" + randomID("") + ".conf"

	// Stage candidate config to a temporary file (never touching live /etc/ssh/sshd_config yet).
	stageOut, err := s.exec.Exec(ctx, serverID, []string{
		"sh", "-c",
		`umask 077 && cat > "$1"`,
		"--", stagedPath,
	}, []byte(rendered), 15)
	if err != nil {
		return nil, err
	}
	if stageOut.ExitCode != 0 {
		return nil, fmt.Errorf("%w: failed to stage sshd_config: %s", domain.ErrPreconditionFailed, strings.TrimSpace(string(stageOut.Stderr)))
	}

	// HARD QA RED LINE 2: Always run `sshd -t -f <staged>` BEFORE touching /etc/ssh/sshd_config!
	testOut, testErr := s.exec.Exec(ctx, serverID, []string{"sshd", "-t", "-f", stagedPath}, nil, 15)
	if testErr != nil || testOut.ExitCode != 0 {
		// Clean up staged file and abort without modifying live /etc/ssh/sshd_config.
		_, _ = s.exec.Exec(ctx, serverID, []string{"rm", "-f", stagedPath}, nil, 10)
		errMsg := ""
		if testOut != nil {
			errMsg = strings.TrimSpace(string(testOut.Stderr))
			if errMsg == "" {
				errMsg = strings.TrimSpace(string(testOut.Stdout))
			}
		}
		if errMsg == "" && testErr != nil {
			errMsg = testErr.Error()
		}
		return nil, &domain.ValidationError{
			Message: "sshd syntax validation failed; live /etc/ssh/sshd_config was left untouched",
			Details: map[string]any{
				"reason":        "sshd_syntax_invalid",
				"sshd_t_output": errMsg,
			},
		}
	}

	// Atomically back up and swap staged file into /etc/ssh/sshd_config, then reload sshd.
	applyScript := `set -e
if [ -f /etc/ssh/sshd_config ]; then
  cp -p /etc/ssh/sshd_config /etc/ssh/sshd_config.opshub.bak
fi
chmod 0600 "$1"
mv -f "$1" /etc/ssh/sshd_config
if command -v systemctl >/dev/null 2>&1; then
  systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true
elif command -v service >/dev/null 2>&1; then
  service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || true
fi`
	applyOut, err := s.exec.Exec(ctx, serverID, []string{"sh", "-c", applyScript, "--", stagedPath}, nil, 20)
	if err != nil {
		_, _ = s.exec.Exec(ctx, serverID, []string{"rm", "-f", stagedPath}, nil, 10)
		return nil, err
	}
	if applyOut.ExitCode != 0 {
		_, _ = s.exec.Exec(ctx, serverID, []string{"rm", "-f", stagedPath}, nil, 10)
		return nil, fmt.Errorf("%w: failed to apply sshd_config: %s", domain.ErrPreconditionFailed, strings.TrimSpace(string(applyOut.Stderr)))
	}

	res := &domain.SSHHardeningUpdateResult{
		Config:       nextCfg,
		Validated:    true,
		Reloaded:     true,
		PortChanged:  nextCfg.Port != currentCfg.Port,
		PreviousPort: currentCfg.Port,
	}
	if res.PortChanged {
		res.FirewallWarning = fmt.Sprintf("SSH port changed from %d to %d; ensure port %d is allowed in the host firewall before disconnecting", currentCfg.Port, nextCfg.Port, nextCfg.Port)
	}

	s.recordAudit(ctx, actor, "hostops", "PUT /api/servers/{id}/ssh-hardening", serverID, 200, map[string]any{
		"port":                    nextCfg.Port,
		"permit_root_login":       nextCfg.PermitRootLogin,
		"password_authentication": nextCfg.PasswordAuthentication,
		"pubkey_authentication":   nextCfg.PubkeyAuthentication,
		"max_auth_tries":          nextCfg.MaxAuthTries,
		"port_changed":            res.PortChanged,
	})
	return res, nil
}

// AddSSHAuthorizedKey validates and appends an SSH public key to authorized_keys.
func (s *Service) AddSSHAuthorizedKey(ctx context.Context, actor domain.Actor, serverID, rawKey string) (*domain.SSHAuthorizedKey, []domain.SSHAuthorizedKey, error) {
	parsed, err := domain.ParseAuthorizedKeyLine(rawKey)
	if err != nil {
		return nil, nil, err
	}
	path, keys, _ := s.readAuthorizedKeys(ctx, serverID)
	for _, existing := range keys {
		if existing.Fingerprint == parsed.Fingerprint {
			return &existing, keys, nil
		}
	}
	keys = append(keys, *parsed)
	if err := s.writeAuthorizedKeys(ctx, serverID, path, keys); err != nil {
		return nil, nil, err
	}
	s.recordAudit(ctx, actor, "hostops", "POST /api/servers/{id}/ssh-hardening/keys", serverID, 200, map[string]any{
		"key_id":      parsed.ID,
		"key_type":    parsed.KeyType,
		"fingerprint": parsed.Fingerprint,
		"comment":     parsed.Comment,
	})
	return parsed, keys, nil
}

// RemoveSSHAuthorizedKey removes a key by ID or fingerprint, blocking removal of the
// last remaining key whenever password_authentication is disabled.
func (s *Service) RemoveSSHAuthorizedKey(ctx context.Context, actor domain.Actor, serverID, keyRef string) ([]domain.SSHAuthorizedKey, error) {
	keyRef = strings.TrimSpace(keyRef)
	if keyRef == "" {
		return nil, &domain.ValidationError{Message: "key id or fingerprint is required"}
	}
	path, keys, _ := s.readAuthorizedKeys(ctx, serverID)
	remaining := make([]domain.SSHAuthorizedKey, 0, len(keys))
	found := false
	for _, k := range keys {
		if k.ID == keyRef || k.Fingerprint == keyRef {
			found = true
			continue
		}
		remaining = append(remaining, k)
	}
	if !found {
		return nil, domain.ErrNotFound
	}

	// Block removing the last key if password_authentication is currently disabled!
	if len(remaining) == 0 {
		rawConf, err := s.exec.ReadFile(ctx, serverID, sshdConfigPath, 1<<20)
		if err == nil {
			cfg := domain.ParseSSHDConfig(string(rawConf))
			if !cfg.PasswordAuthentication {
				return nil, &domain.ValidationError{
					Message: "cannot remove the last SSH public key while password authentication is disabled",
					Details: map[string]any{
						"reason":                  "last_key_lockout_protection",
						"password_authentication": false,
					},
				}
			}
		}
	}

	if err := s.writeAuthorizedKeys(ctx, serverID, path, remaining); err != nil {
		return nil, err
	}
	s.recordAudit(ctx, actor, "hostops", "DELETE /api/servers/{id}/ssh-hardening/keys", serverID, 200, map[string]any{
		"removed_key": keyRef,
		"remaining":   len(remaining),
	})
	return remaining, nil
}

func (s *Service) writeAuthorizedKeys(ctx context.Context, serverID, path string, keys []domain.SSHAuthorizedKey) error {
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k.Raw)
		b.WriteByte('\n')
	}
	script := `set -e
dir=$(dirname "$1")
mkdir -p "$dir"
chmod 0700 "$dir"
tmp="${1}.opshub.tmp.$$"
umask 077
cat > "$tmp"
chmod 0600 "$tmp"
mv -f "$tmp" "$1"`
	out, err := s.exec.Exec(ctx, serverID, []string{"sh", "-c", script, "--", path}, []byte(b.String()), 15)
	if err != nil {
		return err
	}
	if out.ExitCode != 0 {
		return fmt.Errorf("%w: failed to write authorized_keys: %s", domain.ErrPreconditionFailed, strings.TrimSpace(string(out.Stderr)))
	}
	return nil
}
