package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// SSHConfig represents parsed security-relevant directives from /etc/ssh/sshd_config.
type SSHConfig struct {
	Port                   int    `json:"port"`
	PermitRootLogin        string `json:"permit_root_login"`
	PasswordAuthentication bool   `json:"password_authentication"`
	PubkeyAuthentication   bool   `json:"pubkey_authentication"`
	MaxAuthTries           int    `json:"max_auth_tries"`
}

// SSHAuthorizedKey represents a validated public key from authorized_keys.
type SSHAuthorizedKey struct {
	ID          string `json:"id"`
	KeyType     string `json:"key_type"`
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment"`
	Raw         string `json:"raw,omitempty"`
}

// SSHLoginEvent represents a parsed SSH authentication event from system logs.
type SSHLoginEvent struct {
	Timestamp string `json:"timestamp"`
	Status    string `json:"status"` // "success" | "failed"
	Method    string `json:"method"` // "publickey" | "password" | "unknown"
	User      string `json:"user"`
	IP        string `json:"ip"`
	Port      string `json:"port,omitempty"`
	Raw       string `json:"raw"`
}

// SSHHardeningState is returned by GET /api/servers/{id}/ssh-hardening.
type SSHHardeningState struct {
	ServerID       string             `json:"server_id"`
	Config         SSHConfig          `json:"config"`
	AuthorizedKeys []SSHAuthorizedKey `json:"authorized_keys"`
	RecentLogins   []SSHLoginEvent    `json:"recent_logins"`
}

// SSHHardeningUpdateRequest updates /etc/ssh/sshd_config safely.
type SSHHardeningUpdateRequest struct {
	Port                   *int    `json:"port,omitempty"`
	PermitRootLogin        *string `json:"permit_root_login,omitempty"`
	PasswordAuthentication *bool   `json:"password_authentication,omitempty"`
	PubkeyAuthentication   *bool   `json:"pubkey_authentication,omitempty"`
	MaxAuthTries           *int    `json:"max_auth_tries,omitempty"`
	ExtraDirectives        string  `json:"extra_directives,omitempty"`
}

// SSHHardeningUpdateResult reports the outcome of PUT /api/servers/{id}/ssh-hardening.
type SSHHardeningUpdateResult struct {
	Config          SSHConfig `json:"config"`
	Validated       bool      `json:"validated"`
	Reloaded        bool      `json:"reloaded"`
	PortChanged     bool      `json:"port_changed"`
	PreviousPort    int       `json:"previous_port,omitempty"`
	FirewallWarning string    `json:"firewall_warning,omitempty"`
}

var allowedPermitRootValues = map[string]bool{
	"yes":                  true,
	"no":                   true,
	"prohibit-password":    true,
	"without-password":     true,
	"forced-commands-only": true,
}

// ParseSSHDConfig parses security directives from sshd_config text using OpenSSH defaults.
func ParseSSHDConfig(content string) SSHConfig {
	cfg := SSHConfig{
		Port:                   22,
		PermitRootLogin:        "prohibit-password",
		PasswordAuthentication: true,
		PubkeyAuthentication:   true,
		MaxAuthTries:           6,
	}
	seen := map[string]bool{}
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Stop parsing global options at the first Match block.
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		if key == "match" {
			break
		}
		// OpenSSH first-match-wins semantics.
		if seen[key] {
			continue
		}
		val := strings.TrimSpace(fields[1])
		switch key {
		case "port":
			if p, err := strconv.Atoi(val); err == nil && p >= 1 && p <= 65535 {
				cfg.Port = p
				seen[key] = true
			}
		case "permitrootlogin":
			v := strings.ToLower(val)
			if allowedPermitRootValues[v] {
				cfg.PermitRootLogin = v
				seen[key] = true
			}
		case "passwordauthentication":
			cfg.PasswordAuthentication = strings.EqualFold(val, "yes")
			seen[key] = true
		case "pubkeyauthentication":
			cfg.PubkeyAuthentication = strings.EqualFold(val, "yes")
			seen[key] = true
		case "maxauthtries":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				cfg.MaxAuthTries = n
				seen[key] = true
			}
		}
	}
	return cfg
}

// ValidateSSHHardeningUpdate validates requested sshd_config changes and merges them with base.
func ValidateSSHHardeningUpdate(base SSHConfig, req SSHHardeningUpdateRequest) (SSHConfig, error) {
	next := base
	if req.Port != nil {
		if *req.Port < 1 || *req.Port > 65535 {
			return SSHConfig{}, &ValidationError{
				Message: fmt.Sprintf("SSH port must be between 1 and 65535 (got %d)", *req.Port),
				Details: map[string]any{"field": "port"},
			}
		}
		next.Port = *req.Port
	}
	if req.PermitRootLogin != nil {
		v := strings.ToLower(strings.TrimSpace(*req.PermitRootLogin))
		if !allowedPermitRootValues[v] {
			return SSHConfig{}, &ValidationError{
				Message: fmt.Sprintf("invalid permit_root_login value %q", *req.PermitRootLogin),
				Details: map[string]any{"field": "permit_root_login"},
			}
		}
		next.PermitRootLogin = v
	}
	if req.PasswordAuthentication != nil {
		next.PasswordAuthentication = *req.PasswordAuthentication
	}
	if req.PubkeyAuthentication != nil {
		next.PubkeyAuthentication = *req.PubkeyAuthentication
	}
	if req.MaxAuthTries != nil {
		if *req.MaxAuthTries < 1 || *req.MaxAuthTries > 20 {
			return SSHConfig{}, &ValidationError{
				Message: fmt.Sprintf("max_auth_tries must be between 1 and 20 (got %d)", *req.MaxAuthTries),
				Details: map[string]any{"field": "max_auth_tries"},
			}
		}
		next.MaxAuthTries = *req.MaxAuthTries
	}
	if strings.ContainsRune(req.ExtraDirectives, 0) {
		return SSHConfig{}, &ValidationError{
			Message: "extra_directives cannot contain NUL bytes",
			Details: map[string]any{"field": "extra_directives"},
		}
	}
	return next, nil
}

func sshBoolStr(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// RenderSSHDConfig applies cfg cleanly onto existing /etc/ssh/sshd_config text,
// updating existing directives in place (before any Match block) and appending missing ones.
func RenderSSHDConfig(existing string, cfg SSHConfig, extraDirectives string) string {
	desired := map[string]string{
		"port":                   fmt.Sprintf("Port %d", cfg.Port),
		"permitrootlogin":        fmt.Sprintf("PermitRootLogin %s", cfg.PermitRootLogin),
		"passwordauthentication": fmt.Sprintf("PasswordAuthentication %s", sshBoolStr(cfg.PasswordAuthentication)),
		"pubkeyauthentication":   fmt.Sprintf("PubkeyAuthentication %s", sshBoolStr(cfg.PubkeyAuthentication)),
		"maxauthtries":           fmt.Sprintf("MaxAuthTries %d", cfg.MaxAuthTries),
	}
	order := []string{"port", "permitrootlogin", "passwordauthentication", "pubkeyauthentication", "maxauthtries"}
	written := map[string]bool{}

	lines := strings.Split(strings.ReplaceAll(existing, "\r\n", "\n"), "\n")
	var beforeMatch []string
	var fromMatch []string
	inMatch := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inMatch && trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			fields := strings.Fields(trimmed)
			if len(fields) >= 1 {
				key := strings.ToLower(fields[0])
				if key == "match" {
					inMatch = true
					fromMatch = append(fromMatch, line)
					continue
				}
				if repl, managed := desired[key]; managed {
					if !written[key] {
						beforeMatch = append(beforeMatch, repl)
						written[key] = true
					}
					// Drop duplicate active occurrences of managed keys in global scope.
					continue
				}
			}
		}
		if inMatch {
			fromMatch = append(fromMatch, line)
		} else {
			beforeMatch = append(beforeMatch, line)
		}
	}

	// Trim trailing blank lines in beforeMatch before appending missing keys.
	for len(beforeMatch) > 0 && strings.TrimSpace(beforeMatch[len(beforeMatch)-1]) == "" {
		beforeMatch = beforeMatch[:len(beforeMatch)-1]
	}
	for _, key := range order {
		if !written[key] {
			beforeMatch = append(beforeMatch, desired[key])
		}
	}
	if extra := strings.TrimSpace(extraDirectives); extra != "" {
		beforeMatch = append(beforeMatch, extra)
	}
	if len(fromMatch) > 0 {
		beforeMatch = append(beforeMatch, "")
		beforeMatch = append(beforeMatch, fromMatch...)
	}
	return strings.Join(beforeMatch, "\n") + "\n"
}

// ParseAuthorizedKeyLine validates a single SSH public key line strictly using ssh.ParseAuthorizedKey.
func ParseAuthorizedKeyLine(raw string) (*SSHAuthorizedKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, &ValidationError{Message: "SSH public key is required"}
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return nil, &ValidationError{Message: "SSH public key must be a single line without newlines"}
	}
	if len(trimmed) > 16384 {
		return nil, &ValidationError{Message: "SSH public key exceeds maximum length"}
	}
	pub, comment, _, rest, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil {
		return nil, &ValidationError{
			Message: "invalid SSH public key format",
			Details: map[string]any{"parse_error": err.Error()},
		}
	}
	if len(strings.TrimSpace(string(rest))) != 0 {
		return nil, &ValidationError{Message: "SSH public key contains unexpected trailing data"}
	}
	fp := ssh.FingerprintSHA256(pub)
	sum := sha256.Sum256(pub.Marshal())
	id := hex.EncodeToString(sum[:8])
	canonical := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	comment = strings.TrimSpace(comment)
	if comment != "" {
		canonical = canonical + " " + comment
	}
	return &SSHAuthorizedKey{
		ID:          id,
		KeyType:     pub.Type(),
		Fingerprint: fp,
		Comment:     comment,
		Raw:         canonical,
	}, nil
}

// ParseAuthorizedKeys parses all valid SSH public keys from an authorized_keys file.
func ParseAuthorizedKeys(content string) []SSHAuthorizedKey {
	seen := make(map[string]struct{})
	out := make([]SSHAuthorizedKey, 0)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := ParseAuthorizedKeyLine(line)
		if err != nil {
			continue
		}
		if _, dup := seen[k.Fingerprint]; dup {
			continue
		}
		seen[k.Fingerprint] = struct{}{}
		out = append(out, *k)
	}
	return out
}

var sshLoginEventRe = regexp.MustCompile(`(?i)\b(Accepted|Failed)\s+(publickey|password|keyboard-interactive/pam|none)\s+for\s+(?:invalid user\s+)?([^\s]+)\s+from\s+([^\s]+)(?:\s+port\s+(\d+))?`)

// ParseSSHLoginLogs parses recent SSH login successes and failures from auth.log / secure / journalctl.
func ParseSSHLoginLogs(content string, limit int) []SSHLoginEvent {
	if limit <= 0 {
		limit = 50
	}
	lines := strings.Split(content, "\n")
	events := make([]SSHLoginEvent, 0, min(len(lines), limit))
	for i := len(lines) - 1; i >= 0 && len(events) < limit; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		m := sshLoginEventRe.FindStringSubmatch(line)
		if len(m) < 5 {
			continue
		}
		status := "failed"
		if strings.EqualFold(m[1], "Accepted") {
			status = "success"
		}
		ts := ""
		fields := strings.Fields(line)
		if len(fields) >= 1 {
			if strings.Contains(fields[0], "T") && len(fields[0]) >= 19 {
				ts = fields[0]
			} else if len(fields) >= 3 {
				ts = strings.Join(fields[:3], " ")
			}
		}
		port := ""
		if len(m) >= 6 {
			port = m[5]
		}
		events = append(events, SSHLoginEvent{
			Timestamp: ts,
			Status:    status,
			Method:    strings.ToLower(m[2]),
			User:      m[3],
			IP:        m[4],
			Port:      port,
			Raw:       line,
		})
	}
	return events
}
