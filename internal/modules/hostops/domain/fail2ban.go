package domain

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var validFail2banJailRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// Fail2banJail represents one active Fail2ban jail and its policy + banned IPs.
type Fail2banJail struct {
	Name            string   `json:"name"`
	Enabled         bool     `json:"enabled"`
	MaxRetry        int      `json:"maxretry"`
	BanTime         int      `json:"bantime"`
	FindTime        int      `json:"findtime"`
	IgnoreIPs       []string `json:"ignore_ips"`
	CurrentlyFailed int      `json:"currently_failed"`
	TotalFailed     int      `json:"total_failed"`
	CurrentlyBanned int      `json:"currently_banned"`
	TotalBanned     int      `json:"total_banned"`
	BannedIPs       []string `json:"banned_ips"`
}

// Fail2banStatus is returned by GET /api/servers/{id}/fail2ban.
type Fail2banStatus struct {
	ServerID  string         `json:"server_id"`
	Installed bool           `json:"installed"`
	Running   bool           `json:"running"`
	Jails     []Fail2banJail `json:"jails"`
}

// Fail2banJailUpdateRequest updates a Fail2ban jail policy.
type Fail2banJailUpdateRequest struct {
	Enabled   *bool    `json:"enabled,omitempty"`
	MaxRetry  int      `json:"maxretry"`
	BanTime   int      `json:"bantime"`
	FindTime  int      `json:"findtime"`
	IgnoreIPs []string `json:"ignore_ips,omitempty"`
}

// ValidateFail2banJailName validates a jail identifier against ^[a-zA-Z0-9_-]{1,64}$.
func ValidateFail2banJailName(raw string) (string, error) {
	jail := strings.TrimSpace(raw)
	if !validFail2banJailRe.MatchString(jail) {
		return "", &ValidationError{
			Message: fmt.Sprintf("invalid fail2ban jail name %q", raw),
			Details: map[string]any{"field": "jail"},
		}
	}
	return jail, nil
}

// ValidateFail2banIP validates an IPv4/IPv6 address strictly via netip.ParseAddr.
func ValidateFail2banIP(raw string) (string, error) {
	ipStr := strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(ipStr)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return "", &ValidationError{
			Message: fmt.Sprintf("invalid IP address %q", raw),
			Details: map[string]any{"field": "ip"},
		}
	}
	return addr.Unmap().String(), nil
}

// ValidateFail2banJailUpdate validates jail policy parameters and whitelist CIDRs/IPs.
func ValidateFail2banJailUpdate(req Fail2banJailUpdateRequest) (Fail2banJailUpdateRequest, error) {
	if req.MaxRetry < 1 || req.MaxRetry > 100 {
		return Fail2banJailUpdateRequest{}, &ValidationError{
			Message: fmt.Sprintf("maxretry must be between 1 and 100 (got %d)", req.MaxRetry),
			Details: map[string]any{"field": "maxretry"},
		}
	}
	if req.BanTime != -1 && (req.BanTime < 60 || req.BanTime > 31536000) {
		return Fail2banJailUpdateRequest{}, &ValidationError{
			Message: fmt.Sprintf("bantime must be -1 or between 60 and 31536000 seconds (got %d)", req.BanTime),
			Details: map[string]any{"field": "bantime"},
		}
	}
	if req.FindTime < 60 || req.FindTime > 86400 {
		return Fail2banJailUpdateRequest{}, &ValidationError{
			Message: fmt.Sprintf("findtime must be between 60 and 86400 seconds (got %d)", req.FindTime),
			Details: map[string]any{"field": "findtime"},
		}
	}
	cleanIgnore := make([]string, 0, len(req.IgnoreIPs))
	for _, entry := range req.IgnoreIPs {
		tok := strings.TrimSpace(entry)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "/") {
			p, err := netip.ParsePrefix(tok)
			if err != nil || p.Addr().Zone() != "" {
				return Fail2banJailUpdateRequest{}, &ValidationError{
					Message: fmt.Sprintf("invalid ignore_ips CIDR %q", entry),
					Details: map[string]any{"field": "ignore_ips"},
				}
			}
			cleanIgnore = append(cleanIgnore, p.Masked().String())
		} else {
			addr, err := netip.ParseAddr(tok)
			if err != nil || addr.Zone() != "" {
				return Fail2banJailUpdateRequest{}, &ValidationError{
					Message: fmt.Sprintf("invalid ignore_ips address %q", entry),
					Details: map[string]any{"field": "ignore_ips"},
				}
			}
			cleanIgnore = append(cleanIgnore, addr.Unmap().String())
		}
	}
	req.IgnoreIPs = cleanIgnore
	return req, nil
}

// RenderFail2banJailLocal renders a clean INI drop-in for /etc/fail2ban/jail.d/opshub-<jail>.local.
func RenderFail2banJailLocal(jail string, req Fail2banJailUpdateRequest) string {
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	var b strings.Builder
	b.WriteString("# Managed by OpsHub\n")
	fmt.Fprintf(&b, "[%s]\n", jail)
	fmt.Fprintf(&b, "enabled = %t\n", enabled)
	fmt.Fprintf(&b, "maxretry = %d\n", req.MaxRetry)
	fmt.Fprintf(&b, "bantime = %d\n", req.BanTime)
	fmt.Fprintf(&b, "findtime = %d\n", req.FindTime)
	if len(req.IgnoreIPs) > 0 {
		fmt.Fprintf(&b, "ignoreip = %s\n", strings.Join(req.IgnoreIPs, " "))
	}
	return b.String()
}

// ParseFail2banStatusJails parses `fail2ban-client status` output to extract active jail names.
func ParseFail2banStatusJails(output string) []string {
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if idx := strings.Index(strings.ToLower(line), "jail list:"); idx >= 0 {
			rest := strings.TrimSpace(line[idx+len("jail list:"):])
			if rest == "" {
				return []string{}
			}
			parts := strings.Split(rest, ",")
			out := make([]string, 0, len(parts))
			for _, p := range parts {
				if name, err := ValidateFail2banJailName(p); err == nil {
					out = append(out, name)
				}
			}
			return out
		}
	}
	return []string{}
}

// ParseFail2banJailStatus parses `fail2ban-client status <jail>` output.
func ParseFail2banJailStatus(jailName, output string) Fail2banJail {
	j := Fail2banJail{
		Name:      jailName,
		Enabled:   true,
		IgnoreIPs: []string{},
		BannedIPs: []string{},
	}
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "currently failed:"):
			j.CurrentlyFailed = parseAfterColonInt(line)
		case strings.Contains(lower, "total failed:"):
			j.TotalFailed = parseAfterColonInt(line)
		case strings.Contains(lower, "currently banned:"):
			j.CurrentlyBanned = parseAfterColonInt(line)
		case strings.Contains(lower, "total banned:"):
			j.TotalBanned = parseAfterColonInt(line)
		case strings.Contains(lower, "banned ip list:"):
			if idx := strings.Index(lower, "banned ip list:"); idx >= 0 {
				rest := strings.TrimSpace(line[idx+len("banned ip list:"):])
				for _, tok := range strings.Fields(rest) {
					if ip, err := ValidateFail2banIP(tok); err == nil {
						j.BannedIPs = append(j.BannedIPs, ip)
					}
				}
			}
		}
	}
	return j
}

func parseAfterColonInt(line string) int {
	idx := strings.LastIndexByte(line, ':')
	if idx < 0 {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(line[idx+1:]))
	return n
}
