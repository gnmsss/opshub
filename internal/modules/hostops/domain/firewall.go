package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	FirewallBackendUFW       = "ufw"
	FirewallBackendFirewalld = "firewalld"
	FirewallBackendIPTables  = "iptables"
	FirewallBackendNone      = "none"
)

// FirewallRule represents a normalized host firewall rule across UFW, firewalld, and iptables.
type FirewallRule struct {
	ID          string `json:"id"`
	Direction   string `json:"direction"`   // "in" | "out"
	Action      string `json:"action"`      // "allow" | "deny" | "reject"
	Protocol    string `json:"protocol"`    // "tcp" | "udp" | "both" | "any"
	PortSpec    string `json:"port_spec"`   // "80", "8000:8080", "any"
	SourceCIDR  string `json:"source_cidr"` // "0.0.0.0/0", "::/0", "10.0.0.0/8"
	Zone        string `json:"zone,omitempty"`
	Comment     string `json:"comment,omitempty"`
	ProtectsSSH bool   `json:"protects_ssh"`
	RawSpec     string `json:"raw_spec,omitempty"`
}

// FirewallStatus is returned by GET /api/servers/{id}/firewall.
type FirewallStatus struct {
	Backend            string         `json:"backend"`
	Enabled            bool           `json:"enabled"`
	DefaultIncoming    string         `json:"default_incoming"`
	DefaultOutgoing    string         `json:"default_outgoing"`
	RulesetHash        string         `json:"ruleset_hash"`
	DetectedSSHPorts   []uint32       `json:"detected_ssh_ports"`
	DetectedPanelPorts []uint32       `json:"detected_panel_ports"`
	ProtectedPorts     []uint32       `json:"protected_ports"`
	Rules              []FirewallRule `json:"rules"`
}

// AddFirewallRuleRequest is the input for adding a firewall rule.
type AddFirewallRuleRequest struct {
	Direction           string `json:"direction,omitempty"` // default "in"
	Action              string `json:"action"`              // "allow" | "deny" | "reject"
	Protocol            string `json:"protocol"`            // "tcp" | "udp" | "both" | "any"
	PortSpec            string `json:"port_spec"`           // "80", "8000:8080", "any"
	SourceCIDR          string `json:"source_cidr,omitempty"`
	Zone                string `json:"zone,omitempty"`
	Comment             string `json:"comment,omitempty"`
	ExpectedRulesetHash string `json:"expected_ruleset_hash,omitempty"`
	ConfirmToken        string `json:"confirm_token,omitempty"`
	ConfirmTarget       string `json:"confirm_target,omitempty"`
}

// DeleteFirewallRuleRequest is the input for deleting a firewall rule.
type DeleteFirewallRuleRequest struct {
	RuleID              string `json:"rule_id"`
	ExpectedRulesetHash string `json:"expected_ruleset_hash,omitempty"`
	ConfirmToken        string `json:"confirm_token,omitempty"`
	ConfirmTarget       string `json:"confirm_target,omitempty"`
}

// ToggleFirewallRequest is the input for enabling/disabling the firewall.
type ToggleFirewallRequest struct {
	Enabled             bool   `json:"enabled"`
	EnsureSSHAllowed    bool   `json:"ensure_ssh_allowed,omitempty"`
	ExpectedRulesetHash string `json:"expected_ruleset_hash,omitempty"`
	ConfirmToken        string `json:"confirm_token,omitempty"`
	ConfirmTarget       string `json:"confirm_target,omitempty"`
}

var (
	validZoneRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
)

// NormalizeAndValidateRule normalizes fields and rejects invalid/dangerous rule inputs.
func NormalizeAndValidateRule(r FirewallRule) (FirewallRule, error) {
	dir := strings.ToLower(strings.TrimSpace(r.Direction))
	if dir == "" {
		dir = "in"
	}
	if dir != "in" && dir != "out" {
		return FirewallRule{}, &ValidationError{Message: fmt.Sprintf("invalid direction %q (allowed: in, out)", r.Direction)}
	}

	action := strings.ToLower(strings.TrimSpace(r.Action))
	if action != "allow" && action != "deny" && action != "reject" {
		return FirewallRule{}, &ValidationError{Message: fmt.Sprintf("invalid action %q (allowed: allow, deny, reject)", r.Action)}
	}

	proto := strings.ToLower(strings.TrimSpace(r.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" && proto != "udp" && proto != "both" && proto != "any" {
		return FirewallRule{}, &ValidationError{Message: fmt.Sprintf("invalid protocol %q (allowed: tcp, udp, both, any)", r.Protocol)}
	}

	portSpec, err := NormalizePortSpec(r.PortSpec)
	if err != nil {
		return FirewallRule{}, err
	}
	if portSpec != "any" && proto == "any" {
		proto = "both"
	}

	src, err := NormalizeSourceCIDR(r.SourceCIDR)
	if err != nil {
		return FirewallRule{}, err
	}

	zone := strings.TrimSpace(r.Zone)
	if zone != "" && !validZoneRe.MatchString(zone) {
		return FirewallRule{}, &ValidationError{Message: fmt.Sprintf("invalid zone %q", r.Zone)}
	}

	comment := strings.TrimSpace(r.Comment)
	if len(comment) > 128 || strings.ContainsAny(comment, "\r\n\x00") {
		return FirewallRule{}, &ValidationError{Message: "invalid comment (max 128 bytes, no control characters)"}
	}

	out := FirewallRule{
		Direction:  dir,
		Action:     action,
		Protocol:   proto,
		PortSpec:   portSpec,
		SourceCIDR: src,
		Zone:       zone,
		Comment:    comment,
		RawSpec:    r.RawSpec,
	}
	out.ID = CanonicalRuleKey(out)
	return out, nil
}

// NormalizePortSpec validates and normalizes a port ("80"), range ("8000:8080" or "8000-8080"), or "any".
func NormalizePortSpec(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "any" || s == "*" {
		return "any", nil
	}
	// Accept either colon or hyphen range notation and canonicalize to start:end.
	s = strings.ReplaceAll(s, "-", ":")
	if strings.Contains(s, ":") {
		parts := strings.Split(s, ":")
		if len(parts) != 2 {
			return "", &ValidationError{Message: fmt.Sprintf("invalid port range %q", raw)}
		}
		start, err1 := strconv.Atoi(parts[0])
		end, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
			return "", &ValidationError{Message: fmt.Sprintf("invalid port range %q (must be 1..65535 with start <= end)", raw)}
		}
		if start == end {
			return strconv.Itoa(start), nil
		}
		return fmt.Sprintf("%d:%d", start, end), nil
	}
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return "", &ValidationError{Message: fmt.Sprintf("invalid port %q (must be 1..65535)", raw)}
	}
	return strconv.Itoa(port), nil
}

// NormalizeSourceCIDR validates and canonicalizes a source IP/CIDR (empty/"any"/"Anywhere" -> "0.0.0.0/0").
func NormalizeSourceCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	if s == "" || low == "any" || low == "anywhere" || low == "0.0.0.0/0" {
		return "0.0.0.0/0", nil
	}
	if low == "anywhere (v6)" || low == "::/0" {
		return "::/0", nil
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", &ValidationError{Message: fmt.Sprintf("invalid source CIDR %q", raw)}
		}
		return p.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", &ValidationError{Message: fmt.Sprintf("invalid source IP/CIDR %q", raw)}
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
}

// CanonicalRuleTuple returns the deterministic 6-tuple string for a firewall rule.
func CanonicalRuleTuple(r FirewallRule) string {
	return strings.Join([]string{
		strings.ToLower(r.Direction),
		strings.ToLower(r.Action),
		strings.ToLower(r.Protocol),
		strings.ToLower(r.PortSpec),
		strings.ToLower(r.SourceCIDR),
		strings.ToLower(r.Zone),
	}, "|")
}

// CanonicalRuleKey returns a deterministic 24-hex-char SHA-256 identifier for the rule tuple.
func CanonicalRuleKey(r FirewallRule) string {
	sum := sha256.Sum256([]byte(CanonicalRuleTuple(r)))
	return hex.EncodeToString(sum[:12])
}

// ComputeRulesetHash returns a deterministic SHA-256 digest of backend state and sorted rules.
func ComputeRulesetHash(backend string, enabled bool, defaultIn, defaultOut string, rules []FirewallRule) string {
	tuples := make([]string, 0, len(rules))
	for _, r := range rules {
		tuples = append(tuples, CanonicalRuleTuple(r))
	}
	sort.Strings(tuples)
	var b strings.Builder
	b.WriteString(strings.ToLower(backend))
	b.WriteByte('\n')
	if enabled {
		b.WriteString("enabled=1\n")
	} else {
		b.WriteString("enabled=0\n")
	}
	b.WriteString("in=" + strings.ToLower(defaultIn) + "\n")
	b.WriteString("out=" + strings.ToLower(defaultOut) + "\n")
	for _, t := range tuples {
		b.WriteString(t)
		b.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// ParseSSHDConfigPorts extracts active `Port <n>` directives from /etc/ssh/sshd_config.
// Always falls back to [22] if no valid Port directives are present.
func ParseSSHDConfigPorts(content string) []uint32 {
	seen := map[uint32]bool{}
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "Port") {
			if p, err := strconv.Atoi(fields[1]); err == nil && p >= 1 && p <= 65535 {
				seen[uint32(p)] = true
			}
		}
	}
	if len(seen) == 0 {
		return []uint32{22}
	}
	ports := make([]uint32, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	return ports
}

// MergeProtectedPorts computes the sorted unique union of SSH and panel ports.
func MergeProtectedPorts(sshPorts, panelPorts []uint32) []uint32 {
	seen := map[uint32]bool{}
	for _, p := range sshPorts {
		if p > 0 && p <= 65535 {
			seen[p] = true
		}
	}
	if len(seen) == 0 {
		seen[22] = true
	}
	for _, p := range panelPorts {
		if p > 0 && p <= 65535 {
			seen[p] = true
		}
	}
	out := make([]uint32, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// PortSpecCoversPort reports whether portSpec ("22", "20:25", "any") includes port.
func PortSpecCoversPort(portSpec string, port uint32) bool {
	s := strings.ToLower(strings.TrimSpace(portSpec))
	if s == "" || s == "any" || s == "*" {
		return true
	}
	s = strings.ReplaceAll(s, "-", ":")
	if startStr, endStr, ok := strings.Cut(s, ":"); ok {
		start, err1 := strconv.ParseUint(startStr, 10, 32)
		end, err2 := strconv.ParseUint(endStr, 10, 32)
		return err1 == nil && err2 == nil && uint64(port) >= start && uint64(port) <= end
	}
	p, err := strconv.ParseUint(s, 10, 32)
	return err == nil && uint32(p) == port
}

func ruleCoversTCPInboundPort(r FirewallRule, port uint32) bool {
	if strings.ToLower(r.Direction) != "in" {
		return false
	}
	proto := strings.ToLower(r.Protocol)
	if proto != "tcp" && proto != "both" && proto != "any" {
		return false
	}
	return PortSpecCoversPort(r.PortSpec, port)
}

// MarkSSHProtectedRules sets ProtectsSSH on inbound allow rules covering SSH ports.
func MarkSSHProtectedRules(rules []FirewallRule, sshPorts []uint32) {
	for i := range rules {
		if strings.ToLower(rules[i].Action) != "allow" {
			rules[i].ProtectsSSH = false
			continue
		}
		protects := false
		for _, p := range sshPorts {
			if ruleCoversTCPInboundPort(rules[i], p) {
				protects = true
				break
			}
		}
		rules[i].ProtectsSSH = protects
	}
}

// AnalyzeLockoutImpact checks whether a firewall mutation (add rule, delete rule,
// or toggle enabled) threatens reachability of any protected SSH or panel port.
func AnalyzeLockoutImpact(st FirewallStatus, op string, targetRule *FirewallRule, toggleEnabled *bool) ([]uint32, string) {
	protected := MergeProtectedPorts(st.DetectedSSHPorts, st.DetectedPanelPorts)
	var affected []uint32

	switch op {
	case "add":
		if targetRule == nil {
			return nil, ""
		}
		act := strings.ToLower(targetRule.Action)
		if act == "deny" || act == "reject" {
			for _, p := range protected {
				if ruleCoversTCPInboundPort(*targetRule, p) {
					affected = append(affected, p)
				}
			}
		}
		if len(affected) > 0 {
			return affected, fmt.Sprintf("Adding %s rule on port %s threatens protected SSH/panel port(s) %v and may lock out remote access.", act, targetRule.PortSpec, affected)
		}

	case "delete":
		if targetRule == nil {
			return nil, ""
		}
		if strings.ToLower(targetRule.Action) != "allow" {
			return nil, ""
		}
		for _, p := range protected {
			if !ruleCoversTCPInboundPort(*targetRule, p) {
				continue
			}
			// Check if another remaining allow rule still covers this port.
			coveredByOther := false
			for _, existing := range st.Rules {
				if existing.ID == targetRule.ID {
					continue
				}
				if strings.ToLower(existing.Action) == "allow" && ruleCoversTCPInboundPort(existing, p) {
					coveredByOther = true
					break
				}
			}
			if !coveredByOther {
				affected = append(affected, p)
			}
		}
		if len(affected) > 0 {
			return affected, fmt.Sprintf("Deleting allow rule %s removes the last inbound allow protection for SSH/panel port(s) %v and may lock out remote access.", targetRule.PortSpec, affected)
		}

	case "toggle":
		if toggleEnabled == nil {
			return nil, ""
		}
		if *toggleEnabled {
			// Enabling firewall with deny/reject (or unknown) default incoming without allow rules for protected ports.
			defIn := strings.ToLower(st.DefaultIncoming)
			if defIn != "allow" {
				for _, p := range protected {
					allowed := false
					for _, existing := range st.Rules {
						if strings.ToLower(existing.Action) == "allow" && ruleCoversTCPInboundPort(existing, p) {
							allowed = true
							break
						}
					}
					if !allowed {
						affected = append(affected, p)
					}
				}
			}
			if len(affected) > 0 {
				return affected, fmt.Sprintf("Enabling firewall with default incoming %q without explicit allow rules for SSH/panel port(s) %v may lock out remote access.", st.DefaultIncoming, affected)
			}
		}
	}
	return nil, ""
}

// ---- Firewall Parsers (UFW, firewalld, iptables) ----

var (
	ufwDefaultRe = regexp.MustCompile(`(?i)Default:\s*(\w+)\s*\(incoming\),\s*(\w+)\s*\(outgoing\)`)
	ufwRuleRe    = regexp.MustCompile(`^(.+?)\s+(ALLOW|DENY|REJECT)\s+(IN|OUT|FWD)?\s*(.+?)(?:\s+#\s*(.*))?$`)
)

// ParseUFWStatus parses `ufw status verbose` output.
func ParseUFWStatus(out string) (enabled bool, defaultIn, defaultOut string, rules []FirewallRule) {
	defaultIn = "deny"
	defaultOut = "allow"
	inRules := false

	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "Status:") {
			val := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "Status:")))
			enabled = val == "active"
			continue
		}
		if m := ufwDefaultRe.FindStringSubmatch(line); len(m) == 3 {
			defaultIn = strings.ToLower(m[1])
			defaultOut = strings.ToLower(m[2])
			continue
		}
		if strings.HasPrefix(line, "--") {
			inRules = true
			continue
		}
		if !inRules || strings.HasPrefix(line, "To ") {
			continue
		}
		// Strip optional numbered prefix like "[ 1] " if ufw status numbered was passed.
		if strings.HasPrefix(line, "[") {
			if idx := strings.IndexByte(line, ']'); idx >= 0 {
				line = strings.TrimSpace(line[idx+1:])
			}
		}
		m := ufwRuleRe.FindStringSubmatch(line)
		if len(m) < 5 {
			continue
		}
		toSpec := strings.TrimSpace(m[1])
		action := strings.ToLower(m[2])
		dir := strings.ToLower(m[3])
		if dir == "" {
			dir = "in"
		}
		if dir == "fwd" {
			continue
		}
		fromRaw := strings.TrimSpace(m[4])
		comment := ""
		if len(m) >= 6 {
			comment = strings.TrimSpace(m[5])
		}

		// Handle IPv6 marker "(v6)" in To or From.
		isV6 := false
		if strings.Contains(toSpec, "(v6)") {
			isV6 = true
			toSpec = strings.TrimSpace(strings.ReplaceAll(toSpec, "(v6)", ""))
		}
		if strings.Contains(fromRaw, "(v6)") {
			isV6 = true
			fromRaw = strings.TrimSpace(strings.ReplaceAll(fromRaw, "(v6)", ""))
		}
		// Strip trailing "(out)" or interface tokens like "on eth0" from toSpec.
		if idx := strings.Index(toSpec, " on "); idx >= 0 {
			toSpec = strings.TrimSpace(toSpec[:idx])
		}

		portSpec := "any"
		proto := "both"
		if toSpec != "" && !strings.EqualFold(toSpec, "Anywhere") {
			if p, pr, hasSlash := strings.Cut(toSpec, "/"); hasSlash {
				portSpec = p
				proto = strings.ToLower(pr)
			} else if _, err := strconv.Atoi(strings.Split(strings.ReplaceAll(toSpec, "-", ":"), ":")[0]); err == nil {
				portSpec = toSpec
				proto = "both"
			} else if mappedPort, mappedProto, ok := wellKnownServicePort(toSpec); ok {
				portSpec = mappedPort
				proto = mappedProto
			} else {
				continue
			}
		} else {
			proto = "any"
		}

		src := fromRaw
		if strings.EqualFold(src, "Anywhere") || src == "" {
			if isV6 {
				src = "::/0"
			} else {
				src = "0.0.0.0/0"
			}
		}

		rule, err := NormalizeAndValidateRule(FirewallRule{
			Direction:  dir,
			Action:     action,
			Protocol:   proto,
			PortSpec:   portSpec,
			SourceCIDR: src,
			Comment:    comment,
			RawSpec:    line,
		})
		if err != nil {
			continue
		}
		rules = append(rules, rule)
	}
	return enabled, defaultIn, defaultOut, rules
}

// ParseUFWShowAdded parses `ufw show added` output used when UFW is inactive
// (`ufw status verbose` prints only `Status: inactive` and omits pending user rules).
func ParseUFWShowAdded(out string) []FirewallRule {
	var rules []FirewallRule
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Added user rules") || strings.EqualFold(line, "(None)") {
			continue
		}
		tokens := tokenizeShellLike(line)
		if len(tokens) < 3 || !strings.EqualFold(tokens[0], "ufw") {
			continue
		}
		idx := 1
		// Skip routed rules (`ufw route allow ...`) which are forwarding, not host IN/OUT.
		if strings.EqualFold(tokens[idx], "route") {
			continue
		}
		action := strings.ToLower(tokens[idx])
		if action != "allow" && action != "deny" && action != "reject" {
			continue
		}
		idx++

		dir := "in"
		proto := ""
		portSpec := ""
		src := "0.0.0.0/0"
		comment := ""
		inTo := false

		for idx < len(tokens) {
			tok := tokens[idx]
			low := strings.ToLower(tok)
			switch low {
			case "in":
				dir = "in"
				idx++
			case "out":
				dir = "out"
				idx++
			case "on":
				idx += 2
			case "log", "log-all":
				idx++
			case "from":
				if idx+1 < len(tokens) {
					src = tokens[idx+1]
					idx += 2
				} else {
					idx++
				}
				inTo = false
			case "to":
				if idx+1 < len(tokens) {
					idx += 2
				} else {
					idx++
				}
				inTo = true
			case "port":
				if idx+1 < len(tokens) {
					if inTo || portSpec == "" {
						portSpec = tokens[idx+1]
					}
					idx += 2
				} else {
					idx++
				}
			case "proto":
				if idx+1 < len(tokens) {
					proto = strings.ToLower(tokens[idx+1])
					idx += 2
				} else {
					idx++
				}
			case "app":
				if idx+1 < len(tokens) {
					if mp, mpr, ok := wellKnownServicePort(tokens[idx+1]); ok && portSpec == "" {
						portSpec = mp
						if proto == "" {
							proto = mpr
						}
					}
					idx += 2
				} else {
					idx++
				}
			case "comment":
				if idx+1 < len(tokens) {
					comment = strings.TrimSpace(tokens[idx+1])
					idx += 2
				} else {
					idx++
				}
			default:
				if portSpec == "" {
					if p, pr, hasSlash := strings.Cut(tok, "/"); hasSlash {
						portSpec = p
						if proto == "" {
							proto = strings.ToLower(pr)
						}
					} else if _, err := strconv.Atoi(strings.Split(strings.ReplaceAll(tok, "-", ":"), ":")[0]); err == nil {
						portSpec = tok
						if proto == "" {
							proto = "both"
						}
					} else if mp, mpr, ok := wellKnownServicePort(tok); ok {
						portSpec = mp
						if proto == "" {
							proto = mpr
						}
					}
				}
				idx++
			}
		}

		if portSpec == "" {
			portSpec = "any"
		}
		if proto == "" {
			if portSpec == "any" {
				proto = "any"
			} else {
				proto = "both"
			}
		}

		rule, err := NormalizeAndValidateRule(FirewallRule{
			Direction:  dir,
			Action:     action,
			Protocol:   proto,
			PortSpec:   portSpec,
			SourceCIDR: src,
			Comment:    comment,
			RawSpec:    line,
		})
		if err != nil {
			continue
		}
		rules = append(rules, rule)
	}
	return rules
}

// BuildUFWDeleteArgvFromRawSpec converts a `ufw show added` rule line (e.g.
// `ufw allow 18080/tcp comment 'opshub-qa-temp'`) into a `ufw --force delete ...`
// argv (omitting the `comment` clause which `ufw delete` does not match).
func BuildUFWDeleteArgvFromRawSpec(rawSpec string) []string {
	tokens := tokenizeShellLike(strings.TrimSpace(rawSpec))
	if len(tokens) < 3 || !strings.EqualFold(tokens[0], "ufw") {
		return nil
	}
	argv := []string{"ufw", "--force", "delete"}
	for i := 1; i < len(tokens); i++ {
		if strings.EqualFold(tokens[i], "comment") {
			i++
			continue
		}
		argv = append(argv, tokens[i])
	}
	if len(argv) <= 3 {
		return nil
	}
	return argv
}

func wellKnownServicePort(svc string) (string, string, bool) {
	switch strings.ToLower(strings.TrimSpace(svc)) {
	case "ssh", "openssh":
		return "22", "tcp", true
	case "http":
		return "80", "tcp", true
	case "https":
		return "443", "tcp", true
	case "dns":
		return "53", "both", true
	case "mysql":
		return "3306", "tcp", true
	case "postgresql":
		return "5432", "tcp", true
	case "redis":
		return "6379", "tcp", true
	case "smtp":
		return "25", "tcp", true
	default:
		return "", "", false
	}
}

var (
	fwRichSrcRe    = regexp.MustCompile(`source\s+address="([^"]+)"`)
	fwRichPortRe   = regexp.MustCompile(`port\s+port="([^"]+)"\s+protocol="([^"]+)"`)
	fwRichActionRe = regexp.MustCompile(`\b(accept|drop|reject)\b`)
)

// ParseFirewalldOutput parses `firewall-cmd --state`, `--get-default-zone`, and `--list-all`.
func ParseFirewalldOutput(stateOut, defaultZone, listAllOut string) (enabled bool, defaultIn, defaultOut string, rules []FirewallRule) {
	enabled = strings.EqualFold(strings.TrimSpace(stateOut), "running")
	zone := strings.TrimSpace(defaultZone)
	if zone == "" {
		zone = "public"
	}
	defaultIn = "deny"
	defaultOut = "allow"

	inRichRules := false
	for _, rawLine := range strings.Split(listAllOut, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "target:") {
			t := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "target:")))
			if t == "accept" {
				defaultIn = "allow"
			} else if t == "reject" {
				defaultIn = "reject"
			} else {
				defaultIn = "deny"
			}
			inRichRules = false
			continue
		}
		if strings.HasPrefix(trimmed, "services:") {
			inRichRules = false
			svcs := strings.Fields(strings.TrimPrefix(trimmed, "services:"))
			for _, svc := range svcs {
				if p, pr, ok := wellKnownServicePort(svc); ok {
					if r, err := NormalizeAndValidateRule(FirewallRule{
						Direction:  "in",
						Action:     "allow",
						Protocol:   pr,
						PortSpec:   p,
						SourceCIDR: "0.0.0.0/0",
						Zone:       zone,
						RawSpec:    "service:" + svc,
					}); err == nil {
						rules = append(rules, r)
					}
				}
			}
			continue
		}
		if strings.HasPrefix(trimmed, "ports:") {
			inRichRules = false
			portItems := strings.Fields(strings.TrimPrefix(trimmed, "ports:"))
			for _, item := range portItems {
				p, pr, ok := strings.Cut(item, "/")
				if !ok {
					continue
				}
				if r, err := NormalizeAndValidateRule(FirewallRule{
					Direction:  "in",
					Action:     "allow",
					Protocol:   pr,
					PortSpec:   p,
					SourceCIDR: "0.0.0.0/0",
					Zone:       zone,
					RawSpec:    item,
				}); err == nil {
					rules = append(rules, r)
				}
			}
			continue
		}
		if strings.HasPrefix(trimmed, "rich rules:") {
			inRichRules = true
			continue
		}
		if inRichRules && strings.HasPrefix(trimmed, "rule ") {
			src := "0.0.0.0/0"
			if m := fwRichSrcRe.FindStringSubmatch(trimmed); len(m) == 2 {
				src = m[1]
			}
			portSpec := "any"
			proto := "any"
			if m := fwRichPortRe.FindStringSubmatch(trimmed); len(m) == 3 {
				portSpec = m[1]
				proto = m[2]
			}
			act := "allow"
			if m := fwRichActionRe.FindStringSubmatch(trimmed); len(m) == 2 {
				switch m[1] {
				case "accept":
					act = "allow"
				case "drop":
					act = "deny"
				case "reject":
					act = "reject"
				}
			}
			if r, err := NormalizeAndValidateRule(FirewallRule{
				Direction:  "in",
				Action:     act,
				Protocol:   proto,
				PortSpec:   portSpec,
				SourceCIDR: src,
				Zone:       zone,
				RawSpec:    trimmed,
			}); err == nil {
				rules = append(rules, r)
			}
		} else if strings.Contains(trimmed, ":") && !strings.HasPrefix(trimmed, "rule ") {
			inRichRules = false
		}
	}
	return enabled, defaultIn, defaultOut, rules
}

// ParseIPTablesSave parses `iptables-save -t filter` output.
func ParseIPTablesSave(out string) (enabled bool, defaultIn, defaultOut string, rules []FirewallRule) {
	defaultIn = "allow"
	defaultOut = "allow"
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "*") || line == "COMMIT" {
			continue
		}
		if strings.HasPrefix(line, ":INPUT ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				defaultIn = mapIPTablesTarget(fields[1])
			}
			continue
		}
		if strings.HasPrefix(line, ":OUTPUT ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				defaultOut = mapIPTablesTarget(fields[1])
			}
			continue
		}
		if !strings.HasPrefix(line, "-A INPUT ") && !strings.HasPrefix(line, "-A OUTPUT ") {
			continue
		}
		tokens := tokenizeShellLike(line)
		dir := "in"
		if len(tokens) >= 2 && tokens[1] == "OUTPUT" {
			dir = "out"
		}
		proto := "any"
		portSpec := "any"
		src := "0.0.0.0/0"
		action := ""
		comment := ""
		for i := 2; i < len(tokens); i++ {
			switch tokens[i] {
			case "-p", "--protocol":
				if i+1 < len(tokens) {
					proto = strings.ToLower(tokens[i+1])
					i++
				}
			case "--dport", "--dports":
				if i+1 < len(tokens) {
					portSpec = tokens[i+1]
					i++
				}
			case "-s", "--source":
				if i+1 < len(tokens) {
					src = tokens[i+1]
					i++
				}
			case "-j", "--jump":
				if i+1 < len(tokens) {
					action = mapIPTablesTarget(tokens[i+1])
					i++
				}
			case "--comment":
				if i+1 < len(tokens) {
					comment = tokens[i+1]
					i++
				}
			}
		}
		if action == "" {
			continue
		}
		if r, err := NormalizeAndValidateRule(FirewallRule{
			Direction:  dir,
			Action:     action,
			Protocol:   proto,
			PortSpec:   portSpec,
			SourceCIDR: src,
			Comment:    comment,
			RawSpec:    line,
		}); err == nil {
			rules = append(rules, r)
		}
	}
	enabled = len(rules) > 0 || defaultIn == "deny" || defaultIn == "reject"
	return enabled, defaultIn, defaultOut, rules
}

func mapIPTablesTarget(t string) string {
	switch strings.ToUpper(strings.TrimSpace(t)) {
	case "ACCEPT":
		return "allow"
	case "DROP":
		return "deny"
	case "REJECT":
		return "reject"
	default:
		return ""
	}
}

func tokenizeShellLike(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote != 0 {
			if ch == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		if ch == ' ' || ch == '\t' {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
