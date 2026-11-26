package domain

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var entryPathRe = regexp.MustCompile(`^/[a-zA-Z0-9_-]{4,32}$`)

var reservedEntryPaths = map[string]struct{}{
	"/api":        {},
	"/assets":     {},
	"/login":      {},
	"/logout":     {},
	"/download":   {},
	"/install.sh": {},
	"/metrics":    {},
	"/health":     {},
	"/healthz":    {},
}

// ValidateEntryPath validates a custom security entry path.
// An empty string disables the custom entry path.
func ValidateEntryPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" {
		return "", nil
	}
	if !entryPathRe.MatchString(p) {
		return "", NewValidationError("entry_path must match ^/[a-zA-Z0-9_-]{4,32}$", map[string]any{"field": "entry_path"})
	}
	if _, reserved := reservedEntryPaths[strings.ToLower(p)]; reserved {
		return "", NewValidationError("entry_path conflicts with a reserved panel route", map[string]any{"field": "entry_path"})
	}
	return p, nil
}

// ParseIP parses an IP string (stripping IPv4-mapped IPv6 wrappers cleanly).
func ParseIP(raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}

// NormalizeIPAllowlist parses and deduplicates a list of CIDRs or single IPs.
func NormalizeIPAllowlist(entries []string) ([]string, []netip.Prefix, error) {
	if len(entries) == 0 {
		return []string{}, nil, nil
	}
	if len(entries) > 256 {
		return nil, nil, NewValidationError("ip_allowlist cannot exceed 256 entries", map[string]any{"field": "ip_allowlist"})
	}
	normalized := make([]string, 0, len(entries))
	prefixes := make([]netip.Prefix, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))

	for _, raw := range entries {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		var prefix netip.Prefix
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, nil, NewValidationError(fmt.Sprintf("invalid CIDR %q in ip_allowlist", item), map[string]any{
					"field": "ip_allowlist",
					"value": item,
				})
			}
			prefix = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
		} else {
			addr, err := ParseIP(item)
			if err != nil {
				return nil, nil, NewValidationError(fmt.Sprintf("invalid IP/CIDR %q in ip_allowlist", item), map[string]any{
					"field": "ip_allowlist",
					"value": item,
				})
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		canon := prefix.String()
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		normalized = append(normalized, canon)
		prefixes = append(prefixes, prefix)
	}
	return normalized, prefixes, nil
}

// IPAllowed checks whether ipStr is permitted by allowlist.
// An empty allowlist permits all IPs.
func IPAllowed(ipStr string, allowlist []string) bool {
	if len(allowlist) == 0 {
		return true
	}
	addr, err := ParseIP(ipStr)
	if err != nil {
		return false
	}
	_, prefixes, err := NormalizeIPAllowlist(allowlist)
	if err != nil {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
