// Package clientip resolves connection provenance behind explicitly trusted HTTP proxies.
// Trust only proxies which terminate TLS and replace/append sanitized headers;
// a TLS passthrough hop cannot authenticate the client's forwarded headers.
package clientip

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// ParseTrustedProxies parses a comma-separated list of CIDR prefixes or single
// IP addresses into canonical netip.Prefix entries. An empty string returns nil
// (trust RemoteAddr only).
func ParseTrustedProxies(raw string) ([]netip.Prefix, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			return nil, fmt.Errorf("invalid trusted proxy entry: empty value in %q", raw)
		}
		if strings.Contains(token, "/") {
			p, err := netip.ParsePrefix(token)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", token, err)
			}
			addr := p.Addr().Unmap()
			bits := p.Bits()
			if p.Addr().Is4In6() {
				if bits < 96 {
					return nil, fmt.Errorf("invalid mapped trusted proxy CIDR %q", token)
				}
				bits -= 96
			}
			out = append(out, netip.PrefixFrom(addr, bits).Masked())
			continue
		}
		addr, err := netip.ParseAddr(token)
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("invalid trusted proxy IP %q", token)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

func isTrustedProxyAddr(addr netip.Addr, trusted []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Resolve walks XFF right to left only after checking the actual socket peer.
func Resolve(remote string, xffValues []string, realIP string, trustedProxies []netip.Prefix) string {
	remoteHost, _, err := net.SplitHostPort(remote)
	if err != nil {
		remoteHost = strings.TrimSpace(remote)
	}
	remoteAddr, parseErr := netip.ParseAddr(remoteHost)
	if parseErr != nil {
		return remoteHost
	}
	remoteAddr = remoteAddr.Unmap()
	if len(trustedProxies) == 0 || !isTrustedProxyAddr(remoteAddr, trustedProxies) {
		return remoteAddr.String()
	}

	if len(xffValues) == 0 {
		if real, err := netip.ParseAddr(strings.TrimSpace(realIP)); err == nil && real.Zone() == "" {
			return real.Unmap().String()
		}
		return remoteAddr.String()
	}
	var hops []string
	for _, hdr := range xffValues {
		for _, part := range strings.Split(hdr, ",") {
			tok := strings.TrimSpace(part)
			if tok == "" {
				return remoteAddr.String()
			}
			hops = append(hops, tok)
		}
	}
	if len(hops) == 0 {
		return remoteAddr.String()
	}

	var leftmostTrusted netip.Addr
	for i := len(hops) - 1; i >= 0; i-- {
		hopAddr, err := netip.ParseAddr(hops[i])
		if err != nil || hopAddr.Zone() != "" {
			// Malformed XFF token: fail safe to last trusted boundary or RemoteAddr.
			if leftmostTrusted.IsValid() {
				return leftmostTrusted.String()
			}
			return remoteAddr.String()
		}
		hopAddr = hopAddr.Unmap()
		if !isTrustedProxyAddr(hopAddr, trustedProxies) {
			return hopAddr.String()
		}
		leftmostTrusted = hopAddr
	}
	if leftmostTrusted.IsValid() {
		return leftmostTrusted.String()
	}
	return remoteAddr.String()
}
