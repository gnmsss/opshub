package clientip

import (
	"net/netip"
	"slices"
)

var hostSharedV4 = netip.MustParsePrefix("100.64.0.0/10")

var hostAddressSpecialV4 = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	hostSharedV4,
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var hostAddressSpecialV6 = [...]netip.Prefix{
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var hostGlobalV6 = netip.MustParsePrefix("2000::/3")

// PublicHostIP accepts a single globally scoped host address. An address in
// this class still needs separate evidence that it belongs to the host.
func PublicHostIP(raw string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return netip.Addr{}, false
	}
	if ip.Is4() {
		for _, p := range hostAddressSpecialV4 {
			if p.Contains(ip) {
				return netip.Addr{}, false
			}
		}
	} else {
		if !hostGlobalV6.Contains(ip) {
			return netip.Addr{}, false
		}
		for _, p := range hostAddressSpecialV6 {
			if p.Contains(ip) {
				return netip.Addr{}, false
			}
		}
	}
	return ip, true
}

// PrivateHostIP includes shared RFC6598 addresses when reported by a NIC.
func PrivateHostIP(raw string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	return ip, ip.IsPrivate() || hostSharedV4.Contains(ip)
}

const HostAddressCapability = "ip_discovery_v1"

func HostPublicIPSource(source string) bool {
	switch source {
	case "nic", "imds":
		return true
	}
	return false
}

// PreferLAN prioritizes RFC1918 IPv4, shared IPv4, then ULA. Within a
// category, prefer a default route source and then numeric address order.
func PreferLAN(addresses, routeSources []string) string {
	var best netip.Addr
	bestRank := 6
	for _, raw := range addresses {
		ip, ok := PrivateHostIP(raw)
		if !ok {
			continue
		}
		var rank int
		switch {
		case ip.Is4() && ip.IsPrivate():
			rank = 0
		case ip.Is4():
			rank = 2
		default:
			rank = 4
		}
		if !slices.Contains(routeSources, ip.String()) {
			rank++
		}
		if rank < bestRank || rank == bestRank && ip.Compare(best) < 0 {
			best, bestRank = ip, rank
		}
	}
	if best.IsValid() {
		return best.String()
	}
	return ""
}

func PreferPublic(addresses []string) string {
	var best netip.Addr
	for _, raw := range addresses {
		if ip, ok := PublicHostIP(raw); ok && (!best.IsValid() || ip.Compare(best) < 0) {
			best = ip
		}
	}
	if best.IsValid() {
		return best.String()
	}
	return ""
}
