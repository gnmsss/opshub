package hub

import (
	"context"
	"net/netip"

	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"

	"opshub/internal/platform/clientip"
)

func socketPeer(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	return clientip.Resolve(p.Addr.String(), nil, "", nil)
}

// remoteAddr is display provenance, never an Agent identity or authorization key.
func remoteAddr(ctx context.Context, trusted ...[]netip.Prefix) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	var proxies []netip.Prefix
	if len(trusted) != 0 {
		proxies = trusted[0]
	}
	// Native TLS is end-to-end: a loopback L4 relay cannot sanitize encrypted
	// client metadata. Do not promote such metadata even when its socket is trusted.
	if isDirectTLS(ctx) {
		proxies = nil
	}
	md, _ := metadata.FromIncomingContext(ctx)
	real := ""
	if values := md.Get("x-real-ip"); len(values) == 1 {
		real = values[0]
	}
	resolved := clientip.Resolve(p.Addr.String(), md.Get("x-forwarded-for"), real, proxies)
	ip, err := netip.ParseAddr(resolved)
	ip = ip.Unmap()
	if err != nil || ip.Zone() != "" || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return ""
	}
	return ip.String()
}

// SetTrustedProxies configures proxies before serving connections.
func (h *Hub) SetTrustedProxies(proxies []netip.Prefix) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.trustedProxies = append([]netip.Prefix(nil), proxies...)
}
func (h *Hub) connectionAddress(ctx context.Context) string {
	h.mu.RLock()
	proxies := append([]netip.Prefix(nil), h.trustedProxies...)
	h.mu.RUnlock()
	return remoteAddr(ctx, proxies)
}
