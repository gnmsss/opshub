package hub

import (
	"context"
	"slices"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/platform/clientip"
	"opshub/internal/server/store"
)

// Connect initializes this state before starting its single ordered receiver.
type hostInventoryStream struct {
	initial  *store.HostInfo
	prior    string
	fence    string
	capable  bool
	pending  *store.HostInfo
	replaced bool
}

func newHostInventoryStream(srv *store.Server, hello *agentv1.HostInfo) hostInventoryStream {
	host := hostFromProto(hello)
	return hostInventoryStream{
		initial: &host, prior: srv.HostAddressSession, fence: store.RandomToken(16),
		capable: slices.Contains(host.Capabilities, clientip.HostAddressCapability),
	}
}

func sanitizeHostAddresses(in *agentv1.HostInfo) store.HostAddresses {
	var out store.HostAddresses
	if ip, ok := clientip.PrivateHostIP(in.GetLanIp()); ok {
		out.LANIP = ip.String()
	}
	if ip, ok := clientip.PublicHostIP(in.GetPublicIp()); ok && clientip.HostPublicIPSource(in.GetPublicIpSource()) {
		out.PublicIP, out.PublicIPSource = ip.String(), in.GetPublicIpSource()
	}
	return out
}

func (h *Hub) syncHostInventory(id string, c *conn, in *agentv1.HostInfo, onConnect bool) {
	state := &c.hostInventory
	if h.store == nil || state.replaced || state.fence == "" {
		return
	}
	if state.capable && in != nil {
		state.pending = &store.HostInfo{Addresses: sanitizeHostAddresses(in), IPAddrs: in.GetIpAddrs()}
	}
	if h.QuiesceWrites() || state.initial == nil && state.pending == nil {
		return
	}

	// Keep the local connection selection stable during the short write.
	// The persisted fence also protects connections on other HA replicas.
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.conns[id] != c || c.ctx.Err() != nil || h.QuiesceWrites() {
		return
	}
	ctx, cancel := context.WithTimeout(c.ctx, time.Second)
	defer cancel()
	var accepted bool
	var err error
	if state.initial != nil {
		host := *state.initial
		if state.pending != nil {
			host.Addresses, host.IPAddrs = state.pending.Addresses, state.pending.IPAddrs
		}
		accepted, err = h.store.BeginAgentHostInventory(ctx, id, c.orgID, state.prior, state.fence, host, !onConnect)
	} else {
		accepted, err = h.store.UpdateAgentHostAddresses(ctx, id, c.orgID, state.fence, *state.pending)
	}
	if err != nil {
		h.log.Warn("host address inventory update failed", "id", id, "err", err)
		return
	}
	state.replaced = !accepted
	state.initial, state.pending = nil, nil
}
