package hub

import (
	"context"
	"testing"
)

func TestControlTunnelObservationIsIndependentOfOnlineAndReplacements(t *testing.T) {
	h := New(nil, nil)
	const id = "synthetic-agent"
	check := func(online, attached bool) {
		t.Helper()
		got := h.Status(id)
		if got.Online != online || got.ControlTunnelAttached != attached {
			t.Fatalf("unexpected observation online=%v tunnel=%v", got.Online, got.ControlTunnelAttached)
		}
	}
	check(false, false)
	parent, cancelParent := context.WithCancel(t.Context())
	defer cancelParent()
	tunnel, cancelTunnel := context.WithCancel(parent)
	defer cancelTunnel()
	c := &conn{ctx: parent}
	h.conns[id] = c
	check(true, false) // Connect does not imply Tunnel.
	c.control = &publicationTestClient{}
	check(true, false) // Legacy/stale client pointer without lifetime.
	c.controlLife = tunnel
	check(true, true)
	cancelTunnel()
	check(true, false) // Stream was lost before the map cleanup.
	replacement := &conn{ctx: t.Context()}
	h.conns[id] = replacement
	check(true, false) // No inheritance even while old reference exists.
	replacement.control, replacement.controlLife = c.control, t.Context()
	check(true, true)
	delete(h.conns, id)
	check(false, false)
}
