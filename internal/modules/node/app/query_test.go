package app

import (
	"opshub/internal/modules/node/domain"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
	"testing"
)

func TestMatchesServerQueryIncludesConnectionSource(t *testing.T) {
	v := domain.ServerView{Server: &store.Server{ID: "B", Host: store.HostInfo{IPAddrs: []string{"172.24.46.14"}}}, Status: hub.Status{RemoteAddr: "8.8.8.8", TransportPeer: "127.0.0.1"}}
	for _, q := range []string{"8.8.8.8", "172.24.46.14"} {
		if !matchesServerQuery(v, q) {
			t.Fatalf("missing query %q", q)
		}
	}
	if matchesServerQuery(v, "127.0.0.1") {
		t.Fatal("diagnostic relay matched host search")
	}
	v.Status.RemoteAddr = "2606:4700::ABCD"
	if !matchesServerQuery(v, "2606:4700::abcd") {
		t.Fatal("IPv6 query should be case insensitive")
	}
}

func TestMatchesServerQueryIncludesAddressObservation(t *testing.T) {
	v := domain.ServerView{Server: &store.Server{HostAddresses: store.HostAddresses{
		PublicIP: "93.184.216.34", LANIP: "172.24.46.14",
	}}}
	for _, query := range []string{"93.184.216", "172.24.46"} {
		if !matchesServerQuery(v, query) {
			t.Errorf("address observation not searchable: %q", query)
		}
	}
}

func TestLegacyPeerFallbackUsesOnlyRouterProvenance(t *testing.T) {
	base := &store.Server{Mode: "agent"}
	v := domain.ServerView{Server: base, Status: hub.Status{RemoteAddr: "93.184.216.34", TransportPeer: "127.0.0.1"}}
	applyLegacyPeerAddress(&v)
	if v.PublicIP != "93.184.216.34" || v.PublicIPSource != "peer" || base.PublicIP != "" {
		t.Fatal("legacy trusted peer fallback", v)
	}
	for _, peer := range []string{"127.0.0.1", "10.1.2.3", "100.64.0.1", "192.0.2.1", "1.1.1.1:123"} {
		v.Server, v.Status.RemoteAddr = base, peer
		applyLegacyPeerAddress(&v)
		if v.PublicIP != "" {
			t.Fatal("invalid peer fallback", peer)
		}
	}
	v.Server, v.Status.RemoteAddr = base, "93.184.216.34"
	base.Host.Capabilities = []string{"ip_discovery_v1"}
	applyLegacyPeerAddress(&v)
	if v.PublicIP != "" {
		t.Fatal("modern empty report treated as legacy", v)
	}
}
