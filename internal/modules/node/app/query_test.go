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
