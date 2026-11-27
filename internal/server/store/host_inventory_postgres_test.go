package store_test

import (
	"testing"
	"time"

	"opshub/internal/server/store"
)

func TestPostgresAgentHostAddressInventory(t *testing.T) {
	s := openTestPostgres(t)
	ctx := t.Context()
	u, err := s.CreateUser(ctx, "agent_inventory_fixture", "unused")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := s.CreateEnrollToken(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	legacy := store.HostInfo{Hostname: "fixture", IPAddrs: []string{"172.24.46.14"}}
	server, _, err := s.RegisterServer(ctx, token, legacy)
	if err != nil {
		t.Fatal(err)
	}
	host := legacy
	host.Capabilities = []string{"ip_discovery_v1"}
	host.Addresses = store.HostAddresses{LANIP: "172.24.46.14", PublicIP: "93.184.216.34", PublicIPSource: "imds"}
	if ok, err := s.BeginAgentHostInventory(ctx, server.ID, "default", "", "first", host, false); err != nil || !ok {
		t.Fatal("initial address observation", ok, err)
	}
	if ok, err := s.BeginAgentHostInventory(ctx, server.ID, "default", "first", "second", host, false); err != nil || !ok {
		t.Fatal("session rotation", ok, err)
	}
	none := host
	none.Addresses = store.HostAddresses{LANIP: "172.24.46.14"}
	if ok, err := s.UpdateAgentHostAddresses(ctx, server.ID, "default", "first", none); err != nil || ok {
		t.Fatal("superseded session wrote inventory", ok, err)
	}
	if ok, err := s.UpdateAgentHostAddresses(ctx, server.ID, "default", "second", none); err != nil || !ok {
		t.Fatal("current session could not clear EIP", ok, err)
	}
	got, err := s.GetServer(ctx, server.ID)
	if err != nil || got.PublicIPSource != "" || got.PublicIP != "" || got.LANIP != "172.24.46.14" || got.Host.IPAddrs[0] != "172.24.46.14" {
		t.Fatal("unexpected host_json projection", err)
	}
}
