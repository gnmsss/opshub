package hub

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/platform/clientip"
	"opshub/internal/server/store"
)

func reportedHost(public string) *agentv1.HostInfo {
	host := &agentv1.HostInfo{LanIp: "172.24.46.14", IpAddrs: []string{"172.24.46.14"}, PublicIp: public,
		Capabilities: []string{clientip.HostAddressCapability}}
	if public != "" {
		host.PublicIpSource = "imds"
	}
	return host
}

func TestHostAddressesAcrossConnectionsAndQuiesce(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "host.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateUser(ctx, "owner", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := db.CreateEnrollToken(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server, _, err := db.RegisterServer(ctx, token, store.HostInfo{IPAddrs: []string{"172.24.46.14"}})
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h, sibling := New(db, logger), New(db, logger)
	open := func(h *Hub, hello *agentv1.HostInfo) *conn {
		row, err := db.GetServer(ctx, server.ID)
		if err != nil {
			t.Fatal(err)
		}
		c := &conn{ctx: ctx, cancel: func() {}, orgID: row.OrgID, hostInventory: newHostInventoryStream(row, hello)}
		h.conns[row.ID] = c
		h.syncHostInventory(row.ID, c, nil, true)
		return c
	}
	read := func() *store.Server {
		s, err := db.GetServer(ctx, server.ID)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	old := open(h, &agentv1.HostInfo{IpAddrs: []string{"172.24.46.14"}})
	if got := read(); got.PublicIP != "" || len(got.Host.IPAddrs) != 1 {
		t.Fatal("legacy inventory not accepted", got)
	}
	h.syncHostInventory(server.ID, old, reportedHost("8.8.8.8"), false)
	if read().PublicIP != "" {
		t.Fatal("accepted refresh from a connection without the addresses capability")
	}

	hello := reportedHost("93.184.216.34")
	first := open(h, hello)
	if got := read(); got.PublicIP != "93.184.216.34" || got.LANIP != "172.24.46.14" || got.Host.IPAddrs[0] == got.PublicIP {
		t.Fatal("hello address snapshot overwrote legacy NIC evidence", got)
	}
	imposter := reportedHost("127.0.0.1")
	imposter.LanIp = "8.8.8.8"
	h.syncHostInventory(server.ID, first, imposter, false)
	if got := read(); got.PublicIP != "" || got.LANIP != "" {
		t.Fatal("invalid inventory escaped validation", got)
	}
	h.syncHostInventory(server.ID, first, reportedHost("8.8.4.4"), false)
	if got := read(); got.PublicIP != "8.8.4.4" {
		t.Fatal("ordered heartbeat was dropped", got)
	}
	second := open(sibling, hello)
	h.syncHostInventory(server.ID, first, reportedHost("8.8.8.8"), false)
	if read().PublicIP != "93.184.216.34" {
		t.Fatal("old replica overwrote a new connection")
	}
	sibling.SetQuiesceWrites(true)
	none := reportedHost("")
	sibling.syncHostInventory(server.ID, second, none, false)
	if read().PublicIP != "93.184.216.34" {
		t.Fatal("quiesced hub wrote inventory")
	}
	sibling.SetQuiesceWrites(false)
	sibling.syncHostInventory(server.ID, second, nil, false)
	if got := read(); got.PublicIP != "" || got.PublicIPSource != "" || got.LANIP != "172.24.46.14" {
		t.Fatal("unbinding did not clear the address after thaw", got)
	}
}

func TestHostAddressesLegacyWireCompatibility(t *testing.T) {
	f := protodesc.ToFileDescriptorProto(agentv1.File_opshub_agent_v1_agent_proto)
	for _, m := range f.GetMessageType() {
		switch m.GetName() {
		case "HostInfo":
			m.Field = m.Field[:12]
		case "Heartbeat":
			m.Field = m.Field[:2]
		}
	}
	desc, err := protodesc.NewFile(f, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		message  proto.Message
		empty    proto.Message
		oldField protoreflect.Name
		newField protoreflect.Name
	}{
		{reportedHost("93.184.216.34"), &agentv1.HostInfo{}, "ip_addrs", "public_ip"},
		{&agentv1.Heartbeat{Timestamp: 123, Host: reportedHost("93.184.216.34")}, &agentv1.Heartbeat{}, "timestamp", "host"},
	} {
		d := desc.Messages().ByName(tc.message.ProtoReflect().Descriptor().Name())
		old := dynamicpb.NewMessage(d)
		wire, err := proto.Marshal(tc.message)
		if err != nil {
			t.Fatal(err)
		}
		if err = (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(wire, old); err != nil || !old.Has(d.Fields().ByName(tc.oldField)) {
			t.Fatalf("old decoder lost legacy fields: %v", err)
		}
		wire, err = proto.Marshal(old)
		if err != nil {
			t.Fatal(err)
		}
		if err = proto.Unmarshal(wire, tc.empty); err != nil || tc.empty.ProtoReflect().Has(tc.empty.ProtoReflect().Descriptor().Fields().ByName(tc.newField)) {
			t.Fatalf("new decoder invented an observation: %v", err)
		}
	}
}
