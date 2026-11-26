package sysinfo

import (
	"context"
	"errors"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/dynamicpb"
	"math"
	a "opshub/gen/opshub/agent/v1"
	"reflect"
	"testing"
	"time"
)

func TestNetworkSyntheticSamples(t *testing.T) {
	now := time.Unix(1000, 0)
	delay := time.Duration(0)
	rows := []gnet.IOCountersStat{{Name: "lo", BytesRecv: 100, BytesSent: 200}, {Name: "synthetic0", BytesRecv: 100, BytesSent: 200}}
	var err error
	c := &Collector{source: metricSource{now: func() time.Time { return now }, network: func(context.Context) ([]gnet.IOCountersStat, error) { now = now.Add(delay); return rows, err }}}
	sample := func(want string, rx, tx float64) {
		t.Helper()
		m := &a.Metrics{}
		c.collectNetwork(context.Background(), m)
		if m.NetworkStatus != want || m.NetRxRate != rx || m.NetTxRate != tx {
			t.Fatalf("got %+v want %s %.1f %.1f", m, want, rx, tx)
		}
	}
	sample("unavailable", 0, 0)
	now = now.Add(5 * time.Second)
	sample("valid", 0, 0)
	rows[0].BytesRecv += 50
	rows[1].BytesSent += 100
	now = now.Add(5 * time.Second)
	sample("valid", 10, 20)
	// Aggregate grows, but one interface reset must still invalidate both rates.
	rows[0].BytesRecv = 1
	rows[1].BytesRecv = 1000
	now = now.Add(5 * time.Second)
	sample("unavailable", 0, 0)
	now = now.Add(5 * time.Second)
	sample("valid", 0, 0)
	rows[0].Name = "replacement"
	now = now.Add(5 * time.Second)
	sample("unavailable", 0, 0)
	now = now.Add(5 * time.Second)
	sample("valid", 0, 0)
	err = errors.New("synthetic")
	now = now.Add(5 * time.Second)
	sample("unavailable", 0, 0)
	err = nil
	now = now.Add(5 * time.Second)
	sample("unavailable", 0, 0)
	now = now.Add(5 * time.Second)
	sample("valid", 0, 0)
	for _, step := range []time.Duration{0, -time.Second, time.Millisecond, 16 * time.Second} {
		now = now.Add(step)
		sample("unavailable", 0, 0)
		now = now.Add(5 * time.Second)
		sample("valid", 0, 0)
	}
	delay = 2 * time.Second
	now = now.Add(5 * time.Second)
	sample("unavailable", 0, 0)
	delay = 0
	now = now.Add(5 * time.Second)
	sample("unavailable", 0, 0)
	now = now.Add(5 * time.Second)
	sample("valid", 0, 0)
	delay = -time.Second
	now = now.Add(5 * time.Second)
	sample("unavailable", 0, 0)
	delay = 0
	now = now.Add(5 * time.Second)
	sample("unavailable", 0, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.collectNetwork(ctx, &a.Metrics{})
	now = now.Add(5 * time.Second)
	sample("unavailable", 0, 0)
	// Snapshot owns a map, not the caller's mutable slice.
	before := c.networkPrevious["synthetic0"]
	rows[1].BytesRecv++
	if c.networkPrevious["synthetic0"] != before {
		t.Fatal("retained mutable source")
	}
}
func TestNetworkSnapshotBounds(t *testing.T) {
	for _, rows := range [][]gnet.IOCountersStat{nil, {{Name: "a"}, {Name: "a"}}, {{Name: ""}}, {{Name: "bad\n"}}, {{Name: "a", BytesRecv: math.MaxUint64}, {Name: "b", BytesRecv: 1}}, make([]gnet.IOCountersStat, 129)} {
		if _, _, _, ok := networkSnapshot(rows); ok {
			t.Fatal("invalid snapshot accepted")
		}
	}
	if _, rx, tx, ok := networkSnapshot([]gnet.IOCountersStat{{Name: "zero"}}); !ok || rx != 0 || tx != 0 {
		t.Fatal("zero valid snapshot")
	}
}
func TestNetworkWireCompatibility(t *testing.T) {
	fd := protodesc.ToFileDescriptorProto(a.File_opshub_agent_v1_agent_proto)
	for _, m := range fd.MessageType {
		if m.GetName() == "Metrics" {
			m.Field = m.Field[:14]
		}
	}
	old, e := protodesc.NewFile(fd, nil)
	if e != nil {
		t.Fatal(e)
	}
	desc := old.Messages().ByName("Metrics")
	newer := &a.Metrics{CpuStatus: "valid", NetworkStatus: "valid", NetRxRate: 0, NetTxRate: 10}
	b, e := proto.Marshal(newer)
	if e != nil {
		t.Fatal(e)
	}
	legacy := dynamicpb.NewMessage(desc)
	if e = proto.Unmarshal(b, legacy); e != nil || legacy.Get(desc.Fields().ByNumber(12)).String() != "valid" || len(legacy.GetUnknown()) == 0 {
		t.Fatal("legacy read", e)
	}
	b, _ = proto.Marshal(legacy)
	var round a.Metrics
	if e = proto.Unmarshal(b, &round); e != nil || !proto.Equal(newer, &round) {
		t.Fatal("retention", e)
	}
	legacy.SetUnknown(nil)
	b, _ = proto.Marshal(legacy)
	var fromOld a.Metrics
	if e = proto.Unmarshal(b, &fromOld); e != nil || fromOld.NetworkStatus != "" || fromOld.NetTxRate != 0 {
		t.Fatal("old writer", e)
	}
}
func TestNetworkRosterAndTimeBoundaries(t *testing.T) {
	now := time.Unix(1000, 0)
	delay := time.Duration(0)
	rows := []gnet.IOCountersStat{{Name: "a"}, {Name: "b"}}
	c := &Collector{source: metricSource{now: func() time.Time { return now }, network: func(context.Context) ([]gnet.IOCountersStat, error) { now = now.Add(delay); return rows, nil }}}
	sample := func(want string) {
		t.Helper()
		m := &a.Metrics{}
		c.collectNetwork(context.Background(), m)
		if m.NetworkStatus != want {
			t.Fatal(m)
		}
	}
	sample("unavailable")
	now = now.Add(time.Second)
	sample("valid")
	rows[0], rows[1] = rows[1], rows[0]
	now = now.Add(15 * time.Second)
	sample("valid")
	rows = append(rows, gnet.IOCountersStat{Name: "c"})
	now = now.Add(5 * time.Second)
	sample("unavailable")
	now = now.Add(5 * time.Second)
	sample("valid")
	rows = rows[:1]
	now = now.Add(5 * time.Second)
	sample("unavailable")
	now = now.Add(5 * time.Second)
	sample("valid")
	delay = time.Second
	now = now.Add(4 * time.Second)
	sample("valid")
	for _, name := range []string{string(make([]byte, 129)), string([]byte{0xff})} {
		if _, _, _, ok := networkSnapshot([]gnet.IOCountersStat{{Name: name}}); ok {
			t.Fatal("bad name")
		}
	}
}

func TestNetworkCollectedLast(t *testing.T) {
	var calls []string
	c := newCollector(context.Background(), metricSource{
		cpu: func(context.Context) ([]float64, error) { calls = append(calls, "cpu"); return []float64{0}, nil },
		memory: func(context.Context) (*mem.VirtualMemoryStat, error) {
			calls = append(calls, "memory")
			return &mem.VirtualMemoryStat{Total: 100}, nil
		},
		disk: func(context.Context, string) (*disk.UsageStat, error) {
			calls = append(calls, "disk")
			return &disk.UsageStat{Total: 100}, nil
		},
		extras: func(context.Context, *a.Metrics) { calls = append(calls, "extras") },
		network: func(context.Context) ([]gnet.IOCountersStat, error) {
			calls = append(calls, "network")
			return []gnet.IOCountersStat{{Name: "synthetic"}}, nil
		}, now: func() time.Time { return time.Unix(1000, 0) },
	})
	c.Collect(context.Background())
	if !reflect.DeepEqual(calls, []string{"cpu", "memory", "disk", "extras", "network"}) {
		t.Fatal(calls)
	}
}
