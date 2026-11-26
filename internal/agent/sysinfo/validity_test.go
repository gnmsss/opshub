package sysinfo

import (
	"context"
	"errors"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/dynamicpb"
	"math"
	a "opshub/gen/opshub/agent/v1"
	"testing"
)

func TestSyntheticMetricValidity(t *testing.T) {
	ctx := context.Background()
	var cp = []float64{0}
	var ce error
	vm := &mem.VirtualMemoryStat{Total: 100, Used: 0}
	du := &disk.UsageStat{Total: 200, Used: 0}
	var me, de error
	source := metricSource{cpu: func(context.Context) ([]float64, error) { return cp, ce }, memory: func(context.Context) (*mem.VirtualMemoryStat, error) { return vm, me }, disk: func(context.Context, string) (*disk.UsageStat, error) { return du, de }}
	c := newCollector(ctx, source)
	if m := c.Collect(ctx); m.CpuStatus != "unavailable" || m.MemoryStatus != "valid" || m.DiskStatus != "valid" {
		t.Fatalf("first/valid zero %+v", m)
	}
	if m := c.Collect(ctx); m.CpuStatus != "valid" || m.CpuPercent != 0 {
		t.Fatal("valid zero")
	}
	for _, v := range []float64{math.NaN(), math.Inf(1), -1, 101} {
		cp = []float64{v}
		if m := c.Collect(ctx); m.CpuStatus != "unavailable" || m.CpuPercent != 0 {
			t.Fatal("bad CPU")
		}
		cp = []float64{42}
		if c.Collect(ctx).CpuStatus != "unavailable" {
			t.Fatal("must reprime")
		}
		if c.Collect(ctx).CpuStatus != "valid" {
			t.Fatal("recovered")
		}
	}
	for _, bad := range []int{0, 1, 2} {
		cp = nil
		ce = nil
		if bad == 1 {
			cp = []float64{1, 2}
		}
		if bad == 2 {
			ce = errors.New("synthetic")
		}
		if c.Collect(ctx).CpuStatus != "unavailable" {
			t.Fatal("bad source")
		}
		cp = []float64{0}
		ce = nil
		if c.Collect(ctx).CpuStatus != "unavailable" {
			t.Fatal("first after error")
		}
	}
	for _, n := range []uint64{0, math.MaxUint64} {
		vm.Total = n
		du.Total = n
		m := c.Collect(ctx)
		if m.MemoryStatus != "unavailable" || m.DiskStatus != "unavailable" || m.MemTotal != 0 || m.DiskTotal != 0 {
			t.Fatal("denominator")
		}
	}
	vm.Total = 1
	vm.Used = 2
	du.Total = 1
	du.Used = 2
	if m := c.Collect(ctx); m.MemoryStatus != "unavailable" || m.DiskStatus != "unavailable" {
		t.Fatal("used > total")
	}
	vm = nil
	du = nil
	me = errors.New("synthetic")
	de = me
	if m := c.Collect(ctx); m.MemoryStatus != "unavailable" || m.DiskStatus != "unavailable" {
		t.Fatal("source failure")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if c.Collect(cancelled).CpuStatus != "unavailable" {
		t.Fatal("cancel")
	}
}
func TestMetricWireRoundtrip(t *testing.T) {
	for _, state := range []string{"", "valid", "unavailable", "future"} {
		old := &a.Metrics{CpuPercent: 0, MemTotal: 100, DiskTotal: 100, CpuStatus: state, MemoryStatus: state, DiskStatus: state}
		b, e := proto.Marshal(old)
		if e != nil {
			t.Fatal(e)
		}
		var got a.Metrics
		if e = proto.Unmarshal(b, &got); e != nil || !proto.Equal(old, &got) {
			t.Fatal("wire", e)
		}
		if state == "" && len(b) != 4 {
			t.Fatal("legacy fields unexpectedly encoded", b)
		}
	}
}

func TestLegacyMetricDescriptorCompatibility(t *testing.T) {
	fd := protodesc.ToFileDescriptorProto(a.File_opshub_agent_v1_agent_proto)
	for _, m := range fd.MessageType {
		if m.GetName() == "Metrics" {
			m.Field = m.Field[:11]
		}
	}
	legacy, e := protodesc.NewFile(fd, nil)
	if e != nil {
		t.Fatal(e)
	}
	desc := legacy.Messages().ByName("Metrics")
	newer := &a.Metrics{CpuPercent: 0, MemTotal: 100, DiskTotal: 200, CpuStatus: "valid", MemoryStatus: "valid", DiskStatus: "valid"}
	wire, e := proto.Marshal(newer)
	if e != nil {
		t.Fatal(e)
	}
	old := dynamicpb.NewMessage(desc)
	if e = proto.Unmarshal(wire, old); e != nil {
		t.Fatal(e)
	}
	if old.Get(desc.Fields().ByNumber(3)).Uint() != 100 || len(old.GetUnknown()) == 0 {
		t.Fatal("old reader lost numeric or unknown fields")
	}
	round, e := proto.Marshal(old)
	if e != nil {
		t.Fatal(e)
	}
	var restored a.Metrics
	if e = proto.Unmarshal(round, &restored); e != nil || !proto.Equal(newer, &restored) {
		t.Fatal("unknown field retention", e)
	}
	old.SetUnknown(nil)
	round, e = proto.Marshal(old)
	if e != nil {
		t.Fatal(e)
	}
	var fromOld a.Metrics
	if e = proto.Unmarshal(round, &fromOld); e != nil || fromOld.CpuStatus != "" || fromOld.MemoryStatus != "" || fromOld.DiskStatus != "" || fromOld.MemTotal != 100 {
		t.Fatal("legacy writer", e)
	}
}
