// Package sysinfo collects host information and metrics for the agent.
package sysinfo

import (
	"context"
	"math"
	"net"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/common/version"
)

func Host(ctx context.Context) *agentv1.HostInfo {
	h := &agentv1.HostInfo{
		Os:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		CpuCores:     uint32(runtime.NumCPU()),
		AgentVersion: version.Version,
		IpAddrs:      ipAddrs(),
		Capabilities: []string{"mtls"},
	}
	if info, err := host.InfoWithContext(ctx); err == nil {
		h.Hostname = info.Hostname
		h.Platform = info.Platform
		h.PlatformVersion = info.PlatformVersion
		h.KernelVersion = info.KernelVersion
		h.BootTime = int64(info.BootTime)
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		h.MemTotal = vm.Total
	}
	return h
}

// hostInterface excludes known container bridges and overlay/tunnel interfaces.
// Private address ranges are deliberately NOT excluded: cloud VPC NICs use them.
func hostInterface(iface net.Interface) bool {
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return false
	}
	name := strings.ToLower(iface.Name)
	if name == "lo" {
		return false
	}
	for _, prefix := range []string{"docker", "cilium", "weave", "lxcbr", "lxdbr", "incusbr", "kube-bridge", "nodelocaldns", "dummy", "utun", "br-", "veth", "cni", "flannel", "cali", "kube-ipvs", "virbr", "tun", "tap", "wg", "tailscale", "podman"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return true
}

func ipAddrs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	return collectIPAddrs(ifaces, func(iface net.Interface) ([]net.Addr, error) { return iface.Addrs() })
}

func collectIPAddrs(ifaces []net.Interface, addresses func(net.Interface) ([]net.Addr, error)) []string {
	unique := make(map[netip.Addr]struct{})
	for _, iface := range ifaces {
		if !hostInterface(iface) {
			continue
		}
		addrs, err := addresses(iface)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
				continue
			}
			unique[ip] = struct{}{}
		}
	}
	ips := make([]netip.Addr, 0, len(unique))
	for ip := range unique {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Compare(ips[j]) < 0 })
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

// Collector produces Metrics snapshots. CPU percent is computed between
// successive calls, so the first sample primes the counters.
type metricSource struct {
	network    func(context.Context) ([]gnet.IOCountersStat, error)
	now        func() time.Time
	cpu        func(context.Context) ([]float64, error)
	memory     func(context.Context) (*mem.VirtualMemoryStat, error)
	disk       func(context.Context, string) (*disk.UsageStat, error)
	partitions func(context.Context, bool) ([]disk.PartitionStat, error)
	diskIO     func(context.Context) (map[string]disk.IOCountersStat, error)
	extras     func(context.Context, *agentv1.Metrics)
}
type Collector struct {
	source          metricSource
	cpuReady        bool
	networkPrevious map[string]networkCounter
	networkAt       time.Time
	diskIOPrevious  map[string]diskIOCounter
	diskIOAt        time.Time
}

func NewCollector(ctx context.Context) *Collector {
	return newCollector(ctx, metricSource{
		cpu:        func(ctx context.Context) ([]float64, error) { return cpu.PercentWithContext(ctx, 0, false) },
		memory:     mem.VirtualMemoryWithContext,
		disk:       disk.UsageWithContext,
		partitions: disk.PartitionsWithContext,
		diskIO: func(ctx context.Context) (map[string]disk.IOCountersStat, error) {
			return disk.IOCountersWithContext(ctx)
		},
		extras:  collectExtras,
		network: func(ctx context.Context) ([]gnet.IOCountersStat, error) { return gnet.IOCountersWithContext(ctx, true) },
		now:     time.Now,
	})
}
func cpuUsable(p []float64, err error) bool {
	return err == nil && len(p) == 1 && !math.IsNaN(p[0]) && !math.IsInf(p[0], 0) && p[0] >= 0 && p[0] <= 100
}
func newCollector(ctx context.Context, source metricSource) *Collector {
	// This first sample is deliberately never emitted as valid. After a failed
	// prime (or any later failure), the next usable sample only re-primes.
	_ = ctx
	return &Collector{source: source}
}
func (c *Collector) Collect(ctx context.Context) *agentv1.Metrics {
	m := &agentv1.Metrics{CpuStatus: "unavailable", MemoryStatus: "unavailable", DiskStatus: "unavailable"}
	p, err := c.source.cpu(ctx)
	usable := cpuUsable(p, err) && ctx.Err() == nil
	if usable && c.cpuReady {
		m.CpuPercent = p[0]
		m.CpuStatus = "valid"
	}
	c.cpuReady = usable
	if vm, err := c.source.memory(ctx); err == nil && vm != nil && ctx.Err() == nil && vm.Total > 0 && vm.Total <= math.MaxInt64 && vm.Used <= vm.Total {
		m.MemUsed = vm.Used
		m.MemTotal = vm.Total
		m.MemoryStatus = "valid"
	}
	root := "/"
	if runtime.GOOS == "windows" {
		root = "C:\\"
	}
	if du, err := c.source.disk(ctx, root); err == nil && du != nil && ctx.Err() == nil && du.Total > 0 && du.Total <= math.MaxInt64 && du.Used <= du.Total {
		m.DiskUsed = du.Used
		m.DiskTotal = du.Total
		m.DiskStatus = "valid"
	}
	if c.source.extras != nil {
		c.source.extras(ctx, m)
	}
	c.collectNetwork(ctx, m)
	c.collectDiskMounts(ctx, m)
	return m
}

// Legacy load/uptime remain outside validity evidence.
func collectExtras(ctx context.Context, m *agentv1.Metrics) {
	if l, err := load.AvgWithContext(ctx); err == nil {
		m.Load1, m.Load5, m.Load15 = l.Load1, l.Load5, l.Load15
	}
	if up, err := host.UptimeWithContext(ctx); err == nil {
		m.Uptime = up
	}
}

func Now() int64 { return time.Now().UnixMilli() }
