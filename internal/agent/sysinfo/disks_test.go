package sysinfo

import (
	"context"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	"google.golang.org/protobuf/proto"

	agentv1 "opshub/gen/opshub/agent/v1"
)

func TestCollector_MultiDiskInodesAndBlockIORates(t *testing.T) {
	now := time.Unix(1700000000, 0)
	ioStep := 0

	src := metricSource{
		now: func() time.Time { return now },
		cpu: func(context.Context) ([]float64, error) { return []float64{12.5}, nil },
		memory: func(context.Context) (*mem.VirtualMemoryStat, error) {
			return &mem.VirtualMemoryStat{Total: 16 << 30, Used: 4 << 30}, nil
		},
		partitions: func(context.Context, bool) ([]disk.PartitionStat, error) {
			return []disk.PartitionStat{
				{Device: "/dev/vda1", Mountpoint: "/", Fstype: "ext4"},
				{Device: "/dev/nvme0n1p1", Mountpoint: "/data", Fstype: "xfs"},
				{Device: "tmpfs", Mountpoint: "/run", Fstype: "tmpfs"},
				{Device: "overlay", Mountpoint: "/var/lib/docker/overlay2/abc", Fstype: "overlay"},
				{Device: "/dev/loop0", Mountpoint: "/snap/core/123", Fstype: "squashfs"},
			}, nil
		},
		disk: func(_ context.Context, mp string) (*disk.UsageStat, error) {
			switch mp {
			case "/":
				return &disk.UsageStat{Total: 50 << 30, Used: 10 << 30, InodesTotal: 3000000, InodesUsed: 120000}, nil
			case "/data":
				return &disk.UsageStat{Total: 500 << 30, Used: 200 << 30, InodesTotal: 10000000, InodesUsed: 450000}, nil
			default:
				return &disk.UsageStat{Total: 1 << 30, Used: 1 << 20}, nil
			}
		},
		diskIO: func(context.Context) (map[string]disk.IOCountersStat, error) {
			if ioStep == 0 {
				return map[string]disk.IOCountersStat{
					"vda1":    {Name: "vda1", ReadBytes: 1000, WriteBytes: 2000, ReadCount: 10, WriteCount: 20},
					"nvme0n1": {Name: "nvme0n1", ReadBytes: 10000, WriteBytes: 20000, ReadCount: 100, WriteCount: 200},
				}, nil
			}
			return map[string]disk.IOCountersStat{
				"vda1":    {Name: "vda1", ReadBytes: 1000 + 5*4096, WriteBytes: 2000 + 5*8192, ReadCount: 10 + 50, WriteCount: 20 + 100},
				"nvme0n1": {Name: "nvme0n1", ReadBytes: 10000 + 5*100000, WriteBytes: 20000 + 5*200000, ReadCount: 100 + 250, WriteCount: 200 + 500},
			}, nil
		},
	}

	c := newCollector(context.Background(), src)
	// First sample primes IO baseline.
	m1 := c.Collect(context.Background())
	if len(m1.GetDiskMounts()) != 2 {
		t.Fatalf("expected 2 physical mounts (/ and /data), got %d: %+v", len(m1.GetDiskMounts()), m1.GetDiskMounts())
	}
	if m1.GetDiskMounts()[0].GetMountPoint() != "/" || m1.GetDiskMounts()[1].GetMountPoint() != "/data" {
		t.Fatalf("unexpected mount order: %+v", m1.GetDiskMounts())
	}
	if m1.GetDiskMounts()[1].GetInodesTotal() != 10000000 || m1.GetDiskMounts()[1].GetInodesUsed() != 450000 {
		t.Fatalf("unexpected /data inodes: %+v", m1.GetDiskMounts()[1])
	}

	// Second sample after 5s computes monotonic IO throughput & IOPS (including nvme0n1p1 -> nvme0n1 fallback).
	now = now.Add(5 * time.Second)
	ioStep = 1
	m2 := c.Collect(context.Background())
	rootM := m2.GetDiskMounts()[0]
	dataM := m2.GetDiskMounts()[1]
	if rootM.GetReadBytesRate() != 4096 || rootM.GetWriteBytesRate() != 8192 || rootM.GetReadIops() != 10 || rootM.GetWriteIops() != 20 {
		t.Fatalf("unexpected / IO rates: %+v", rootM)
	}
	if dataM.GetReadBytesRate() != 100000 || dataM.GetWriteBytesRate() != 200000 || dataM.GetReadIops() != 50 || dataM.GetWriteIops() != 100 {
		t.Fatalf("unexpected /data IO rates: %+v", dataM)
	}

	// Verify protobuf wire round-trip of field 18 DiskPartitionMetrics!
	wire, err := proto.Marshal(m2)
	if err != nil {
		t.Fatalf("proto.Marshal Metrics: %v", err)
	}
	var decoded agentv1.Metrics
	if err := proto.Unmarshal(wire, &decoded); err != nil {
		t.Fatalf("proto.Unmarshal Metrics: %v", err)
	}
	if len(decoded.GetDiskMounts()) != 2 || decoded.GetDiskMounts()[1].GetMountPoint() != "/data" || decoded.GetDiskMounts()[1].GetReadIops() != 50 {
		t.Fatalf("protobuf round-trip lost DiskMounts: %+v", decoded.GetDiskMounts())
	}
}

func TestCollector_BtrfsSubvolumeRootAndDeduplication(t *testing.T) {
	var sawAllFlag bool
	src := metricSource{
		now:    func() time.Time { return time.Unix(1700000100, 0) },
		cpu:    func(context.Context) ([]float64, error) { return []float64{5.0}, nil },
		memory: func(context.Context) (*mem.VirtualMemoryStat, error) { return &mem.VirtualMemoryStat{Total: 8 << 30, Used: 2 << 30}, nil },
		partitions: func(_ context.Context, all bool) ([]disk.PartitionStat, error) {
			sawAllFlag = all
			if !all {
				// Simulate gopsutil Linux btrfs subvolume root behavior where all=false returns 0 entries!
				return nil, nil
			}
			return []disk.PartitionStat{
				// Redundant subvolume / bind mounts appearing BEFORE "/" on the same btrfs device
				{Device: "/dev/vdb1", Mountpoint: "/var/log/journal", Fstype: "btrfs"},
				{Device: "/dev/vdb1", Mountpoint: "/etc/resolv.conf", Fstype: "btrfs"},
				{Device: "/dev/vdb1", Mountpoint: "/", Fstype: "btrfs"},
				// Second real disk partition
				{Device: "/dev/vdb2", Mountpoint: "/data", Fstype: "xfs"},
				// Virtiofs host mount
				{Device: "mac-share", Mountpoint: "/mnt/mac", Fstype: "virtiofs"},
				// Pseudo filesystems that MUST be filtered out
				{Device: "proc", Mountpoint: "/proc", Fstype: "proc"},
				{Device: "tmpfs", Mountpoint: "/run", Fstype: "tmpfs"},
				{Device: "overlay", Mountpoint: "/var/lib/docker/overlay2/xyz", Fstype: "overlay"},
			}, nil
		},
		disk: func(_ context.Context, mp string) (*disk.UsageStat, error) {
			return &disk.UsageStat{Total: 100 << 30, Used: 25 << 30, InodesTotal: 1000000, InodesUsed: 50000}, nil
		},
	}

	c := newCollector(context.Background(), src)
	m := c.Collect(context.Background())
	if !sawAllFlag {
		t.Fatal("expected partitions(ctx, true) to be called for Linux btrfs subvolume visibility")
	}
	mounts := m.GetDiskMounts()
	if len(mounts) != 3 {
		t.Fatalf("expected 3 deduplicated mounts (/, /data, /mnt/mac), got %d: %+v", len(mounts), mounts)
	}
	if mounts[0].GetMountPoint() != "/" || mounts[0].GetFsType() != "btrfs" || mounts[0].GetDevice() != "/dev/vdb1" {
		t.Fatalf("expected btrfs root mount first, got %+v", mounts[0])
	}
	if mounts[1].GetMountPoint() != "/data" || mounts[2].GetMountPoint() != "/mnt/mac" {
		t.Fatalf("unexpected secondary mounts: %+v", mounts)
	}
}
