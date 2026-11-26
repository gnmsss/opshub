package sysinfo

import (
	"context"
	"math"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/disk"

	agentv1 "opshub/gen/opshub/agent/v1"
)

const (
	diskMaxPartitions = 64
	diskMinInterval   = 500 * time.Millisecond
	diskMaxInterval   = 60 * time.Second
)

type diskIOCounter struct {
	readBytes  uint64
	writeBytes uint64
	readCount  uint64
	writeCount uint64
}

// ignoredFSTypes filters out pseudo, virtual, and container-overlay filesystems
// so only real physical/network mounted storage partitions are reported.
var ignoredFSTypes = map[string]bool{
	"autofs":          true,
	"binfmt_misc":     true,
	"bpf":             true,
	"cgroup":          true,
	"cgroup2":         true,
	"configfs":        true,
	"debugfs":         true,
	"devfs":           true,
	"devpts":          true,
	"devtmpfs":        true,
	"efivarfs":        true,
	"fuse.lxcfs":      true,
	"fuse.portal":     true,
	"fuse.snapfuse":   true,
	"fusectl":         true,
	"hugetlbfs":       true,
	"mqueue":          true,
	"nsfs":            true,
	"overlay":         true,
	"overlay2":        true,
	"proc":            true,
	"pstore":          true,
	"ramfs":           true,
	"rpc_pipefs":      true,
	"securityfs":      true,
	"selinuxfs":       true,
	"squashfs":        true,
	"sysfs":           true,
	"tmpfs":           true,
	"tracefs":         true,
	"vfat-pseudo":     true,
	"virtiofs-pseudo": true,
}

var ignoredMountPrefixes = []string{
	"/proc",
	"/sys",
	"/dev",
	"/run",
	"/snap",
	"/var/lib/docker",
	"/var/lib/containerd",
	"/var/lib/kubelet",
	"/System/Volumes/VM",
	"/System/Volumes/Preboot",
	"/System/Volumes/Update",
	"/System/Volumes/xarts",
	"/System/Volumes/iSCPreboot",
	"/System/Volumes/Hardware",
}

// IsPhysicalPartition reports whether a partition entry represents a real
// mounted filesystem worth monitoring (filtering out tmpfs/overlay/pseudo noise).
func IsPhysicalPartition(p disk.PartitionStat) bool {
	mp := strings.TrimSpace(p.Mountpoint)
	if mp == "" {
		return false
	}
	fsType := strings.ToLower(strings.TrimSpace(p.Fstype))
	if ignoredFSTypes[fsType] {
		return false
	}
	dev := strings.TrimSpace(p.Device)
	if dev == "" || strings.EqualFold(dev, "none") || strings.EqualFold(dev, "tmpfs") || strings.EqualFold(dev, "overlay") {
		return false
	}
	if strings.HasPrefix(dev, "/dev/loop") {
		return false
	}
	for _, pref := range ignoredMountPrefixes {
		if mp == pref || strings.HasPrefix(mp, pref+"/") {
			return false
		}
	}
	return true
}

// diskCounterKey resolves a block device path (e.g. /dev/sda1, /dev/nvme0n1p1)
// to its matching key in disk.IOCountersStat map, falling back to parent disk.
func diskCounterKey(device string, counters map[string]diskIOCounter) (string, bool) {
	if len(counters) == 0 || device == "" {
		return "", false
	}
	base := filepath.Base(device)
	if _, ok := counters[base]; ok {
		return base, true
	}
	if _, ok := counters[device]; ok {
		return device, true
	}
	// Resolve symlinks like /dev/mapper/... -> /dev/dm-0 when possible.
	if resolved, err := filepath.EvalSymlinks(device); err == nil {
		rbase := filepath.Base(resolved)
		if _, ok := counters[rbase]; ok {
			return rbase, true
		}
	}
	// Fallback: strip partition suffix (nvme0n1p1 -> nvme0n1, sda1 -> sda, disk3s1 -> disk3).
	if idx := strings.LastIndexByte(base, 'p'); idx > 0 && isAllDigits(base[idx+1:]) {
		parent := base[:idx]
		if _, ok := counters[parent]; ok {
			return parent, true
		}
	}
	if idx := strings.LastIndexByte(base, 's'); idx > 0 && strings.HasPrefix(base, "disk") && isAllDigits(base[idx+1:]) {
		parent := base[:idx]
		if _, ok := counters[parent]; ok {
			return parent, true
		}
	}
	trimmed := strings.TrimRight(base, "0123456789")
	if trimmed != "" && trimmed != base {
		if _, ok := counters[trimmed]; ok {
			return trimmed, true
		}
	}
	return "", false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func sanitizeRate(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

func (c *Collector) collectDiskMounts(ctx context.Context, m *agentv1.Metrics) {
	if c.source.partitions == nil || c.source.disk == nil {
		return
	}
	// Request all partitions (all=true) so Linux btrfs subvolume root mounts
	// (e.g. OrbStack, Fedora, Ubuntu btrfs, container VMs where mountinfo root != "/")
	// are NOT silently dropped by gopsutil, then filter via IsPhysicalPartition and
	// deduplicate cleanly so "/" is always captured without subvolume duplicates.
	parts, err := c.source.partitions(ctx, true)
	if err != nil || ctx.Err() != nil {
		return
	}

	var now time.Time
	if c.source.now != nil {
		now = c.source.now()
	} else {
		now = time.Now()
	}

	// Capture block device IO counters and compute monotonic per-device rates.
	var currentIO map[string]diskIOCounter
	if c.source.diskIO != nil {
		if stats, ioErr := c.source.diskIO(ctx); ioErr == nil && ctx.Err() == nil && len(stats) > 0 {
			currentIO = make(map[string]diskIOCounter, len(stats))
			for k, st := range stats {
				currentIO[k] = diskIOCounter{
					readBytes:  st.ReadBytes,
					writeBytes: st.WriteBytes,
					readCount:  st.ReadCount,
					writeCount: st.WriteCount,
				}
			}
		}
	}

	prevIO, prevAt := c.diskIOPrevious, c.diskIOAt
	if currentIO != nil {
		c.diskIOPrevious = currentIO
		c.diskIOAt = now
	}

	dt := now.Sub(prevAt)
	canComputeRate := prevIO != nil && currentIO != nil && dt >= diskMinInterval && dt <= diskMaxInterval

	// Sort candidate partitions by shortest mountpoint first so canonical mountpoints
	// like "/" win over redundant btrfs subvolume / bind-mount entries on the same device.
	sortedParts := make([]disk.PartitionStat, len(parts))
	copy(sortedParts, parts)
	sort.SliceStable(sortedParts, func(i, j int) bool {
		if len(sortedParts[i].Mountpoint) != len(sortedParts[j].Mountpoint) {
			return len(sortedParts[i].Mountpoint) < len(sortedParts[j].Mountpoint)
		}
		return sortedParts[i].Mountpoint < sortedParts[j].Mountpoint
	})

	seenMount := make(map[string]struct{}, len(sortedParts))
	seenDevMount := make(map[string]struct{}, len(sortedParts))
	seenBlockDev := make(map[string]struct{}, len(sortedParts))
	mounts := make([]*agentv1.DiskPartitionMetrics, 0, len(sortedParts))
	for _, p := range sortedParts {
		if len(mounts) >= diskMaxPartitions {
			break
		}
		if !IsPhysicalPartition(p) {
			continue
		}
		if _, dup := seenMount[p.Mountpoint]; dup {
			continue
		}
		devMountKey := p.Device + "\x00" + p.Mountpoint
		if _, dup := seenDevMount[devMountKey]; dup {
			continue
		}
		// Deduplicate btrfs subvolumes / file bind mounts backed by the same /dev/* block device
		// once its primary mountpoint (e.g. "/") is already recorded.
		if strings.HasPrefix(p.Device, "/dev/") {
			if _, dupDev := seenBlockDev[p.Device]; dupDev {
				continue
			}
		}
		usage, uerr := c.source.disk(ctx, p.Mountpoint)
		if uerr != nil || usage == nil || usage.Total == 0 || usage.Total > math.MaxInt64 || usage.Used > usage.Total {
			continue
		}
		seenMount[p.Mountpoint] = struct{}{}
		seenDevMount[devMountKey] = struct{}{}
		if strings.HasPrefix(p.Device, "/dev/") {
			seenBlockDev[p.Device] = struct{}{}
		}

		dpm := &agentv1.DiskPartitionMetrics{
			MountPoint:  p.Mountpoint,
			Device:      p.Device,
			FsType:      p.Fstype,
			TotalBytes:  usage.Total,
			UsedBytes:   usage.Used,
			InodesTotal: usage.InodesTotal,
			InodesUsed:  usage.InodesUsed,
		}
		if canComputeRate {
			if key, ok := diskCounterKey(p.Device, currentIO); ok {
				cur := currentIO[key]
				if old, hadOld := prevIO[key]; hadOld {
					secs := dt.Seconds()
					if cur.readBytes >= old.readBytes {
						dpm.ReadBytesRate = sanitizeRate(float64(cur.readBytes-old.readBytes) / secs)
					}
					if cur.writeBytes >= old.writeBytes {
						dpm.WriteBytesRate = sanitizeRate(float64(cur.writeBytes-old.writeBytes) / secs)
					}
					if cur.readCount >= old.readCount {
						dpm.ReadIops = sanitizeRate(float64(cur.readCount-old.readCount) / secs)
					}
					if cur.writeCount >= old.writeCount {
						dpm.WriteIops = sanitizeRate(float64(cur.writeCount-old.writeCount) / secs)
					}
				}
			}
		}
		mounts = append(mounts, dpm)
	}
	sort.Slice(mounts, func(i, j int) bool {
		return mounts[i].MountPoint < mounts[j].MountPoint
	})
	m.DiskMounts = mounts
}
