package sysinfo

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// Read the kernel route table. This requires no network connection or DNS.
func defaultRouteSources() []string {
	var sources []string
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rib, err := syscall.NetlinkRIB(unix.RTM_GETROUTE, family)
		if err != nil {
			continue
		}
		messages, err := syscall.ParseNetlinkMessage(rib)
		if err != nil {
			continue
		}
		var index int
		var primary netip.Addr
		best := ^uint32(0)
		for _, msg := range messages {
			// rtmsg: family, destination/source prefix lengths, table and type.
			if msg.Header.Type != unix.RTM_NEWROUTE || len(msg.Data) < unix.SizeofRtMsg ||
				msg.Data[0] != byte(family) || msg.Data[1] != 0 || msg.Data[2] != 0 ||
				msg.Data[4] != unix.RT_TABLE_MAIN || msg.Data[7] != unix.RTN_UNICAST {
				continue
			}
			attrs, err := syscall.ParseNetlinkRouteAttr(&msg)
			if err != nil {
				continue
			}
			var metric uint32
			var iface int
			var source netip.Addr
			for _, a := range attrs {
				switch {
				case a.Attr.Type == unix.RTA_OIF && len(a.Value) == 4:
					iface = int(binary.NativeEndian.Uint32(a.Value))
				case a.Attr.Type == unix.RTA_PRIORITY && len(a.Value) == 4:
					metric = binary.NativeEndian.Uint32(a.Value)
				case a.Attr.Type == unix.RTA_PREFSRC:
					source, _ = netip.AddrFromSlice(a.Value)
				}
			}
			if iface != 0 && (index == 0 || metric < best) {
				index, best, primary = iface, metric, source
			}
		}
		if primary.IsValid() {
			sources = append(sources, primary.Unmap().String())
			continue
		}
		iface, err := net.InterfaceByIndex(index)
		if err != nil || !hostInterface(*iface) {
			continue
		}
		// Without an explicit kernel preferred source, prioritize the
		// default route interface, then normal address order.
		for _, raw := range collectIPAddrs([]net.Interface{*iface}, func(i net.Interface) ([]net.Addr, error) { return i.Addrs() }) {
			ip, err := netip.ParseAddr(raw)
			if err == nil && ip.Is4() == (family == unix.AF_INET) {
				sources = append(sources, raw)
			}
		}
	}
	return sources
}
