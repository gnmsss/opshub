package sysinfo

import (
	"net"
	"reflect"
	"testing"
)

func TestHostInterfaceFiltering(t *testing.T) {
	for _, name := range []string{"docker_gwbridge", "docker1", "cilium_host", "weave", "lxcbr0", "lxdbr0", "incusbr0", "kube-bridge", "nodelocaldns", "dummy0", "utun4", "lo", "docker0", "br-1234", "vethabc", "cni0", "flannel.1", "cali123", "kube-ipvs0", "virbr0", "tun0", "tap0", "wg0", "tailscale0", "podman0"} {
		t.Run(name, func(t *testing.T) {
			if hostInterface(net.Interface{Name: name, Flags: net.FlagUp}) {
				t.Fatalf("virtual interface %s admitted", name)
			}
		})
	}
	for _, name := range []string{"eth0", "ens5", "enp0s3", "Ethernet"} {
		if !hostInterface(net.Interface{Name: name, Flags: net.FlagUp}) {
			t.Fatalf("physical/cloud interface %s dropped", name)
		}
	}
	if hostInterface(net.Interface{Name: "eth0"}) || hostInterface(net.Interface{Name: "eth0", Flags: net.FlagUp | net.FlagLoopback}) {
		t.Fatal("down/loopback interface admitted")
	}
}

func TestCollectIPAddrsPreservesVPCAndNormalizes(t *testing.T) {
	fixtures := map[string][]string{
		"eth0":    {"172.24.46.14", "172.24.40.64", "::ffff:172.24.46.14", "2001:db8::2", "127.0.0.1", "::1", "0.0.0.0", "::", "169.254.1.1", "fe80::1", "224.0.0.1", "ff02::1"},
		"ens5":    {"10.0.0.2", "172.24.40.64", "2001:db8::1"},
		"docker0": {"172.17.0.1"}, "br-x": {"172.30.54.1"}, "lo": {"127.0.0.1"},
	}
	var interfaces []net.Interface
	for name := range fixtures {
		interfaces = append(interfaces, net.Interface{Name: name, Flags: net.FlagUp})
	}
	addresses := func(i net.Interface) ([]net.Addr, error) {
		var out []net.Addr
		for _, raw := range fixtures[i.Name] {
			out = append(out, &net.IPNet{IP: net.ParseIP(raw)})
		}
		return append(out, &net.UnixAddr{Name: "not-an-ip"}), nil
	}
	want := []string{"10.0.0.2", "172.24.40.64", "172.24.46.14", "2001:db8::1", "2001:db8::2"}
	for n := 0; n < 5; n++ {
		if got := collectIPAddrs(interfaces, addresses); !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
