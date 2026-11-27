package sysinfo

import (
	"context"
	"math/rand/v2"
	"net"
	"runtime"
	"slices"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/platform/clientip"
)

type AddressObservation struct {
	IPAddrs []string
	LANIP   string
	Public  string
	Source  string
}

func (a *AddressObservation) SetHost(host *agentv1.HostInfo) {
	if a != nil {
		host.IpAddrs = a.IPAddrs
		host.LanIp, host.PublicIp, host.PublicIpSource = a.LANIP, a.Public, a.Source
	}
}

func hostAddressNICs() AddressObservation {
	ifaces, err := net.Interfaces()
	if err != nil {
		return AddressObservation{}
	}
	return observeNICs(ifaces, func(iface net.Interface) ([]net.Addr, error) { return iface.Addrs() }, defaultRouteSources())
}

func observeNICs(ifaces []net.Interface, addrs func(net.Interface) ([]net.Addr, error), routeSources []string) AddressObservation {
	addresses := collectIPAddrs(ifaces, addrs)
	observation := AddressObservation{
		IPAddrs: addresses,
		LANIP:   clientip.PreferLAN(addresses, routeSources),
		Public:  clientip.PreferPublic(addresses),
	}
	if observation.Public != "" {
		observation.Source = "nic"
	}
	return observation
}

// PublicIPResolver rechecks local NICs independently of the IMDS cache.
type PublicIPResolver struct {
	local    func() AddressObservation
	metadata func(context.Context) metadataAddress
	now      func() time.Time
	last     *AddressObservation
	cached   metadataAddress
	retryAt  time.Time
	misses   int
}

func (s *PublicIPResolver) refresh(ctx context.Context) *AddressObservation {
	next := s.local()
	if next.Public == "" && s.metadata != nil {
		now := s.now()
		if !now.Before(s.retryAt) {
			s.cached = s.metadata(ctx)
			switch {
			case s.cached.ip != "":
				s.misses = 0
				s.retryAt = now.Add(10 * time.Minute)
			case s.cached.none:
				// A recognized instance may bind an EIP at any time.
				s.misses = 0
				s.retryAt = now.Add(5 * time.Minute)
			default:
				delays := [...]time.Duration{5 * time.Minute, 30 * time.Minute, 6 * time.Hour}
				s.retryAt = now.Add(delays[s.misses])
				s.misses = min(s.misses+1, len(delays)-1)
			}
		}
		if s.cached.ip != "" {
			next.Public, next.Source = s.cached.ip, "imds"
		}
	} else if next.Public != "" {
		// A later NIC removal must trigger a fresh lookup.
		s.retryAt, s.misses = time.Time{}, 0
	}
	if s.last != nil && s.last.LANIP == next.LANIP && s.last.Public == next.Public &&
		s.last.Source == next.Source && slices.Equal(s.last.IPAddrs, next.IPAddrs) {
		return nil
	}
	s.last = &next
	return s.last
}

// WatchHostAddresses publishes immutable changes without delaying the Agent
// connection or metrics. The stream sends only the latest dirty observation.
func WatchHostAddresses(ctx context.Context, disableIMDS bool, publish func(*AddressObservation)) {
	s := PublicIPResolver{local: hostAddressNICs, now: time.Now}
	if !disableIMDS && runtime.GOOS == "linux" {
		probe := metadataProbe{client: newMetadataClient(), provider: cloudProviderHint()}
		s.metadata = probe.observe
	}
	for ctx.Err() == nil {
		if next := s.refresh(ctx); next != nil && ctx.Err() == nil {
			publish(next)
		}
		timer := time.NewTimer(25*time.Second + rand.N(10*time.Second))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
