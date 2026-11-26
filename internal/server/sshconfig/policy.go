package sshconfig

// This file is a pure candidate-policy check. It does not resolve, dial,
// authorize a session, read credentials, or establish an SSH connection.
import (
	"bytes"
	"context"
	"net/netip"
	"time"

	"golang.org/x/crypto/ssh"
)

type PolicyCode string

const (
	PolicyReady              PolicyCode = "candidate_ready"
	PolicyDenied             PolicyCode = "policy_denied"
	PolicyNotReady           PolicyCode = "not_ready"
	PolicyPinAbsent          PolicyCode = "pin_absent"
	PolicyPinInvalid         PolicyCode = "pin_invalid"
	PolicyPinMatched         PolicyCode = "pin_matched"
	PolicyPinMismatch        PolicyCode = "pin_mismatch"
	PolicyExpired            PolicyCode = "context_expired"
	PolicyCanceled           PolicyCode = "context_canceled"
	PolicyNetworkUnavailable PolicyCode = "network_unavailable"
	PolicyNotAttempted       PolicyCode = "not_attempted"
)

type TargetSnapshot struct {
	ServerID           string
	ConnectionRevision int64
	Host               string
	Port               int
	HostPublicKey      string
}
type ApprovedTarget struct {
	Target     TargetSnapshot
	AllowedIPs []netip.Addr
}
type DestinationPolicy struct {
	version string
	entries []ApprovedTarget
}
type PreparedTarget struct {
	version    string
	target     TargetSnapshot
	candidates []netip.Addr
	expires    time.Time
	original   context.Context
}

// Special-use and transition ranges are deliberately denied, even if listed.
// Only IPv4 is supported in this first policy component. IPv6 is not ready.
var deniedV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"), netip.MustParsePrefix("192.52.193.0/24"), netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/3"),
}

func policyAddress(a netip.Addr) bool {
	if !a.Is4() || a.Zone() != "" {
		return false
	}
	for _, p := range deniedV4 {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
func policyTarget(t TargetSnapshot) PolicyCode {
	if len(t.ServerID) != 16 || t.ConnectionRevision <= 0 || t.Port < 1 || t.Port > 65535 {
		return PolicyDenied
	}
	for _, c := range t.ServerID {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return PolicyDenied
		}
	}
	h, ok := canonicalHost(t.Host)
	if !ok || h != t.Host {
		return PolicyDenied
	}
	if t.HostPublicKey == "" {
		return PolicyPinAbsent
	}
	if _, e := parsePin(t.HostPublicKey); e != nil {
		return PolicyPinInvalid
	}
	return PolicyReady
}
func NewDestinationPolicy(version string, entries []ApprovedTarget) (*DestinationPolicy, PolicyCode) {
	if len(version) < 1 || len(version) > 64 || len(entries) > 128 {
		return nil, PolicyDenied
	}
	for _, c := range version {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return nil, PolicyDenied
		}
	}
	p := &DestinationPolicy{version: version}
	seen := map[string]bool{}
	for _, e := range entries {
		if c := policyTarget(e.Target); c != PolicyReady {
			return nil, c
		}
		if seen[e.Target.ServerID] || len(e.AllowedIPs) == 0 || len(e.AllowedIPs) > 16 {
			return nil, PolicyDenied
		}
		seen[e.Target.ServerID] = true
		ips := map[netip.Addr]bool{}
		for _, ip := range e.AllowedIPs {
			if !policyAddress(ip) || ips[ip] {
				return nil, PolicyDenied
			}
			ips[ip] = true
			if literal, err := netip.ParseAddr(e.Target.Host); err == nil && literal != ip {
				return nil, PolicyDenied
			}
		}
		p.entries = append(p.entries, ApprovedTarget{e.Target, append([]netip.Addr(nil), e.AllowedIPs...)})
	}
	return p, PolicyReady
}
func policyContext(ctx context.Context) (time.Time, PolicyCode) {
	if ctx == nil {
		return time.Time{}, PolicyNotReady
	}
	if ctx.Err() == context.DeadlineExceeded {
		return time.Time{}, PolicyExpired
	}
	if ctx.Err() != nil {
		return time.Time{}, PolicyCanceled
	}
	d, ok := ctx.Deadline()
	if !ok {
		return time.Time{}, PolicyNotReady
	}
	if !time.Now().Before(d) {
		return time.Time{}, PolicyExpired
	}
	return d, PolicyReady
}
func (p *DestinationPolicy) Prepare(ctx context.Context, t TargetSnapshot, candidates []netip.Addr) (*PreparedTarget, PolicyCode) {
	d, c := policyContext(ctx)
	if c != PolicyReady {
		return nil, c
	}
	if c = policyTarget(t); c != PolicyReady {
		return nil, c
	}
	if p == nil {
		return nil, PolicyDenied
	}
	if len(candidates) == 0 {
		return nil, PolicyNotReady
	}
	if len(candidates) > 16 {
		return nil, PolicyDenied
	}
	var entry *ApprovedTarget
	for i := range p.entries {
		if p.entries[i].Target == t {
			entry = &p.entries[i]
			break
		}
	}
	if entry == nil {
		return nil, PolicyDenied
	}
	seen := map[netip.Addr]bool{}
	for _, ip := range candidates {
		if !policyAddress(ip) || seen[ip] {
			return nil, PolicyDenied
		}
		seen[ip] = true
		allowed := false
		for _, a := range entry.AllowedIPs {
			if a == ip {
				allowed = true
			}
		}
		if !allowed {
			return nil, PolicyDenied
		}
	}
	if cap := time.Now().Add(time.Minute); cap.Before(d) {
		d = cap
	}
	return &PreparedTarget{p.version, t, append([]netip.Addr(nil), candidates...), d, ctx}, PolicyReady
}

// CheckPeer requires the caller's current policy and stored snapshot on every
// check. It does not fetch either from a database; stale inputs cannot prove
// current authorization. The original deadline cannot be extended by rechecking.
func (p *PreparedTarget) CheckPeer(ctx context.Context, current *DestinationPolicy, t TargetSnapshot, peer netip.AddrPort, key ssh.PublicKey) PolicyCode {
	if _, c := policyContext(ctx); c != PolicyReady {
		return c
	}
	if p == nil || current == nil {
		return PolicyDenied
	}
	if _, c := policyContext(p.original); c != PolicyReady {
		return c
	}
	if !time.Now().Before(p.expires) {
		return PolicyExpired
	}
	if current.version != p.version || t != p.target {
		return PolicyDenied
	}
	if _, c := current.Prepare(ctx, t, p.candidates); c != PolicyReady {
		return c
	}
	found := false
	for _, ip := range p.candidates {
		if ip == peer.Addr() && int(peer.Port()) == p.target.Port {
			found = true
		}
	}
	if !found {
		return PolicyDenied
	}
	pin, e := parsePin(t.HostPublicKey)
	if e != nil {
		return PolicyPinInvalid
	}
	if key == nil || key.Type() != ssh.KeyAlgoED25519 || !bytes.Equal(pin.Marshal(), key.Marshal()) {
		return PolicyPinMismatch
	}
	return PolicyPinMatched
}

type TransportObservation uint8

const (
	TransportNotAttempted TransportObservation = iota
	TransportUnavailable
)

// ClassifyTransport classifies only caller-supplied typed evidence, not an
// actual network attempt. No raw error or secret-bearing message is accepted.
func ClassifyTransport(ctx context.Context, o TransportObservation) PolicyCode {
	if _, c := policyContext(ctx); c != PolicyReady {
		return c
	}
	if o == TransportNotAttempted {
		return PolicyNotAttempted
	}
	if o == TransportUnavailable {
		return PolicyNetworkUnavailable
	}
	return PolicyNotReady
}
