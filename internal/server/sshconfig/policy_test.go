package sshconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"golang.org/x/crypto/ssh"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func policyFixture(t *testing.T) (TargetSnapshot, *DestinationPolicy, ssh.PublicKey) {
	t.Helper()
	k, e := ssh.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, 32)).Public())
	if e != nil {
		t.Fatal(e)
	}
	target := TargetSnapshot{"0123456789abcdef", 1, "example.test", 22, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))}
	p, c := NewDestinationPolicy("v1", []ApprovedTarget{{target, []netip.Addr{netip.MustParseAddr("8.8.8.8")}}})
	if c != PolicyReady {
		t.Fatal(c)
	}
	return target, p, k
}
func TestDestinationPolicyExactBinding(t *testing.T) {
	target, p, key := policyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ips := []netip.Addr{netip.MustParseAddr("8.8.8.8")}
	prepared, c := p.Prepare(ctx, target, ips)
	if c != PolicyReady {
		t.Fatal(c)
	}
	ips[0] = netip.MustParseAddr("1.1.1.1")
	peer := netip.MustParseAddrPort("8.8.8.8:22")
	if c = prepared.CheckPeer(ctx, p, target, peer, key); c != PolicyPinMatched {
		t.Fatal(c)
	}
	for _, peer := range []netip.AddrPort{netip.MustParseAddrPort("8.8.8.8:23"), netip.MustParseAddrPort("1.1.1.1:22")} {
		if prepared.CheckPeer(ctx, p, target, peer, key) != PolicyDenied {
			t.Fatal("peer accepted")
		}
	}
	for i := 0; i < 5; i++ {
		changed := target
		switch i {
		case 0:
			changed.ServerID = "fedcba9876543210"
		case 1:
			changed.ConnectionRevision++
		case 2:
			changed.Host = "other.test"
		case 3:
			changed.Port++
		case 4:
			changed.HostPublicKey = ""
		}
		if prepared.CheckPeer(ctx, p, changed, peer, key) != PolicyDenied {
			t.Fatal("changed target accepted", i)
		}
	}
	p2, _ := NewDestinationPolicy("v2", p.entries)
	if prepared.CheckPeer(ctx, p2, target, peer, key) != PolicyDenied {
		t.Fatal("policy revision")
	}
	p3, _ := NewDestinationPolicy("v1", []ApprovedTarget{{target, []netip.Addr{netip.MustParseAddr("1.1.1.1")}}})
	if prepared.CheckPeer(ctx, p3, target, peer, key) != PolicyDenied {
		t.Fatal("same version changed entry")
	}
	if prepared.CheckPeer(ctx, p, target, peer, nil) != PolicyPinMismatch {
		t.Fatal("absent peer")
	}
	other, _ := ssh.NewPublicKey(ed25519.NewKeyFromSeed(bytes32(1)).Public())
	if prepared.CheckPeer(ctx, p, target, peer, other) != PolicyPinMismatch {
		t.Fatal("wrong pin")
	}
	cancel()
	fresh, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	if prepared.CheckPeer(fresh, p, target, peer, key) != PolicyCanceled {
		t.Fatal("original cancellation bypass")
	}
}
func bytes32(v byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = v
	}
	return b
}
func TestDestinationPolicyDeniedAndCopy(t *testing.T) {
	target, _, _ := policyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, raw := range []string{"0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254", "168.63.129.16", "172.16.0.1", "192.168.0.1", "192.0.0.1", "192.0.2.1", "192.88.99.1", "192.31.196.1", "192.52.193.1", "192.175.48.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "255.255.255.255", "::1", "2001:4860:4860::8888", "::ffff:8.8.8.8"} {
		if _, c := NewDestinationPolicy("v1", []ApprovedTarget{{target, []netip.Addr{netip.MustParseAddr(raw)}}}); c != PolicyDenied {
			t.Fatal(raw, c)
		}
	}
	entries := []ApprovedTarget{{target, []netip.Addr{netip.MustParseAddr("8.8.8.8")}}}
	p, c := NewDestinationPolicy("v1", entries)
	if c != PolicyReady {
		t.Fatal(c)
	}
	entries[0].AllowedIPs[0] = netip.MustParseAddr("1.1.1.1")
	entries[0].Target.Host = "other.test"
	if _, c = p.Prepare(ctx, target, []netip.Addr{netip.MustParseAddr("8.8.8.8")}); c != PolicyReady {
		t.Fatal("alias", c)
	}
	empty, _ := NewDestinationPolicy("v1", nil)
	if _, c = empty.Prepare(ctx, target, []netip.Addr{netip.MustParseAddr("8.8.8.8")}); c != PolicyDenied {
		t.Fatal("default allow")
	}
	if _, c = p.Prepare(ctx, target, nil); c != PolicyNotReady {
		t.Fatal(c)
	}
	for _, ips := range [][]netip.Addr{{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")}, {netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("8.8.8.8")}} {
		if _, c = p.Prepare(ctx, target, ips); c != PolicyDenied {
			t.Fatal(c)
		}
	}
	target.HostPublicKey = ""
	if _, c = p.Prepare(ctx, target, nil); c != PolicyPinAbsent {
		t.Fatal(c)
	}
	target.HostPublicKey = "secret-canary"
	if _, c = p.Prepare(ctx, target, nil); c != PolicyPinInvalid {
		t.Fatal(c)
	}
}
func TestDestinationPolicyContextAndTransport(t *testing.T) {
	target, p, _ := policyFixture(t)
	if _, c := p.Prepare(context.Background(), target, nil); c != PolicyNotReady {
		t.Fatal(c)
	}
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if ClassifyTransport(expired, TransportUnavailable) != PolicyExpired {
		t.Fatal("expired")
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	for _, v := range []struct {
		o TransportObservation
		c PolicyCode
	}{{TransportNotAttempted, PolicyNotAttempted}, {TransportUnavailable, PolicyNetworkUnavailable}, {255, PolicyNotReady}} {
		if c := ClassifyTransport(ctx, v.o); c != v.c {
			t.Fatal(c)
		}
	}
}

func TestDestinationPolicyDeadlineAndKeyBounds(t *testing.T) {
	target, p, key := policyFixture(t)
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	ips := []netip.Addr{netip.MustParseAddr("8.8.8.8")}
	if _, c := p.Prepare(expired, target, ips); c != PolicyExpired {
		t.Fatal(c)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	start := time.Now()
	prepared, c := p.Prepare(ctx, target, ips)
	if c != PolicyReady {
		t.Fatal(c)
	}
	if prepared.expires.After(time.Now().Add(time.Minute)) || prepared.expires.Before(start) {
		t.Fatal("cap")
	}
	short, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	q, c := p.Prepare(short, target, ips)
	if c != PolicyReady {
		t.Fatal(c)
	}
	deadline, _ := short.Deadline()
	if q.expires.After(deadline) {
		t.Fatal("original deadline")
	}
	peer := netip.MustParseAddrPort("8.8.8.8:22")
	if prepared.CheckPeer(expired, p, target, peer, key) != PolicyExpired {
		t.Fatal("expired check context")
	}
	prepared.expires = time.Now().Add(-time.Second)
	if prepared.CheckPeer(ctx, p, target, peer, key) != PolicyExpired {
		t.Fatal("extended preparation")
	}
	prepared, _ = p.Prepare(ctx, target, ips)
	raw, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	other, e := ssh.NewPublicKey(&raw.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range []ssh.PublicKey{other, &ssh.Certificate{Key: key}} {
		if prepared.CheckPeer(ctx, p, target, peer, bad) != PolicyPinMismatch {
			t.Fatal("non-ed25519/certificate")
		}
	}
	literal := target
	literal.Host = "8.8.8.8"
	if _, c := NewDestinationPolicy("v1", []ApprovedTarget{{literal, []netip.Addr{netip.MustParseAddr("1.1.1.1")}}}); c != PolicyDenied {
		t.Fatal("literal entry mismatch")
	}
	lp, c := NewDestinationPolicy("v1", []ApprovedTarget{{literal, ips}})
	if c != PolicyReady {
		t.Fatal(c)
	}
	if _, c := lp.Prepare(ctx, literal, []netip.Addr{netip.MustParseAddr("1.1.1.1")}); c != PolicyDenied {
		t.Fatal("literal candidate mismatch")
	}
}
