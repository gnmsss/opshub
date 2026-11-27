package hub

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"opshub/internal/platform/clientip"
)

type address string

func (a address) Network() string { return "tcp" }
func (a address) String() string  { return string(a) }

func TestConnectionAddressTrustBoundary(t *testing.T) {
	trusted, err := clientip.ParseTrustedProxies("127.0.0.1, ::1, 10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, socket, xff, real, want string
		mtls, directTLS               bool
	}{
		{name: "untrusted spoof", socket: "8.8.4.4:10", xff: "1.1.1.1", want: "8.8.4.4"},
		{name: "trusted chain", socket: "127.0.0.1:10", xff: "9.9.9.9, 8.8.8.8, 10.0.0.2", want: "8.8.8.8"},
		{name: "trusted real fallback", socket: "127.0.0.1:10", real: "8.8.8.8", want: "8.8.8.8"},
		{name: "no metadata", socket: "127.0.0.1:10"},
		{name: "ipv6 loopback", socket: "[::1]:10"},
		{name: "mapped loopback", socket: "[::ffff:127.0.0.1]:10"},
		{name: "forwarded loopback", socket: "127.0.0.1:10", xff: "127.0.0.2"},
		{name: "forwarded ipv6 loopback", socket: "127.0.0.1:10", xff: "::1"},
		{name: "malformed", socket: "127.0.0.1:10", xff: "not-an-ip", real: "8.8.8.8"},
		{name: "invalid socket", socket: "bad", xff: "8.8.8.8"},
		{name: "unspecified", socket: "0.0.0.0:10"},
		{name: "link local", socket: "169.254.1.1:10"},
		{name: "IPv6 external", socket: "[2606:4700:4700::1111]:10", want: "2606:4700:4700::1111"},
		{name: "native mTLS L4 spoof cannot supply provenance", socket: "127.0.0.1:10", xff: "8.8.8.8", real: "1.1.1.1", mtls: true},
		{name: "native TLS loopback rejects spoof without certificate", socket: "127.0.0.1:10", xff: "8.8.8.8", real: "1.1.1.1", directTLS: true},
		{name: "native TLS external peer", socket: "8.8.4.4:10", xff: "8.8.8.8", want: "8.8.4.4", directTLS: true},
		{name: "native mTLS direct peer", socket: "8.8.4.4:10", xff: "8.8.8.8", want: "8.8.4.4", mtls: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := &peer.Peer{Addr: address(tt.socket)}
			if tt.mtls || tt.directTLS {
				state := tls.ConnectionState{HandshakeComplete: true}
				if tt.mtls {
					state.PeerCertificates = []*x509.Certificate{{}}
				}
				p.AuthInfo = credentials.TLSInfo{State: state, CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity}}
			}
			ctx := peer.NewContext(context.Background(), p)
			md := metadata.MD{}
			if tt.xff != "" {
				md.Set("x-forwarded-for", tt.xff)
			}
			if tt.real != "" {
				md.Set("x-real-ip", tt.real)
			}
			ctx = metadata.NewIncomingContext(ctx, md)
			if got := remoteAddr(ctx, trusted); got != tt.want {
				t.Fatalf("got %q want %q", got, tt.want)
			}
			if tt.socket == "127.0.0.1:10" && socketPeer(ctx) != "127.0.0.1" {
				t.Fatal("diagnostic transport peer lost")
			}
		})
	}
	if got := remoteAddr(context.Background(), trusted); got != "" {
		t.Fatal(got)
	}
	ctx := metadata.NewIncomingContext(peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 10}}), metadata.Pairs("x-forwarded-for", "8.8.8.8"))
	if got := remoteAddr(ctx); got != "" {
		t.Fatalf("headers trusted without opt-in: %s", got)
	}
}
