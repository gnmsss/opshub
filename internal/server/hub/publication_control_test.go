package hub

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

type publicationTestClient struct {
	agentv1.AgentControlServiceClient
}

func TestVerifiedPublicationControlOnlyCurrentDirectTLS(t *testing.T) {
	ctx := t.Context()
	actualTLS := func(complete bool) context.Context {
		return peer.NewContext(ctx, &peer.Peer{AuthInfo: credentials.TLSInfo{
			State:          tls.ConnectionState{HandshakeComplete: complete},
			CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity},
		}})
	}
	if isDirectTLS(metadata.NewIncomingContext(ctx, metadata.Pairs("x-forwarded-proto", "https"))) ||
		isDirectTLS(actualTLS(false)) || !isDirectTLS(actualTLS(true)) {
		t.Fatal("TLS classification did not rely on peer transport")
	}
	s, err := store.Open(filepath.Join(t.TempDir(), "synthetic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u, err := s.CreateUser(ctx, "synthetic", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := s.CreateEnrollToken(ctx, u.ID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	host, _, err := s.RegisterServer(ctx, token, store.HostInfo{Hostname: "synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	h := New(s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	cl := &publicationTestClient{}
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	c := &conn{control: cl, controlLife: life, connectTLS: true, controlTLS: false}
	h.conns[host.ID] = c
	if got, err := h.Control(host.ID); err != nil || got != cl {
		t.Fatal("legacy control no longer works")
	}
	if _, _, err := h.VerifiedPublicationControl(host.ID); err == nil {
		t.Fatal("plaintext tunnel accepted")
	}
	c.controlTLS, c.connectTLS = true, false
	if _, _, err := h.VerifiedPublicationControl(host.ID); err == nil {
		t.Fatal("plaintext connection accepted")
	}
	c.connectTLS = true
	got, gotLife, err := h.VerifiedPublicationControl(host.ID)
	if err != nil || got != cl || gotLife != life {
		t.Fatal("wrong TLS generation returned")
	}
	cancel()
	if _, _, err := h.VerifiedPublicationControl(host.ID); err == nil {
		t.Fatal("retired transport accepted")
	}
}
