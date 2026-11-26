package hub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/metadata"
	"io"
	"log/slog"
	"opshub/internal/server/store"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSSHModeNeverAuthenticatesOrProvidesAgentControl(t *testing.T) {
	s, e := store.Open(filepath.Join(t.TempDir(), "mode.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	u, e := s.CreateUser(t.Context(), "tester", "hash")
	if e != nil {
		t.Fatal(e)
	}
	session, e := s.CreateSession(t.Context(), u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(pub)
	cfg := store.SSHConnection{ServerID: "0123456789abcdef", Name: "SSH", Host: "example.test", Port: 22, Username: "app", AuthType: "password", HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), EncryptedCredential: "synthetic-cipher"}
	if _, e = s.CreateSSHServer(t.Context(), u.ID, session, cfg); e != nil {
		t.Fatal(e)
	}
	h := New(s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("x-agent-id", cfg.ServerID, "x-agent-secret", "anything"))
	if _, e = h.authenticate(ctx); e == nil {
		t.Fatal("SSH authenticated as agent")
	}
	// Even an accidentally present map entry cannot expose an SSH control path.
	h.conns[cfg.ServerID] = &conn{ctx: context.Background()}
	if _, e = h.Control(cfg.ServerID); e != ErrOffline {
		t.Fatalf("mode not rejected: %v", e)
	}
	token, _, e := s.CreateEnrollToken(t.Context(), u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	agent, secret, e := s.RegisterServer(t.Context(), token, store.HostInfo{Hostname: "agent"})
	if e != nil {
		t.Fatal(e)
	}
	ctx = metadata.NewIncomingContext(t.Context(), metadata.Pairs("x-agent-id", agent.ID, "x-agent-secret", secret))
	if _, e = h.authenticate(ctx); e != nil {
		t.Fatalf("legacy agent rejected: %v", e)
	}
}
