package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"opshub/internal/server/hub"
	"opshub/internal/server/store"
)

func TestAgentInventoryTunnelObservationIsAuthenticatedAndAgentOnly(t *testing.T) {
	ctx := t.Context()
	a, user := auditFixture(t)
	a.hub = hub.New(a.store, a.log)
	session, err := a.store.CreateSession(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, _, err := a.store.CreateEnrollToken(ctx, user.ID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	agent, agentSecret, err := a.store.RegisterServer(ctx, enrollment, store.HostInfo{Hostname: "synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	cfg := store.SSHConnection{
		ServerID: "0123456789abcdef", Name: "synthetic SSH", Host: "not-in-inventory.example.test", Port: 22, Username: "synthetic",
		AuthType: "password", HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		EncryptedCredential: "must-not-appear-credential",
	}
	if _, err := a.store.CreateSSHServer(ctx, user.ID, session, cfg); err != nil {
		t.Fatal(err)
	}
	h := a.Handler()
	for _, token := range []string{"", "not-a-session"} {
		got := notificationTestRequest(h, "GET", "/api/servers", "", token, "")
		if got.Code != http.StatusUnauthorized || strings.Contains(got.Body.String(), "agent_control_tunnel_attached") {
			t.Fatal("unauthorized caller saw tunnel observation")
		}
	}
	got := notificationTestRequest(h, "GET", "/api/servers", "", session, "")
	if got.Code != http.StatusOK || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("expected uncached authenticated list", got.Code)
	}
	for _, forbidden := range []string{cfg.Host, cfg.HostPublicKey, cfg.EncryptedCredential, agentSecret, session, "control_life", "control_tls", "tunnel_id", "stream_addr"} {
		if strings.Contains(got.Body.String(), forbidden) {
			t.Fatal("GET disclosed credential/stream metadata")
		}
	}
	var rows []map[string]json.RawMessage
	if json.Unmarshal(got.Body.Bytes(), &rows) != nil || len(rows) != 2 {
		t.Fatal("unexpected inventory shape")
	}
	seen := map[string]bool{}
	for _, row := range rows {
		var id string
		if json.Unmarshal(row["id"], &id) != nil || seen[id] {
			t.Fatal("unbound/duplicate host")
		}
		seen[id] = true
		if id == agent.ID && string(row["agent_control_tunnel_attached"]) != "false" {
			t.Fatal("Agent should report no current observation")
		}
		if id == cfg.ServerID && (row["agent_control_tunnel_attached"] != nil || string(row["online"]) != "false") {
			t.Fatal("SSH got an Agent tunnel projection")
		}
	}
	if !seen[agent.ID] || !seen[cfg.ServerID] {
		t.Fatal("wrong target")
	}
}
