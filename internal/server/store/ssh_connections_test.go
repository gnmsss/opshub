package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/ssh"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func sshFixture(t *testing.T) (*Store, *User, string, SSHConnection) {
	t.Helper()
	s := open(t)
	ctx := context.Background()
	u, e := s.CreateUser(ctx, "admin", "synthetic")
	if e != nil {
		t.Fatal(e)
	}
	token, e := s.CreateSession(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	pub, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	key, e := ssh.NewPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	return s, u, token, SSHConnection{ServerID: RandomToken(8), Name: "合成 SSH", Host: "192.0.2.10", Port: 22, Username: "root", AuthType: "password", HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), EncryptedCredential: "encrypted-synthetic-canary"}
}
func TestSSHConnectionLifecycleAndAgentSeparation(t *testing.T) {
	s, u, token, c := sshFixture(t)
	ctx := context.Background()
	r, e := s.CreateSSHServer(ctx, u.ID, token, c)
	if e != nil {
		t.Fatal(e)
	}
	if r.Revision != 1 || r.CreatedAt == 0 || r.UpdatedAt != r.CreatedAt {
		t.Fatal(r)
	}
	srv, e := s.GetServer(ctx, c.ServerID)
	if e != nil || srv.Mode != "ssh" || srv.SecretHash != "" || srv.LastSeenAt != nil {
		t.Fatal(srv, e)
	}
	if e = s.RenameServer(ctx, c.ServerID, "bypass"); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
	if e = s.DeleteServer(ctx, c.ServerID); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
	if e = s.UpdateServerHost(ctx, c.ServerID, HostInfo{Hostname: "bypass"}); e != nil {
		t.Fatal(e)
	}
	if e = s.TouchServer(ctx, c.ServerID); e != nil {
		t.Fatal(e)
	}
	srv, e = s.GetServer(ctx, c.ServerID)
	if e != nil || srv.Name != c.Name || srv.Host.Hostname != "" || srv.LastSeenAt != nil {
		t.Fatal("agent path changed SSH", srv, e)
	}
	for _, q := range []string{`UPDATE servers SET mode='agent' WHERE id=?`, `UPDATE servers SET secret_hash='agent-secret' WHERE id=?`} {
		if _, e = s.db.Exec(q, c.ServerID); e == nil {
			t.Fatal("mode/secret mutation", q)
		}
	}
	rows, e := s.ListSSHConnections(ctx)
	if e != nil || len(rows) != 1 {
		t.Fatal(rows, e)
	}
	raw, e := json.Marshal(rows)
	if e != nil || strings.Contains(string(raw), "encrypted") || strings.Contains(string(raw), c.EncryptedCredential) {
		t.Fatal("cipher leaked", string(raw), e)
	}
	c.Name = "修改后的名称"
	c.Host = "example.test"
	c.EncryptedCredential = "new-cipher"
	r, e = s.UpdateSSHServer(ctx, u.ID, token, 1, c)
	if e != nil || r.Revision != 2 || r.Name != c.Name {
		t.Fatal(r, e)
	}
	if _, e = s.UpdateSSHServer(ctx, u.ID, token, 1, c); !errors.Is(e, ErrSSHConflict) {
		t.Fatal("stale update", e)
	}
	if e = s.DeleteSSHServer(ctx, c.ServerID, 1, u.ID, token); !errors.Is(e, ErrSSHConflict) {
		t.Fatal("stale delete", e)
	}
	if e = s.DeleteSSHServer(ctx, c.ServerID, 2, u.ID, token); e != nil {
		t.Fatal(e)
	}
	if _, e = s.GetSSHConnection(ctx, c.ServerID); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
	if _, e = s.GetServer(ctx, c.ServerID); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
	et, _, e := s.CreateEnrollToken(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	agent, secret, e := s.RegisterServer(ctx, et, HostInfo{Hostname: "agent"})
	if e != nil || agent.Mode != "agent" || secret == "" {
		t.Fatal(agent, e)
	}
	if e = s.RenameServer(ctx, agent.ID, "renamed"); e != nil {
		t.Fatal(e)
	}
	if e = s.DeleteServer(ctx, agent.ID); e != nil {
		t.Fatal(e)
	}
}
func TestSSHConnectionSessionRevocationAndOwner(t *testing.T) {
	s, u, token, c := sshFixture(t)
	ctx := context.Background()
	other, e := s.CreateUser(ctx, "other", "synthetic")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CreateSSHServer(ctx, other.ID, token, c); !errors.Is(e, ErrSSHForbidden) {
		t.Fatal(e)
	}
	expired, e := s.CreateSession(ctx, u.ID, -time.Second)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CreateSSHServer(ctx, u.ID, expired, c); !errors.Is(e, ErrSSHForbidden) {
		t.Fatal(e)
	}
	if _, e = s.CreateSSHServer(ctx, u.ID, token, c); e != nil {
		t.Fatal(e)
	}
	if e = s.DeleteSession(ctx, token); e != nil {
		t.Fatal(e)
	}
	if _, e = s.UpdateSSHServer(ctx, u.ID, token, 1, c); !errors.Is(e, ErrSSHForbidden) {
		t.Fatal(e)
	}
	if e = s.DeleteSSHServer(ctx, c.ServerID, 1, u.ID, token); !errors.Is(e, ErrSSHForbidden) {
		t.Fatal(e)
	}
	got, e := s.GetSSHConnection(ctx, c.ServerID)
	if e != nil || got.Revision != 1 {
		t.Fatal(got, e)
	}
}
func TestSSHConnectionValidation(t *testing.T) {
	s, u, token, c := sshFixture(t)
	for name, modify := range map[string]func(*SSHConnection){"name_long": func(v *SSHConnection) { v.Name = strings.Repeat("字", 22) }, "name_control": func(v *SSHConnection) { v.Name = "name\n" }, "scheme": func(v *SSHConnection) { v.Host = "ssh://example.test" }, "zone": func(v *SSHConnection) { v.Host = "fe80::1%en0" }, "bracket": func(v *SSHConnection) { v.Host = "[::1]" }, "hostport": func(v *SSHConnection) { v.Host = "example.test:22" }, "user_shell": func(v *SSHConnection) { v.Username = "root;id" }, "user_dollar": func(v *SSHConnection) { v.Username = "user$" }, "empty_cipher": func(v *SSHConnection) { v.EncryptedCredential = "" }, "key_comment": func(v *SSHConnection) { v.HostPublicKey += " comment" }, "key_options": func(v *SSHConnection) { v.HostPublicKey = "no-pty " + v.HostPublicKey }, "two_keys": func(v *SSHConnection) { v.HostPublicKey += "\n" + v.HostPublicKey }, "bad_id": func(v *SSHConnection) { v.ServerID = "bad/id" }, "empty_id": func(v *SSHConnection) { v.ServerID = "" }} {
		t.Run(name, func(t *testing.T) {
			v := c
			modify(&v)
			if _, e := s.CreateSSHServer(context.Background(), u.ID, token, v); !errors.Is(e, ErrInvalidSSHConnection) {
				t.Fatal(e)
			}
		})
	}
	// Both legacy 16-hex IDs and 26-char ULIDs must be accepted.
	ulidConn := c
	ulidConn.ServerID = "01JDX9M2N4P6Q8R0S2T4V6W8XZ"
	if _, e := s.CreateSSHServer(context.Background(), u.ID, token, ulidConn); e != nil {
		t.Fatalf("expected 26-char ULID server_id to be accepted, got %v", e)
	}
}
func TestSSHConnectionAtomicRollbackAndCAS(t *testing.T) {
	s, u, token, c := sshFixture(t)
	ctx := context.Background()
	if _, e := s.db.Exec(`CREATE TRIGGER synthetic_ssh_create BEFORE INSERT ON ssh_connections BEGIN SELECT RAISE(ABORT,'synthetic failed');END`); e != nil {
		t.Fatal(e)
	}
	if _, e := s.CreateSSHServer(ctx, u.ID, token, c); e == nil {
		t.Fatal("failed create accepted")
	}
	if _, e := s.GetServer(ctx, c.ServerID); !errors.Is(e, ErrNotFound) {
		t.Fatal("orphan server", e)
	}
	if _, e := s.db.Exec(`DROP TRIGGER synthetic_ssh_create`); e != nil {
		t.Fatal(e)
	}
	if _, e := s.CreateSSHServer(ctx, u.ID, token, c); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec(`CREATE TRIGGER synthetic_ssh_update BEFORE UPDATE OF name ON servers BEGIN SELECT RAISE(ABORT,'synthetic failed');END`); e != nil {
		t.Fatal(e)
	}
	changed := c
	changed.Name = "new"
	changed.EncryptedCredential = "replacement"
	if _, e := s.UpdateSSHServer(ctx, u.ID, token, 1, changed); e == nil {
		t.Fatal("failed update accepted")
	}
	got, e := s.GetSSHConnection(ctx, c.ServerID)
	if e != nil || got.Name != c.Name || got.EncryptedCredential != c.EncryptedCredential || got.Revision != 1 {
		t.Fatal("partial update", got, e)
	}
	if _, e = s.db.Exec(`DROP TRIGGER synthetic_ssh_update`); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := s.UpdateSSHServer(ctx, u.ID, token, 1, changed); results <- e }()
	}
	wg.Wait()
	close(results)
	success := 0
	for e := range results {
		if e == nil {
			success++
		} else if !errors.Is(e, ErrSSHConflict) {
			t.Fatal(e)
		}
	}
	if success != 1 {
		t.Fatal(success)
	}
	if _, e = s.db.Exec(`CREATE TRIGGER synthetic_ssh_delete BEFORE DELETE ON ssh_connections BEGIN SELECT RAISE(ABORT,'synthetic failed');END`); e != nil {
		t.Fatal(e)
	}
	if e = s.DeleteSSHServer(ctx, c.ServerID, 2, u.ID, token); e == nil {
		t.Fatal("failed delete accepted")
	}
	if _, e = s.GetSSHConnection(ctx, c.ServerID); e != nil {
		t.Fatal("partial delete", e)
	}
}
func TestSSHConnectionMigrationPreservesLegacyAgent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	at := -1
	for i, m := range migrations {
		if m == sshConnectionsMigration {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatal("migration not registered")
	}
	for _, m := range migrations[:at] {
		if _, e = db.Exec(m); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec(`CREATE TABLE schema_version(version INTEGER NOT NULL);INSERT INTO schema_version VALUES(?);INSERT INTO servers(id,name,secret_hash,host_json,created_at,last_seen_at) VALUES('legacy','old agent','hashed-secret','{"hostname":"kept"}',123,456);INSERT INTO metrics(server_id,ts,cpu,mem_used,mem_total,disk_used,disk_total,load1,load5,load15,net_rx_rate,net_tx_rate) VALUES('legacy',120,12.5,1,2,3,4,0,0,0,5,6)`, at); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	r, e := s.GetServer(context.Background(), "legacy")
	if e != nil || r.Mode != "agent" || r.SecretHash != "hashed-secret" || r.Host.Hostname != "kept" || r.CreatedAt != 123 || r.LastSeenAt == nil || *r.LastSeenAt != 456 {
		t.Fatal(r, e)
	}
	list, e := s.ListSSHConnections(context.Background())
	if e != nil || len(list) != 0 {
		t.Fatal(list, e)
	}
	var count int
	var cpu float64
	if e = s.db.QueryRow(`SELECT count(*),max(cpu) FROM metrics WHERE server_id='legacy'`).Scan(&count, &cpu); e != nil || count != 1 || cpu != 12.5 {
		t.Fatal(count, cpu, e)
	}
}
