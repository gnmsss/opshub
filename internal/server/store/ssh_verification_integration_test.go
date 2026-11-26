package store

// Everything in this file, including the fixture ledger and dispatch
// transaction, is TEST ONLY. Production has no execution-claim interface.
import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"opshub/internal/server/secret"
	"opshub/internal/server/sshconfig"
)

type integrationPipe struct {
	net.Conn
	queue        chan []byte
	closed, done chan struct{}
	once         sync.Once
}

func newIntegrationPipe(c net.Conn) *integrationPipe {
	p := &integrationPipe{Conn: c, queue: make(chan []byte, 16), closed: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(p.done)
		for {
			select {
			case <-p.closed:
				return
			case b := <-p.queue:
				if _, e := c.Write(b); e != nil {
					p.Close()
					return
				}
			}
		}
	}()
	return p
}
func (p *integrationPipe) Write(b []byte) (int, error) {
	if len(b) > 64<<10 {
		return 0, errors.New("fixture buffer bound")
	}
	select {
	case <-p.closed:
		return 0, net.ErrClosed
	default:
	}
	v := append([]byte(nil), b...)
	select {
	case <-p.closed:
		return 0, net.ErrClosed
	case p.queue <- v:
		return len(b), nil
	default:
		return 0, errors.New("fixture queue full")
	}
}
func (p *integrationPipe) Close() error {
	p.once.Do(func() { close(p.closed); p.Conn.Close() })
	return nil
}
func integrationWait(t *testing.T, ch <-chan struct{}, name string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Errorf("fixture worker not finished: %s", name)
	}
}

func integrationVerify(t *testing.T, ctx context.Context, v sshconfig.Validated, password, scenario string, signer ssh.Signer) sshconfig.VerificationStatus {
	t.Helper()
	a, b := net.Pipe()
	client, server := newIntegrationPipe(a), newIntegrationPipe(b)
	done := make(chan struct{})
	defer func() {
		client.Close()
		server.Close()
		integrationWait(t, done, "server")
		integrationWait(t, client.done, "client pump")
		integrationWait(t, server.done, "server pump")
	}()
	if scenario == "wrong_pin" {
		seed := make([]byte, 32)
		seed[0] = 7
		var e error
		signer, e = ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
		if e != nil {
			t.Fatal(e)
		}
	}
	go func() {
		defer close(done)
		defer server.Close()
		_ = server.SetDeadline(time.Now().Add(2 * time.Second))
		if scenario == "deadline" {
			if _, e := bufio.NewReader(server).ReadString('\n'); e != nil {
				return
			}
			_ = client.SetDeadline(time.Now().Add(50 * time.Millisecond))
			_, _ = io.Copy(io.Discard, server)
			return
		}
		cfg := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if m.User() == "synthetic" && string(p) == "synthetic-integration-password" {
				return nil, nil
			}
			return nil, errors.New("fixture rejection")
		}}
		cfg.AddHostKey(signer)
		sc, _, _, e := ssh.NewServerConn(server, cfg)
		if e == nil {
			_ = sc.Wait()
			sc.Close()
		}
	}()
	return sshconfig.VerifyConnected(ctx, client, v, password)
}

type integrationFixture struct {
	s          *Store
	box        *secret.Box
	token      string
	row        SSHConnection
	scope      *SSHVerificationScope
	old        *SSHVerificationEligibility
	signer     ssh.Signer
	dispatches int
}

func newIntegrationFixture(t *testing.T) *integrationFixture {
	t.Helper()
	s := open(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	u, e := s.CreateUser(ctx, "fixture-operator", "synthetic-hash")
	if e != nil {
		t.Fatal(e)
	}
	token, e := s.CreateSession(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, 32)))
	if e != nil {
		t.Fatal(e)
	}
	box, e := secret.New(make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	id := RandomToken(8)
	cipher, e := box.EncryptBound(secret.Binding{Purpose: "opshub.ssh-connection.v1", ServerID: id, Revision: 1}, []byte("synthetic-integration-password"))
	if e != nil {
		t.Fatal(e)
	}
	row, e := s.CreateSSHServer(ctx, u.ID, token, SSHConnection{ServerID: id, Name: "fixture", Host: "8.8.8.8", Port: 22, Username: "synthetic", AuthType: "password", HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), EncryptedCredential: cipher})
	if e != nil {
		t.Fatal(e)
	}
	target := sshconfig.TargetSnapshot{ServerID: id, ConnectionRevision: 1, Host: row.Host, Port: row.Port, HostPublicKey: row.HostPublicKey}
	ips := []netip.Addr{netip.MustParseAddr("8.8.8.8")}
	scope, e := NewSSHVerificationScope(u.ID, "fixture-v1", sshconfig.ApprovedTarget{Target: target, AllowedIPs: ips}, ips)
	if e != nil {
		t.Fatal(e)
	}
	old, e := s.AdmitSSHVerification(ctx, scope, token, id, 1)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Exec(`CREATE TABLE fixture_ssh_execution(target_id TEXT PRIMARY KEY,old_record INTEGER NOT NULL,fresh_record INTEGER NOT NULL,state TEXT NOT NULL);`); e != nil {
		t.Fatal(e)
	}
	return &integrationFixture{s: s, box: box, token: token, row: *row, scope: scope, old: old, signer: signer}
}

// This is not a product executor. GetSSHConnection does NOT authorize reads.
// The test explicitly checks the real session before reading its synthetic
// encrypted credential, then rechecks authorization in a TEST-ONLY claim.
func (f *integrationFixture) run(t *testing.T, ctx context.Context, current *SSHVerificationScope, scenario string, betweenChecks func()) string {
	t.Helper()
	if current == nil || current.digest != f.old.ScopeDigest {
		return "fixture_blocked"
	}
	user, e := f.s.UserBySession(ctx, f.token)
	if e != nil || user.ID != current.actorID {
		return "fixture_blocked"
	}
	row, e := f.s.GetSSHConnection(ctx, f.row.ServerID)
	if e != nil || !reflect.DeepEqual(*row, f.row) {
		return "fixture_blocked"
	}
	plain, e := f.box.DecryptBound(secret.Binding{Purpose: "opshub.ssh-connection.v1", ServerID: row.ServerID, Revision: row.Revision}, row.EncryptedCredential)
	if e != nil {
		return "fixture_invalid"
	}
	defer clear(plain)
	v, e := sshconfig.Validate(row.Host, row.Port, row.Username, row.AuthType, row.HostPublicKey, string(plain))
	if e != nil {
		return "fixture_invalid"
	}
	fresh, e := f.s.AdmitSSHVerification(ctx, current, f.token, row.ServerID, row.Revision)
	if e != nil {
		return "fixture_blocked"
	}
	if betweenChecks != nil {
		betweenChecks()
	}
	tx, e := f.s.db.BeginTx(ctx, nil)
	if e != nil {
		return "fixture_blocked"
	}
	defer tx.Rollback()
	if sshWriter(ctx, tx) != nil || sshAuthorize(ctx, tx, current.actorID, f.token) != nil {
		return "fixture_blocked"
	}
	// TEST-ONLY execution boundary, not a new exported production permission API.
	now, e := scanSSHConnection(tx.QueryRowContext(ctx, `SELECT `+sshConnectionCols+` FROM ssh_connections c JOIN servers s ON s.id=c.server_id WHERE c.server_id=? AND s.mode='ssh'`, row.ServerID))
	if e != nil || !reflect.DeepEqual(*now, *row) || current.digest != f.old.ScopeDigest {
		return "fixture_blocked"
	}
	if _, c := current.policy.Prepare(ctx, current.target, current.candidates); c != sshconfig.PolicyReady {
		return "fixture_blocked"
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO fixture_ssh_execution VALUES(?,?,?,'fixture_intent')`, row.ServerID, f.old.RecordID, fresh.RecordID); e != nil {
		return "fixture_blocked"
	}
	if e = tx.Commit(); e != nil {
		return "fixture_unknown"
	}
	// A real product would need its own reviewed dispatch authorization/ledger.
	// This test does not eliminate the post-commit-to-dispatch revocation window.
	f.dispatches++
	status := integrationVerify(t, ctx, v, string(plain), scenario, f.signer)
	result := "fixture_" + string(status)
	receipt, e := f.s.db.ExecContext(ctx, `UPDATE fixture_ssh_execution SET state=? WHERE target_id=? AND state='fixture_intent'`, result, row.ServerID)
	if e != nil {
		return "fixture_unknown"
	}
	if n, e := receipt.RowsAffected(); e != nil || n != 1 {
		return "fixture_unknown"
	}
	return result
}

func TestSSHVerificationIntegrationFixture(t *testing.T) {
	cases := []struct {
		name, want string
		calls      int
	}{
		{"auth_closed", "fixture_authenticated_then_closed", 1}, {"wrong_pin", "fixture_pin_mismatch", 1}, {"deadline", "fixture_deadline_exceeded", 1},
		{"invalid_cipher", "fixture_invalid", 0}, {"revoked_old_receipt", "fixture_blocked", 0}, {"target_changed", "fixture_blocked", 0}, {"scope_changed", "fixture_blocked", 0}, {"missing_scope", "fixture_blocked", 0},
		{"window_revoked", "fixture_blocked", 0}, {"window_target_changed", "fixture_blocked", 0}, {"intent_failure", "fixture_blocked", 0}, {"receipt_failure", "fixture_unknown", 1}, {"receipt_zero_rows", "fixture_unknown", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newIntegrationFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			scope := f.scope
			exec := func(q string, args ...any) {
				t.Helper()
				if _, e := f.s.db.Exec(q, args...); e != nil {
					t.Fatal(e)
				}
			}
			var window func()
			switch tc.name {
			case "invalid_cipher":
				exec(`UPDATE ssh_connections SET revision=revision+1,encrypted_credential=?`, "synthetic-invalid-cipher")
				r, e := f.s.GetSSHConnection(ctx, f.row.ServerID)
				if e != nil {
					t.Fatal(e)
				}
				f.row = *r
			case "revoked_old_receipt":
				exec(`DELETE FROM sessions`)
			case "target_changed":
				exec(`UPDATE ssh_connections SET revision=revision+1,host='1.1.1.1'`)
			case "missing_scope":
				scope = nil
			case "scope_changed":
				ips := []netip.Addr{netip.MustParseAddr("8.8.8.8")}
				var e error
				scope, e = NewSSHVerificationScope(f.scope.actorID, "fixture-v2", sshconfig.ApprovedTarget{Target: f.scope.target, AllowedIPs: ips}, ips)
				if e != nil {
					t.Fatal(e)
				}
			case "window_revoked":
				window = func() { exec(`DELETE FROM sessions`) }
			case "window_target_changed":
				window = func() { exec(`UPDATE ssh_connections SET revision=revision+1,host='1.1.1.1'`) }
			case "intent_failure":
				exec(`CREATE TRIGGER fixture_insert_fail BEFORE INSERT ON fixture_ssh_execution BEGIN SELECT RAISE(ABORT,'synthetic secret failure');END;`)
			case "receipt_zero_rows":
				exec(`CREATE TRIGGER fixture_receipt_ignore BEFORE UPDATE ON fixture_ssh_execution BEGIN SELECT RAISE(IGNORE);END;`)
			case "receipt_failure":
				exec(`CREATE TRIGGER fixture_receipt_fail BEFORE UPDATE ON fixture_ssh_execution BEGIN SELECT RAISE(ABORT,'synthetic secret failure');END;`)
			}
			got := f.run(t, ctx, scope, tc.name, window)
			if got != tc.want || f.dispatches != tc.calls {
				t.Fatal(got, tc.want, f.dispatches)
			}
			if tc.name == "receipt_failure" || tc.name == "receipt_zero_rows" {
				var state string
				if e := f.s.db.QueryRow(`SELECT state FROM fixture_ssh_execution`).Scan(&state); e != nil || state != "fixture_intent" {
					t.Fatal(state, e)
				}
				if got = f.run(t, ctx, scope, tc.name, nil); got != "fixture_blocked" || f.dispatches != 1 {
					t.Fatal("redispatch", got, f.dispatches)
				}
			}
			var rows int
			if e := f.s.db.QueryRow(`SELECT count(*) FROM fixture_ssh_execution`).Scan(&rows); e != nil || rows != tc.calls {
				t.Fatal("intent count", rows, e)
			}
			if tc.calls == 1 {
				var state string
				if e := f.s.db.QueryRow(`SELECT state FROM fixture_ssh_execution WHERE target_id=?`, f.row.ServerID).Scan(&state); e != nil {
					t.Fatal(e)
				}
				wantState := tc.want
				if tc.want == "fixture_unknown" {
					wantState = "fixture_intent"
				}
				if state != wantState {
					t.Fatal("persisted outcome", state, wantState)
				}
			}
			var audits int
			if e := f.s.db.QueryRow(`SELECT count(*) FROM audit_entries`).Scan(&audits); e != nil || audits != 0 {
				t.Fatal("generic audit polluted", audits, e)
			}
			var oldResult string
			if e := f.s.db.QueryRow(`SELECT result FROM ssh_verification_eligibility_records WHERE id=?`, f.old.RecordID).Scan(&oldResult); e != nil || oldResult != SSHVerificationEligibilityResult {
				t.Fatal("old eligibility changed", e)
			}
		})
	}
}
