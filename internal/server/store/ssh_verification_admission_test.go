package store

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/ssh"
	"net/netip"
	"opshub/internal/server/sshconfig"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func admissionFixture(t *testing.T) (*Store, *User, string, SSHConnection, *SSHVerificationScope) {
	t.Helper()
	s, u, token, c := sshFixture(t)
	if _, e := s.db.Exec(`UPDATE users SET username='deploy-operator' WHERE id=?`, u.ID); e != nil {
		t.Fatal(e)
	}
	c.Host = "8.8.8.8"
	row, e := s.CreateSSHServer(context.Background(), u.ID, token, c)
	if e != nil {
		t.Fatal(e)
	}
	target := sshconfig.TargetSnapshot{ServerID: row.ServerID, ConnectionRevision: row.Revision, Host: row.Host, Port: row.Port, HostPublicKey: row.HostPublicKey}
	ips := []netip.Addr{netip.MustParseAddr("8.8.8.8")}
	scope, e := NewSSHVerificationScope(u.ID, "test-v1", sshconfig.ApprovedTarget{Target: target, AllowedIPs: ips}, ips)
	if e != nil {
		t.Fatal(e)
	}
	return s, u, token, *row, scope
}
func TestSSHAdmissionTerminalReceipt(t *testing.T) {
	s, u, token, row, scope := admissionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	before, _ := s.ListAuditEntries(ctx, 0, 100)
	receipt, e := s.AdmitSSHVerification(ctx, scope, token, row.ServerID, row.Revision)
	if e != nil || receipt == nil {
		t.Fatal(e)
	}
	if receipt.Result != SSHVerificationEligibilityResult || receipt.RecordID < 1 || len(receipt.TargetDigest) != 64 || len(receipt.ScopeDigest) != 64 || receipt.CheckedAt <= 0 {
		t.Fatal(receipt)
	}
	var actor, rev int64
	var result, sd, td string
	if e = s.db.QueryRow(`SELECT actor_id,connection_revision,result,scope_digest,target_digest FROM ssh_verification_eligibility_records WHERE id=?`, receipt.RecordID).Scan(&actor, &rev, &result, &sd, &td); e != nil || actor != u.ID || rev != row.Revision || sd != receipt.ScopeDigest || td != receipt.TargetDigest || result != receipt.Result {
		t.Fatal(e)
	}
	after, _ := s.ListAuditEntries(ctx, 0, 100)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("generic audit changed")
	}
	raw, _ := json.Marshal(receipt)
	for _, secret := range []string{token, row.EncryptedCredential, row.HostPublicKey, row.Host} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("receipt leaked protected data")
		}
	}
	if _, e = s.db.Exec(`UPDATE ssh_verification_eligibility_records SET checked_at=checked_at+1`); e == nil {
		t.Fatal("mutable")
	}
}
func TestSSHAdmissionDenials(t *testing.T) {
	for _, kind := range []string{"nil_scope", "wrong_session", "revoked", "expired_session", "wrong_actor", "wrong_target", "wrong_revision", "target_changed", "scope_tampered", "saved_pin_changed", "no_deadline", "canceled_context", "expired_context"} {
		t.Run(kind, func(t *testing.T) {
			s, u, token, row, scope := admissionFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			id, rev := row.ServerID, row.Revision
			switch kind {
			case "nil_scope":
				scope = nil
			case "wrong_session":
				token = "fake"
			case "revoked":
				_, _ = s.db.Exec(`DELETE FROM sessions`)
			case "expired_session":
				_, _ = s.db.Exec(`UPDATE sessions SET expires_at=1`)
			case "wrong_actor":
				other, e := s.CreateUser(ctx, "other", "synthetic")
				if e != nil {
					t.Fatal(e)
				}
				token, e = s.CreateSession(ctx, other.ID, time.Hour)
				if e != nil {
					t.Fatal(e)
				}
			case "wrong_target":
				id = "0000000000000000"
			case "wrong_revision":
				rev++
			case "target_changed":
				_, e := s.db.Exec(`UPDATE ssh_connections SET revision=revision+1,host='1.1.1.1'`)
				if e != nil {
					t.Fatal(e)
				}
			case "scope_tampered":
				scope.target.HostPublicKey += "changed"
			case "saved_pin_changed":
				seed := make([]byte, 32)
				seed[0] = 1
				key, e := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed).Public())
				if e != nil {
					t.Fatal(e)
				}
				if _, e = s.db.Exec(`UPDATE ssh_connections SET revision=revision+1,host_public_key=? WHERE server_id=?`, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), row.ServerID); e != nil {
					t.Fatal(e)
				}
			case "canceled_context":
				cancel()
			case "no_deadline":
				ctx = context.Background()
			case "expired_context":
				expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
				defer stop()
				ctx = expired
			}
			_ = u
			r, e := s.AdmitSSHVerification(ctx, scope, token, id, rev)
			if r != nil || !errors.Is(e, ErrSSHAdmissionDenied) {
				t.Fatal(r, e)
			}
			var n int
			if e = s.db.QueryRow(`SELECT count(*) FROM ssh_verification_eligibility_records`).Scan(&n); e != nil || n != 0 {
				t.Fatal(n, e)
			}
		})
	}
}
func TestSSHAdmissionInsertRollbackAndScope(t *testing.T) {
	s, _, token, row, scope := admissionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	before, e := s.GetSSHConnection(ctx, row.ServerID)
	if e != nil {
		t.Fatal(e)
	}
	user, e := s.UserBySession(ctx, token)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Exec(`CREATE TRIGGER synthetic_receipt_failure BEFORE INSERT ON ssh_verification_eligibility_records BEGIN SELECT RAISE(ABORT,'synthetic-secret-error');END;`); e != nil {
		t.Fatal(e)
	}
	r, e := s.AdmitSSHVerification(ctx, scope, token, row.ServerID, row.Revision)
	if r != nil || e != ErrSSHAdmissionUnavailable {
		t.Fatal(r, e)
	}
	after, e := s.GetSSHConnection(ctx, row.ServerID)
	if e != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("target changed", e)
	}
	afterUser, e := s.UserBySession(ctx, token)
	if e != nil || !reflect.DeepEqual(user, afterUser) {
		t.Fatal("session changed", e)
	}
	var n int
	_ = s.db.QueryRow(`SELECT count(*) FROM ssh_verification_eligibility_records`).Scan(&n)
	if n != 0 {
		t.Fatal(n)
	}
	audits, e := s.ListAuditEntries(ctx, 0, 100)
	if e != nil || len(audits) != 0 {
		t.Fatal(e)
	}
	if _, e = s.db.Exec(`DROP TRIGGER synthetic_receipt_failure`); e != nil {
		t.Fatal(e)
	}
	if r, e = s.AdmitSSHVerification(ctx, scope, token, row.ServerID, row.Revision); e != nil || r == nil {
		t.Fatal("recovery fixture", e)
	}
	approved := sshconfig.ApprovedTarget{Target: scope.target, AllowedIPs: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	if _, e = NewSSHVerificationScope(0, "v1", approved, approved.AllowedIPs); e != ErrSSHAdmissionDenied {
		t.Fatal(e)
	}
	approved.Target.Host = "127.0.0.1"
	approved.AllowedIPs = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	if _, e = NewSSHVerificationScope(1, "v1", approved, approved.AllowedIPs); e != ErrSSHAdmissionDenied {
		t.Fatal(e)
	}
}

func TestSSHAdmissionMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	cut := -1
	for i, m := range migrations {
		if m == sshVerificationEligibilityMigration {
			cut = i
			break
		}
	}
	if cut < 0 {
		t.Fatal("missing migration")
	}
	for _, m := range migrations[:cut] {
		if _, e = db.Exec(m); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec(`CREATE TABLE schema_version(version INTEGER NOT NULL);INSERT INTO schema_version VALUES(?);INSERT INTO audit_entries(created_at,actor_id,username,action,target,http_status,outcome,finished_at) VALUES(1,1,'synthetic','kept','target',200,'response_recorded',2)`, cut); e != nil {
		t.Fatal(e)
	}
	db.Close()
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	audits, e := s.ListAuditEntries(context.Background(), 0, 100)
	if e != nil || len(audits) != 1 || audits[0].Action != "kept" || audits[0].Outcome != "response_recorded" || audits[0].FinishedAt != 2 {
		t.Fatal(audits, e)
	}
	var n int
	if e = s.db.QueryRow(`SELECT count(*) FROM ssh_verification_eligibility_records`).Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
}
