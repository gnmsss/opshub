package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const nsHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func nsFixture(t *testing.T) (*Store, *User, string, string) {
	t.Helper()
	s := open(t)
	u, e := s.CreateUser(t.Context(), "native-admin", "synthetic")
	if e != nil {
		t.Fatal(e)
	}
	token, e := s.CreateSession(t.Context(), u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	id := RandomToken(8)
	if _, e = s.db.Exec("INSERT INTO servers(id,name,secret_hash,created_at,mode) VALUES(?,?,?,1,'agent')", id, "test", "secret-hash"); e != nil {
		t.Fatal(e)
	}
	return s, u, token, id
}
func nsAudit(t *testing.T, s *Store, u *User, id string, prepare bool) int64 {
	t.Helper()
	action := "POST /api/servers/{id}/web/env"
	if prepare {
		action = "POST /api/servers/{id}/web/native-setup/prepare"
	}
	n, e := s.StartAuditEntry(t.Context(), u, action, id)
	if e != nil {
		t.Fatal(e)
	}
	return n
}
func nsPrepare(t *testing.T, s *Store, u *User, token, id string) (*NativeSetupAttempt, string) {
	t.Helper()
	r, k, e := s.PrepareNativeSetup(t.Context(), u.ID, token, nsAudit(t, s, u, id, true), id, nsHash, 80, 443, "/opt/native")
	if e != nil {
		t.Fatal(e)
	}
	if e = s.FinishAuditEntry(t.Context(), r.PrepareAuditID, 200); e != nil {
		t.Fatal(e)
	}
	return r, k
}
func nsClaim(t *testing.T, s *Store, u *User, session, id string, r *NativeSetupAttempt, k string) *NativeSetupAttempt {
	t.Helper()
	a := nsAudit(t, s, u, id, false)
	r, e := s.ClaimNativeSetup(t.Context(), u.ID, session, a, id, nsHash, r.ID, k)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func TestNativeSetupLifecycleReplayAndAudit(t *testing.T) {
	s, u, session, id := nsFixture(t)
	ctx := t.Context()
	r, k := nsPrepare(t, s, u, session, id)
	if r.Status != "prepared" || r.TokenHash == k || r.TokenHash != HashToken(k) || r.ExpiresAt-r.CreatedAt != 300 {
		t.Fatal("bad binding")
	}
	if _, e := s.GetLatestNativeSetup(ctx, id); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
	r = nsClaim(t, s, u, session, id, r, k)
	if _, ok, reason, e := s.StatusNativeSetup(ctx, id); e != nil || ok || reason != "active" {
		t.Fatal(ok, reason, e)
	}
	if _, e := s.ClaimNativeSetup(ctx, u.ID, session, nsAudit(t, s, u, id, false), id, nsHash, r.ID, k); !errors.Is(e, ErrNativeSetupConflict) {
		t.Fatal(e)
	}
	if e := s.FinishNativeSetup(ctx, r.ID, "completed", "{}"); !errors.Is(e, ErrNativeSetupConflict) {
		t.Fatal(e)
	}
	if e := s.MarkNativeSetupDispatch(ctx, r.ID, u.ID, session, r.ExecuteAuditID); e != nil {
		t.Fatal(e)
	}
	if e := s.MarkNativeSetupDispatch(ctx, r.ID, u.ID, session, r.ExecuteAuditID); !errors.Is(e, ErrNativeSetupConflict) {
		t.Fatal(e)
	}
	if e := s.FinishNativeSetup(ctx, r.ID, "completed", `{"code":"verified"}`); e != nil {
		t.Fatal(e)
	}
	if _, ok, reason, e := s.StatusNativeSetup(ctx, id); e != nil || ok || reason != "audit_unconfirmed" {
		t.Fatal(ok, reason, e)
	}
	if e := s.FinishAuditEntry(ctx, r.ExecuteAuditID, 200); e != nil {
		t.Fatal(e)
	}
	current, ok, reason, e := s.StatusNativeSetup(ctx, id)
	if e != nil || !ok || reason != "ready" || current.StartedAt == 0 || current.FinishedAt == 0 {
		t.Fatal(current, ok, reason, e)
	}
	next, key := nsPrepare(t, s, u, session, id)
	if next.PreviousID != r.ID || next.PreviousStatus != "completed" {
		t.Fatal(next)
	}
	next = nsClaim(t, s, u, session, id, next, key)
	if e = s.FinishNativeSetup(ctx, next.ID, "not_started", "{}"); e != nil {
		t.Fatal(e)
	}
	if e = s.CompleteAuditEntry(ctx, next.ExecuteAuditID, 0, "interrupted"); e != nil {
		t.Fatal(e)
	}
	if _, ok, reason, e = s.StatusNativeSetup(ctx, id); e != nil || ok || reason != "audit_unconfirmed" {
		t.Fatal(ok, reason, e)
	}
}
func TestNativeSetupAuthorizationBindings(t *testing.T) {
	for _, kind := range []string{"actor", "session", "expired-session", "audit-action", "audit-target", "audit-actor", "audit-finished", "ssh-mode"} {
		t.Run(kind, func(t *testing.T) {
			s, u, session, id := nsFixture(t)
			a := nsAudit(t, s, u, id, true)
			actor := u.ID
			q := ""
			var args []any
			switch kind {
			case "actor":
				actor++
			case "session":
				session = "wrong"
			case "expired-session":
				q = "UPDATE sessions SET expires_at=1"
			case "audit-action":
				q = "UPDATE audit_entries SET action='POST /wrong'"
			case "audit-target":
				q = "UPDATE audit_entries SET target='wrong'"
			case "audit-actor":
				q = "UPDATE audit_entries SET actor_id=999"
			case "audit-finished":
				if e := s.FinishAuditEntry(t.Context(), a, 200); e != nil {
					t.Fatal(e)
				}
			case "ssh-mode":
				id = RandomToken(8)
				q = "INSERT INTO servers(id,name,secret_hash,created_at,mode) VALUES(?,'ssh','',1,'ssh')"
				args = []any{id}
			}
			if q != "" {
				if _, e := s.db.Exec(q, args...); e != nil {
					t.Fatal(e)
				}
			}
			if _, _, e := s.PrepareNativeSetup(t.Context(), actor, session, a, id, nsHash, 80, 443, "/opt/native"); !errors.Is(e, ErrNativeSetupForbidden) {
				t.Fatal(e)
			}
		})
	}
	s, u, session, id := nsFixture(t)
	r, k := nsPrepare(t, s, u, session, id)
	audit := nsAudit(t, s, u, id, false)
	for _, bad := range []struct{ hash, id, token string }{{strings.Repeat("b", 64), r.ID, k}, {nsHash, RandomToken(16), k}, {nsHash, r.ID, strings.Repeat("0", 64)}} {
		if _, e := s.ClaimNativeSetup(t.Context(), u.ID, session, audit, id, bad.hash, bad.id, bad.token); e == nil {
			t.Fatal("bad claim accepted")
		}
	}
	r = nsClaim(t, s, u, session, id, r, k)
	if e := s.DeleteSession(t.Context(), session); e != nil {
		t.Fatal(e)
	}
	if e := s.MarkNativeSetupDispatch(t.Context(), r.ID, u.ID, session, r.ExecuteAuditID); !errors.Is(e, ErrNativeSetupForbidden) {
		t.Fatal(e)
	}
	if e := s.FinishNativeSetup(t.Context(), r.ID, "not_started", "{}"); e != nil {
		t.Fatal(e)
	}
}
func TestNativeSetupPreparedCapacityExpiryAndPrevious(t *testing.T) {
	s, u, session, id := nsFixture(t)
	ctx := t.Context()
	r, k := nsPrepare(t, s, u, session, id)
	if _, _, e := s.PrepareNativeSetup(ctx, u.ID, session, nsAudit(t, s, u, id, true), id, nsHash, 80, 443, "/opt/native"); !errors.Is(e, ErrNativeSetupConflict) {
		t.Fatal(e)
	}
	// A second actor may prepare the same predecessor, but cannot claim after it changes.
	other, e := s.CreateUser(ctx, "other", "synthetic")
	if e != nil {
		t.Fatal(e)
	}
	otherSession, e := s.CreateSession(ctx, other.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	stale, staleKey := nsPrepare(t, s, other, otherSession, id)
	r = nsClaim(t, s, u, session, id, r, k)
	if e = s.FinishNativeSetup(ctx, r.ID, "not_started", "{}"); e != nil {
		t.Fatal(e)
	}
	if e = s.FinishAuditEntry(ctx, r.ExecuteAuditID, 200); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ClaimNativeSetup(ctx, other.ID, otherSession, nsAudit(t, s, other, id, false), id, nsHash, stale.ID, staleKey); !errors.Is(e, ErrNativeSetupConflict) {
		t.Fatal(e)
	}
	// Synthetic old prepared rows inserted directly, without weakening immutable production trigger.
	for i := 0; i < 1000; i++ {
		_, e = s.db.Exec(`INSERT INTO native_setup_attempts(id,server_id,actor_id,session_hash,token_hash,config_sha256,http_port,https_port,base_dir,prepare_audit_id,previous_id,previous_status,status,created_at,expires_at,updated_at) VALUES(?,?,1,'session',?,'hash',80,443,'/opt',?,'','','prepared',1,2,1)`, fmt.Sprintf("%032x", i+1), id, fmt.Sprintf("expired-%d", i), int64(10000+i))
		if e != nil {
			t.Fatal(e)
		}
	}
	expiredID := fmt.Sprintf("%032x", 1)
	if _, e = s.ClaimNativeSetup(ctx, u.ID, session, nsAudit(t, s, u, id, false), id, nsHash, expiredID, strings.Repeat("0", 64)); !errors.Is(e, ErrNativeSetupConflict) {
		t.Fatal(e)
	}
	if _, _, e = s.PrepareNativeSetup(ctx, u.ID, session, nsAudit(t, s, u, id, true), id, nsHash, 80, 443, "/opt/native"); e != nil {
		t.Fatal("expired rows consumed capacity", e)
	}
}
func TestNativeSetupTwoHandlesClaimAndRecovery(t *testing.T) {
	s, u, session, id := nsFixture(t)
	ctx := t.Context()
	// Reopen the same real file through an independent connection pool.
	var seq int
	var name, filename string
	rows, e := s.db.Query("PRAGMA database_list")
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		if e = rows.Scan(&seq, &name, &filename); e != nil {
			t.Fatal(e)
		}
		if name == "main" {
			break
		}
	}
	if e = rows.Close(); e != nil {
		t.Fatal(e)
	}
	second, e := Open(filename)
	if e != nil {
		t.Fatal(e)
	}
	defer second.Close()
	r, k := nsPrepare(t, s, u, session, id)
	a := nsAudit(t, s, u, id, false)
	b := nsAudit(t, s, u, id, false)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i, st := range []*Store{s, second} {
		wg.Add(1)
		go func(i int, st *Store) {
			defer wg.Done()
			audit := a
			if i == 1 {
				audit = b
			}
			_, e := st.ClaimNativeSetup(context.Background(), u.ID, session, audit, id, nsHash, r.ID, k)
			results <- e
		}(i, st)
	}
	wg.Wait()
	close(results)
	wins := 0
	for e := range results {
		if e == nil {
			wins++
		} else if !errors.Is(e, ErrNativeSetupConflict) {
			t.Fatal(e)
		}
	}
	if wins != 1 {
		t.Fatal(wins)
	}
	latest, e := s.GetLatestNativeSetup(ctx, id)
	if e != nil {
		t.Fatal(e)
	}
	otherID := RandomToken(8)
	if _, e = s.db.Exec("INSERT INTO servers(id,name,secret_hash,created_at,mode) VALUES(?,'other','hash',1,'agent')", otherID); e != nil {
		t.Fatal(e)
	}
	other, key := nsPrepare(t, second, u, session, otherID)
	other = nsClaim(t, second, u, session, otherID, other, key)
	if e = second.MarkNativeSetupDispatch(ctx, other.ID, u.ID, session, other.ExecuteAuditID); e != nil {
		t.Fatal(e)
	}
	if e = second.Close(); e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(filename)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	for _, server := range []string{id, otherID} {
		r, ok, reason, e := reopened.StatusNativeSetup(ctx, server)
		if e != nil || ok || reason != "active" || (r.Status != "reserved" && r.Status != "dispatching") {
			t.Fatal(r, ok, reason, e)
		}
	}
	if _, e = reopened.ClaimNativeSetup(ctx, u.ID, session, nsAudit(t, reopened, u, id, false), id, nsHash, latest.ID, k); !errors.Is(e, ErrNativeSetupConflict) {
		t.Fatal(e)
	}
}
func TestNativeSetupReceiptFailureAndMigration(t *testing.T) {
	s, u, session, id := nsFixture(t)
	r, k := nsPrepare(t, s, u, session, id)
	r = nsClaim(t, s, u, session, id, r, k)
	if e := s.MarkNativeSetupDispatch(t.Context(), r.ID, u.ID, session, r.ExecuteAuditID); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("CREATE TRIGGER fail_native_receipt BEFORE UPDATE ON native_setup_attempts WHEN NEW.status='completed' BEGIN SELECT RAISE(ABORT,'synthetic');END"); e != nil {
		t.Fatal(e)
	}
	if e := s.FinishNativeSetup(t.Context(), r.ID, "completed", "{}"); e == nil {
		t.Fatal("failure hidden")
	}
	got, e := s.GetLatestNativeSetup(t.Context(), id)
	if e != nil || got.Status != "dispatching" {
		t.Fatal(got, e)
	}
	p := filepath.Join(t.TempDir(), "legacy.db")
	db, e := sql.Open("sqlite", p)
	if e != nil {
		t.Fatal(e)
	}
	at := -1
	for i, m := range migrations {
		if m == nativeSetupAttemptsMigration {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatal("missing migration")
	}
	for _, m := range migrations[:at] {
		if _, e = db.Exec(m); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec(`CREATE TABLE schema_version(version INTEGER NOT NULL);INSERT INTO schema_version VALUES(?);INSERT INTO servers(id,name,secret_hash,created_at,mode) VALUES('0123456789abcdef','kept','hash',1,'agent');INSERT INTO audit_entries(created_at,actor_id,username,action,target,outcome) VALUES(1,1,'user','old','kept','pending')`, at); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	up, e := Open(p)
	if e != nil {
		t.Fatal(e)
	}
	defer up.Close()
	if _, ok, reason, e := up.StatusNativeSetup(t.Context(), "0123456789abcdef"); e != nil || !ok || reason != "ready" {
		t.Fatal(ok, reason, e)
	}
	var action string
	if e = up.db.QueryRow("SELECT action FROM audit_entries").Scan(&action); e != nil || action != "old" {
		t.Fatal(action, e)
	}
}
func TestNativeSetupPrepareReceiptRequired(t *testing.T) {
	for _, outcome := range []string{"pending", "interrupted", "500"} {
		t.Run(outcome, func(t *testing.T) {
			s, u, session, id := nsFixture(t)
			ctx := t.Context()
			audit := nsAudit(t, s, u, id, true)
			r, k, e := s.PrepareNativeSetup(ctx, u.ID, session, audit, id, nsHash, 80, 443, "/opt/native")
			if e != nil {
				t.Fatal(e)
			}
			if outcome == "interrupted" {
				if e = s.CompleteAuditEntry(ctx, audit, 0, "interrupted"); e != nil {
					t.Fatal(e)
				}
			}
			if outcome == "500" {
				if e = s.FinishAuditEntry(ctx, audit, 500); e != nil {
					t.Fatal(e)
				}
			}
			if _, e = s.ClaimNativeSetup(ctx, u.ID, session, nsAudit(t, s, u, id, false), id, nsHash, r.ID, k); !errors.Is(e, ErrNativeSetupConflict) {
				t.Fatal(e)
			}
			got, e := s.GetNativeSetupAttempt(ctx, r.ID)
			if e != nil || got.Status != "prepared" {
				t.Fatal(got, e)
			}
			if _, e = s.db.Exec("DELETE FROM native_setup_attempts WHERE id=?", r.ID); e == nil {
				t.Fatal("history deleted")
			}
		})
	}
}
func TestNativeSetupGlobalCapacityAndExpiry(t *testing.T) {
	for _, active := range []bool{true, false} {
		t.Run(fmt.Sprint(active), func(t *testing.T) {
			s, u, session, id := nsFixture(t)
			ctx := t.Context()
			count := 10000
			expiry := int64(2)
			if active {
				count = 1000
				expiry = time.Now().Unix() + 300
			}
			tx, e := s.db.BeginTx(ctx, nil)
			if e != nil {
				t.Fatal(e)
			}
			for i := 0; i < count; i++ {
				_, e = tx.Exec(`INSERT INTO native_setup_attempts(id,server_id,actor_id,session_hash,token_hash,config_sha256,http_port,https_port,base_dir,prepare_audit_id,previous_id,previous_status,status,created_at,expires_at,updated_at) VALUES(?,?,999,'s',?,'h',80,443,'/opt',?,'','','prepared',1,?,1)`, fmt.Sprintf("%032x", i+1), "other", fmt.Sprintf("synthetic-%d", i), i+10000, expiry)
				if e != nil {
					tx.Rollback()
					t.Fatal(e)
				}
			}
			if e = tx.Commit(); e != nil {
				t.Fatal(e)
			}
			if _, _, e = s.PrepareNativeSetup(ctx, u.ID, session, nsAudit(t, s, u, id, true), id, nsHash, 80, 443, "/opt/native"); !errors.Is(e, ErrNativeSetupConflict) {
				t.Fatal(e)
			}
			// Capacity cannot change a server's existing active status or erase history.
			var n int
			if e = s.db.QueryRow("SELECT count(*) FROM native_setup_attempts").Scan(&n); e != nil || n != count {
				t.Fatal(n, e)
			}
		})
	}
}
func TestNativeSetupNeedsReviewNeverReleases(t *testing.T) {
	s, u, session, id := nsFixture(t)
	r, k := nsPrepare(t, s, u, session, id)
	r = nsClaim(t, s, u, session, id, r, k)
	if e := s.MarkNativeSetupDispatch(t.Context(), r.ID, u.ID, session, r.ExecuteAuditID); e != nil {
		t.Fatal(e)
	}
	if e := s.FinishNativeSetup(t.Context(), r.ID, "needs_review", "{}"); e != nil {
		t.Fatal(e)
	}
	if e := s.FinishAuditEntry(t.Context(), r.ExecuteAuditID, 200); e != nil {
		t.Fatal(e)
	}
	got, ok, reason, e := s.StatusNativeSetup(t.Context(), id)
	if e != nil || ok || reason != "needs_review" || got.FinishedAt == 0 {
		t.Fatal(got, ok, reason, e)
	}
	if _, _, e = s.PrepareNativeSetup(t.Context(), u.ID, session, nsAudit(t, s, u, id, true), id, nsHash, 80, 443, "/opt/native"); !errors.Is(e, ErrNativeSetupConflict) {
		t.Fatal(e)
	}
	if e = s.FinishNativeSetup(t.Context(), r.ID, "completed", "{}"); !errors.Is(e, ErrNativeSetupConflict) {
		t.Fatal(e)
	}
}

func TestNativeSetupTerminalRequiresSuccessfulAuditReceipt(t *testing.T) {
	s, u, session, id := nsFixture(t)
	r, k := nsPrepare(t, s, u, session, id)
	r = nsClaim(t, s, u, session, id, r, k)
	if err := s.FinishNativeSetup(t.Context(), r.ID, "not_started", "{}"); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishAuditEntry(t.Context(), r.ExecuteAuditID, 500); err != nil {
		t.Fatal(err)
	}
	if _, ok, reason, err := s.StatusNativeSetup(t.Context(), id); err != nil || ok || reason != "audit_unconfirmed" {
		t.Fatal(ok, reason, err)
	}
}
