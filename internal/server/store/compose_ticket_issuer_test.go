package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestComposeTicketIssuerUpgradeAndAuthoritativeClaims(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "old-compose-issuer.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "CREATE TABLE schema_version(version INTEGER NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	previous := slices.Index(migrations, composeTicketIssuerMigration)
	if previous < 1 {
		t.Fatal("missing ticket issuer migration")
	}
	for i, migration := range migrations[:previous] {
		if _, err := db.ExecContext(ctx, migration); err != nil {
			t.Fatalf("old schema %d: %v", i+1, err)
		}
	}
	const server = "0123456789abcdef"
	const sessionA = "synthetic-owned-A"
	const sessionB = "synthetic-owned-B"
	if _, err := db.ExecContext(ctx, `INSERT INTO schema_version VALUES (?);
	 INSERT INTO users (id,username,password_hash,created_at) VALUES (1,'synthetic','fixture',1);
	 INSERT INTO servers (id,name,secret_hash,created_at) VALUES ('0123456789abcdef','fixture','synthetic',1);`,
		previous); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO sessions (token_hash,user_id,expires_at,created_at) VALUES (?,1,unixepoch()+3600,1),(?,1,unixepoch()+3600,1)`,
		HashToken(sessionA), HashToken(sessionB)); err != nil {
		t.Fatal(err)
	}
	legacy := []struct {
		key, project, phase string
		audit               int64
		retain              int64
	}{
		{strings.Repeat("a", 32), "old-prepared", "prepared", 0, 0},
		{strings.Repeat("b", 32), "old-unknown", "unresolved", 3, 0},
		{strings.Repeat("c", 32), "old-complete", "completed", 4, time.Now().Add(time.Hour).Unix()},
	}
	for _, row := range legacy {
		if _, err := db.ExecContext(ctx, `INSERT INTO compose_tickets_v1 (k,server_id,project,action,actor_id,phase,first_use_until,retained_until,audit_id)
		 VALUES (?,'0123456789abcdef',?,'up',1,?,unixepoch()+300,?,?)`,
			HashToken(row.key), row.project, row.phase, row.retain, row.audit); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO compose_operation_receipts VALUES ('0123456789abcdef','old-unknown',3,'unresolved')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	user, err := s.UserBySession(ctx, sessionA)
	if err != nil {
		t.Fatal(err)
	}
	audit := func(x ComposeTicketScope, pattern string) int64 {
		t.Helper()
		id, err := s.StartAuditEntry(ctx, user, pattern, x.Server+" / "+x.Project+" / "+x.Action)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	for _, row := range legacy {
		for n, sess := range []string{sessionA, sessionB} {
			x := ComposeTicketScope{Actor: 1, Session: sess, Server: server, Project: row.project, Action: "up"}
			if status, err := s.ReadComposeTicket(ctx, x, row.key); err != nil || status.Phase != row.phase {
				t.Fatalf("prior ticket %s session slot %d no longer readable: %v", row.project, n, err)
			}
			if _, err := s.ReadComposeTicketForDispatch(ctx, x, row.key); !errors.Is(err, ErrNotFound) {
				t.Fatal("upgrade guessed an original session")
			}
			id := audit(x, ComposeTicketRunPattern)
			if s.ClaimComposeTicket(ctx, x, row.key, id) == nil || s.SettleComposeTicketBeforeDispatch(ctx, x, row.key, id) == nil {
				t.Fatal("legacy ticket mutated as if its session were known")
			}
		}
	}
	x := ComposeTicketScope{Actor: 1, Session: sessionA, Server: server, Project: "old-unknown", Action: "up"}
	key, _, err := s.IssueComposeTicket(ctx, x, audit(x, ComposeTicketIssuePattern))
	if err != nil {
		t.Fatal(err)
	}
	other := x
	other.Session = sessionB
	id := audit(other, ComposeTicketRunPattern)
	if s.ClaimComposeTicket(ctx, other, key, id) == nil || s.SettleComposeTicketBeforeDispatch(ctx, other, key, id) == nil {
		t.Fatal("current same-actor replacement session cleared or consumed original ticket")
	}
	var hash string
	if err := s.db.QueryRowContext(ctx, "SELECT issuer_session_hash FROM compose_tickets_v1 WHERE k=?", HashToken(key)).Scan(&hash); err != nil ||
		hash != x.issuer() || hash == sessionA || hash == HashToken(sessionA) {
		t.Fatal("issuer binding is not a domain-separated session digest")
	}
	if err := s.ClaimComposeTicket(ctx, x, key, audit(x, ComposeTicketRunPattern)); !errors.Is(err, ErrComposeOperationUnresolved) {
		t.Fatal("same original session bypassed preexisting unresolved project barrier", err)
	}
	if status, err := s.ReadComposeTicket(ctx, other, key); err != nil || status.Phase != "prepared" {
		t.Fatal("failed claim did not roll back ticket reservation")
	}
}
