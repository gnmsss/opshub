package store

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"time"
)

const composeTicketsMigration = `CREATE TABLE compose_tickets_v1 (
 k TEXT PRIMARY KEY NOT NULL CHECK(length(k)=64),
 server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
 project TEXT NOT NULL CHECK(length(project) BETWEEN 1 AND 128),
 action TEXT NOT NULL CHECK(action IN ('up','down','start','stop','restart','update')),
 actor_id INTEGER NOT NULL,
 phase TEXT NOT NULL CHECK(phase IN ('prepared','unresolved','completed','not_started')),
 first_use_until INTEGER NOT NULL CHECK(first_use_until>0),
 retained_until INTEGER NOT NULL DEFAULT 0,
 audit_id INTEGER NOT NULL DEFAULT 0,
 CHECK((phase='prepared' AND retained_until=0 AND audit_id=0)
    OR (phase='unresolved' AND retained_until=0 AND audit_id>0)
    OR (phase='completed' AND retained_until>0 AND audit_id>0)
    OR (phase='not_started' AND retained_until>0 AND audit_id=0))
);
CREATE INDEX compose_tickets_actor_v1 ON compose_tickets_v1(actor_id,phase);
CREATE UNIQUE INDEX compose_tickets_audit_v1 ON compose_tickets_v1(audit_id) WHERE audit_id>0;`

// Existing tickets predate knowledge of the issuing session. Keep their
// histories readable; without a known issuer none may dispatch on upgrade.
const composeTicketIssuerMigration = `ALTER TABLE compose_tickets_v1 ADD COLUMN issuer_session_hash TEXT NOT NULL DEFAULT ''
 CHECK(issuer_session_hash='' OR (length(issuer_session_hash)=64 AND ltrim(issuer_session_hash,'0123456789abcdef')=''));`

const ComposeTicketIssuePattern = "POST /api/servers/{id}/docker/compose/{project}/{action}/tickets"
const ComposeTicketRunPattern = "POST /api/servers/{id}/docker/compose/{project}/{action}/tickets/attempt"
const ComposeTicketReadPattern = "GET /api/servers/{id}/docker/compose/{project}/{action}/tickets/attempt"

const composeTicketCap = 2048
const composePreparedPerActor = 16
const composeTicketFirstUse = 10 * time.Minute
const composeTicketRetention = 7 * 24 * time.Hour

var composeTicketSyntax = regexp.MustCompile(`^[0-9a-f]{32}$`)
var ErrComposeTicketsFull = errors.New("compose ticket quota unavailable")

type ComposeTicketStatus struct {
	Phase         string `json:"phase"`
	FirstUseUntil int64  `json:"first_use_until"`
	RetainedUntil int64  `json:"retained_until"`
}

type ComposeTicketScope struct {
	Actor                   int64
	Session                 string
	Server, Project, Action string
}

func (x ComposeTicketScope) valid() bool {
	if x.Actor <= 0 || x.Session == "" || !ValidComposeOperationScope(x.Server, x.Project) {
		return false
	}
	switch x.Action {
	case "up", "down", "start", "stop", "restart", "update":
		return true
	}
	return false
}

// Same existing controller, authenticated actor and registered Agent target.
// The live session and matching pre-mutation request audit are checked in SQL.
const composeTicketLive = `EXISTS (SELECT 1 FROM sessions l JOIN users u ON u.id=l.user_id
JOIN servers h ON h.id=? AND h.mode='agent'
WHERE l.user_id=? AND l.token_hash=? AND l.expires_at>?)`
const composeTicketAudit = `EXISTS (SELECT 1 FROM audit_entries a
WHERE a.id=? AND a.actor_id=? AND a.action=? AND a.target=? AND a.outcome='pending' AND a.http_status=0)`
const composeTicketIdentity = "k=? AND actor_id=? AND server_id=? AND project=? AND action=?"

func (x ComposeTicketScope) liveAt(now int64) []any {
	return []any{x.Server, x.Actor, HashToken(x.Session), now}
}

// Separate the issuer binding from the session table's identifier. Browser
// cookies are generated tokens; neither the plain token nor this digest is
// projected outside the store.
func (x ComposeTicketScope) issuer() string {
	return HashToken("opshub:compose-ticket-issuer:v1\x00" + x.Session)
}

func (x ComposeTicketScope) audit(id int64, pattern string) []any {
	return []any{id, x.Actor, pattern, x.Server + " / " + x.Project + " / " + x.Action}
}
func (x ComposeTicketScope) key(ticket string) []any {
	return []any{HashToken(ticket), x.Actor, x.Server, x.Project, x.Action}
}

func (s *Store) IssueComposeTicket(ctx context.Context, x ComposeTicketScope, audit int64) (string, ComposeTicketStatus, error) {
	var out ComposeTicketStatus
	if !x.valid() || audit <= 0 {
		return "", out, ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", out, err
	}
	defer tx.Rollback()
	// Acquire the writer before sampling current time and counting.
	if _, err := tx.ExecContext(ctx, `UPDATE compose_tickets_v1 SET phase=phase WHERE 1 = 0`); err != nil {
		return "", out, err
	}
	now := time.Now().Unix()
	if _, err := tx.ExecContext(ctx, `DELETE FROM compose_tickets_v1 WHERE
 (phase='prepared' AND first_use_until<=?)
 OR (phase IN ('completed','not_started') AND retained_until<=?)`, now, now); err != nil {
		return "", out, err
	}
	var allowed bool
	if err := tx.QueryRowContext(ctx, "SELECT "+composeTicketLive+" AND "+composeTicketAudit,
		append(x.liveAt(now), x.audit(audit, ComposeTicketIssuePattern)...)...).Scan(&allowed); err != nil {
		return "", out, err
	}
	if !allowed {
		return "", out, ErrNotFound
	}
	var total, pending int
	if err := tx.QueryRowContext(ctx, `SELECT count(*), COALESCE(SUM(CASE WHEN actor_id = ? AND phase = 'prepared' THEN 1 ELSE 0 END), 0) FROM compose_tickets_v1`,
		x.Actor).Scan(&total, &pending); err != nil {
		return "", out, err
	}
	if total >= composeTicketCap || pending >= composePreparedPerActor {
		return "", out, ErrComposeTicketsFull
	}
	key := RandomToken(16)
	until := time.Now().Add(composeTicketFirstUse).Unix()
	if _, err := tx.ExecContext(ctx, `INSERT INTO compose_tickets_v1
 (k,actor_id,server_id,project,action,phase,first_use_until,issuer_session_hash) VALUES (?,?,?,?,?,'prepared',?,?)`,
		append(x.key(key), until, x.issuer())...); err != nil {
		return "", out, err
	}
	if err := tx.Commit(); err != nil {
		return "", out, err
	}
	return key, ComposeTicketStatus{"prepared", until, 0}, nil
}

func (s *Store) ReadComposeTicket(ctx context.Context, x ComposeTicketScope, key string) (ComposeTicketStatus, error) {
	return s.readComposeTicket(ctx, x, key, false)
}

// ReadComposeTicketForDispatch prevents crossing the issuing session even
// before preflight. The claim and no-dispatch settlement independently
// repeat the same requirement in the authoritative writes.
func (s *Store) ReadComposeTicketForDispatch(ctx context.Context, x ComposeTicketScope, key string) (ComposeTicketStatus, error) {
	return s.readComposeTicket(ctx, x, key, true)
}

func (s *Store) readComposeTicket(ctx context.Context, x ComposeTicketScope, key string, dispatch bool) (ComposeTicketStatus, error) {
	var out ComposeTicketStatus
	if !x.valid() || !composeTicketSyntax.MatchString(key) {
		return out, ErrNotFound
	}
	now := time.Now().Unix()
	args := append(x.key(key), now, now)
	args = append(args, x.liveAt(now)...)
	query := `SELECT phase,first_use_until,retained_until FROM compose_tickets_v1 WHERE ` +
		composeTicketIdentity + ` AND ((phase='prepared' AND first_use_until>?) OR phase='unresolved' OR
    (phase IN ('completed','not_started') AND retained_until>?)) AND ` + composeTicketLive
	if dispatch {
		query += " AND issuer_session_hash=?"
		args = append(args, x.issuer())
	}
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&out.Phase, &out.FirstUseUntil, &out.RetainedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrNotFound
	}
	return out, err
}

// Known preflight refusal can settle only an as-yet unclaimed ticket.
func (s *Store) SettleComposeTicketBeforeDispatch(ctx context.Context, x ComposeTicketScope, key string, audit int64) error {
	if !x.valid() || !composeTicketSyntax.MatchString(key) || audit <= 0 {
		return ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE compose_tickets_v1 SET phase=phase WHERE 1 = 0`); err != nil {
		return err
	}
	now := time.Now()
	nowUnix := now.Unix()
	args := append([]any{now.Add(composeTicketRetention).Unix()}, x.key(key)...)
	args = append(args, nowUnix)
	args = append(args, x.liveAt(nowUnix)...)
	args = append(args, x.audit(audit, ComposeTicketRunPattern)...)
	args = append(args, x.issuer())
	if err := oneComposeTicket(tx.ExecContext(ctx, `UPDATE compose_tickets_v1 SET phase='not_started',retained_until=? WHERE `+
		composeTicketIdentity+" AND phase='prepared' AND first_use_until>? AND "+composeTicketLive+" AND "+composeTicketAudit+" AND issuer_session_hash=?", args...)); err != nil {
		return err
	}
	return tx.Commit()
}

// ClaimComposeTicket commits consumption and the original shared project guard
// together. Losing a claim response never authorizes a second dispatch.
func (s *Store) ClaimComposeTicket(ctx context.Context, x ComposeTicketScope, key string, audit int64) error {
	if !x.valid() || !composeTicketSyntax.MatchString(key) || audit <= 0 {
		return ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Acquire the writer lock before sampling current time so a ticket that
	// expires while queued behind another writer is rejected deterministically.
	if _, err := tx.ExecContext(ctx, `UPDATE compose_tickets_v1 SET phase=phase WHERE 1 = 0`); err != nil {
		return err
	}
	nowUnix := time.Now().Unix()
	args := append([]any{audit}, x.key(key)...)
	args = append(args, nowUnix)
	args = append(args, x.liveAt(nowUnix)...)
	args = append(args, x.audit(audit, ComposeTicketRunPattern)...)
	args = append(args, x.issuer())
	if err := oneComposeTicket(tx.ExecContext(ctx, `UPDATE compose_tickets_v1 SET phase='unresolved',audit_id=? WHERE `+
		composeTicketIdentity+" AND phase='prepared' AND first_use_until>? AND "+composeTicketLive+" AND "+composeTicketAudit+" AND issuer_session_hash=?", args...)); err != nil {
		return err
	}
	if err := oneComposeTicket(tx.ExecContext(ctx, `INSERT INTO compose_operation_receipts(server_id,project,audit_id,status)
VALUES (?,?,?,'unresolved')
ON CONFLICT(server_id,project) DO UPDATE SET audit_id=excluded.audit_id,status='unresolved'
WHERE compose_operation_receipts.status='completed' AND compose_operation_receipts.audit_id<excluded.audit_id`,
		x.Server, x.Project, audit)); err != nil {
		return err
	}
	return tx.Commit()
}

// A runner success updates its independent evidence and releases the matching
// rolling guard atomically. A logout after admission does not erase actual
// results: match the issuing hash and admitted audit, not a still-live session.
// There is no general clear or timeout unlock.
func (s *Store) CompleteComposeTicket(ctx context.Context, x ComposeTicketScope, key string, audit int64) error {
	if !x.valid() || !composeTicketSyntax.MatchString(key) || audit <= 0 {
		return ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	args := append([]any{time.Now().Add(composeTicketRetention).Unix()}, x.key(key)...)
	if err := oneComposeTicket(tx.ExecContext(ctx, `UPDATE compose_tickets_v1 SET phase='completed',retained_until=?
WHERE `+composeTicketIdentity+" AND phase='unresolved' AND audit_id=? AND issuer_session_hash=?", append(args, audit, x.issuer())...)); err != nil {
		return err
	}
	if err := oneComposeTicket(tx.ExecContext(ctx, `UPDATE compose_operation_receipts SET status='completed'
WHERE server_id=? AND project=? AND audit_id=? AND status='unresolved'`, x.Server, x.Project, audit)); err != nil {
		return err
	}
	return tx.Commit()
}

func oneComposeTicket(r sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrComposeOperationUnresolved
	}
	return nil
}
