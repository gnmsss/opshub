package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	platformdb "opshub/internal/platform/db"
)

var ErrNativeSetupInvalid = errors.New("invalid native setup attempt")
var ErrNativeSetupForbidden = errors.New("native setup authorization failed")
var ErrNativeSetupConflict = errors.New("native setup state changed")

const nativeSetupAttemptsMigration = `
CREATE TABLE native_setup_attempts(
 sequence INTEGER PRIMARY KEY AUTOINCREMENT,
 id TEXT NOT NULL UNIQUE,server_id TEXT NOT NULL,actor_id INTEGER NOT NULL,
 session_hash TEXT NOT NULL,token_hash TEXT NOT NULL UNIQUE,
 config_sha256 TEXT NOT NULL,http_port INTEGER NOT NULL,https_port INTEGER NOT NULL,base_dir TEXT NOT NULL,
 prepare_audit_id INTEGER NOT NULL UNIQUE,execute_audit_id INTEGER NOT NULL DEFAULT 0,
 previous_id TEXT NOT NULL,previous_status TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN('prepared','reserved','dispatching','completed','not_started','needs_review','unknown')),
 created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,started_at INTEGER NOT NULL DEFAULT 0,finished_at INTEGER NOT NULL DEFAULT 0,
 diagnostic_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TRIGGER native_setup_history_retained BEFORE DELETE ON native_setup_attempts BEGIN SELECT RAISE(ABORT,'native setup history retained');END;
CREATE INDEX native_setup_target ON native_setup_attempts(server_id,sequence DESC);
CREATE UNIQUE INDEX native_setup_active ON native_setup_attempts(server_id) WHERE status IN('reserved','dispatching','needs_review','unknown');
CREATE UNIQUE INDEX native_setup_execute_audit ON native_setup_attempts(execute_audit_id) WHERE execute_audit_id<>0;
CREATE TRIGGER native_setup_immutable BEFORE UPDATE ON native_setup_attempts WHEN
 NEW.sequence<>OLD.sequence OR NEW.id<>OLD.id OR NEW.server_id<>OLD.server_id OR NEW.actor_id<>OLD.actor_id OR NEW.session_hash<>OLD.session_hash OR NEW.token_hash<>OLD.token_hash OR NEW.config_sha256<>OLD.config_sha256 OR NEW.http_port<>OLD.http_port OR NEW.https_port<>OLD.https_port OR NEW.base_dir<>OLD.base_dir OR NEW.prepare_audit_id<>OLD.prepare_audit_id OR NEW.previous_id<>OLD.previous_id OR NEW.previous_status<>OLD.previous_status OR NEW.created_at<>OLD.created_at OR NEW.expires_at<>OLD.expires_at
 OR NOT ((OLD.status='prepared' AND NEW.status='reserved' AND OLD.execute_audit_id=0 AND NEW.execute_audit_id>0)
 OR (OLD.status='reserved' AND NEW.status IN('dispatching','not_started','unknown') AND NEW.execute_audit_id=OLD.execute_audit_id)
 OR (OLD.status='dispatching' AND NEW.status IN('completed','needs_review','unknown') AND NEW.execute_audit_id=OLD.execute_audit_id))
 BEGIN SELECT RAISE(ABORT,'invalid native setup transition');END;
`

type NativeSetupAttempt struct {
	ID             string
	Sequence       int64
	ServerID       string
	ActorID        int64
	SessionHash    string `json:"-"`
	TokenHash      string `json:"-"`
	ConfigSHA256   string `json:"-"`
	HTTPPort       int    `json:"-"`
	HTTPSPort      int    `json:"-"`
	BaseDir        string `json:"-"`
	PrepareAuditID int64
	ExecuteAuditID int64
	PreviousID     string
	PreviousStatus string
	Status         string
	CreatedAt      int64
	ExpiresAt      int64
	UpdatedAt      int64
	StartedAt      int64
	FinishedAt     int64
	DiagnosticJSON string `json:"-"`
}

var nativeSetupHex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
var nativeSetupHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

const nativeSetupCols = "id,sequence,server_id,actor_id,session_hash,token_hash,config_sha256,http_port,https_port,base_dir,prepare_audit_id,execute_audit_id,previous_id,previous_status,status,created_at,expires_at,updated_at,started_at,finished_at,diagnostic_json"

type nativeSetupQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func scanNativeSetup(row interface{ Scan(...any) error }) (*NativeSetupAttempt, error) {
	r := new(NativeSetupAttempt)
	e := row.Scan(&r.ID, &r.Sequence, &r.ServerID, &r.ActorID, &r.SessionHash, &r.TokenHash, &r.ConfigSHA256, &r.HTTPPort, &r.HTTPSPort, &r.BaseDir, &r.PrepareAuditID, &r.ExecuteAuditID, &r.PreviousID, &r.PreviousStatus, &r.Status, &r.CreatedAt, &r.ExpiresAt, &r.UpdatedAt, &r.StartedAt, &r.FinishedAt, &r.DiagnosticJSON)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, e
}
func latestNativeSetup(ctx context.Context, q nativeSetupQuery, server string) (*NativeSetupAttempt, error) {
	return scanNativeSetup(q.QueryRowContext(ctx, "SELECT "+nativeSetupCols+" FROM native_setup_attempts WHERE server_id=? AND status<>'prepared' ORDER BY sequence DESC LIMIT 1", server))
}
func nativeSetupStatus(ctx context.Context, q nativeSetupQuery, server string) (*NativeSetupAttempt, bool, string, error) {
	var mode string
	e := q.QueryRowContext(ctx, "SELECT mode FROM servers WHERE id=?", server).Scan(&mode)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, false, "unsupported", nil
	}
	if e != nil {
		return nil, false, "", e
	}
	if mode != "agent" {
		return nil, false, "unsupported", nil
	}
	r, e := latestNativeSetup(ctx, q, server)
	if errors.Is(e, ErrNotFound) {
		return nil, true, "ready", nil
	}
	if e != nil {
		return nil, false, "", e
	}
	switch r.Status {
	case "reserved", "dispatching":
		return r, false, "active", nil
	case "needs_review", "unknown":
		return r, false, r.Status, nil
	case "completed", "not_started":
		var outcome string
		e = q.QueryRowContext(ctx, "SELECT outcome FROM audit_entries WHERE id=? AND actor_id=? AND action=? AND target=? AND finished_at>0 AND http_status=200", r.ExecuteAuditID, r.ActorID, "POST /api/servers/{id}/web/env", server).Scan(&outcome)
		if errors.Is(e, sql.ErrNoRows) {
			return r, false, "audit_unconfirmed", nil
		}
		if e != nil {
			return nil, false, "", e
		}
		if outcome != "response_recorded" {
			return r, false, "audit_unconfirmed", nil
		}
		return r, true, "ready", nil
	}
	return r, false, "unknown", nil
}
func (s *Store) StatusNativeSetup(ctx context.Context, server string) (*NativeSetupAttempt, bool, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return nil, false, "", e
	}
	defer tx.Rollback()
	r, ok, reason, e := nativeSetupStatus(ctx, tx, server)
	if e != nil {
		return nil, false, "", e
	}
	if e = tx.Commit(); e != nil {
		return nil, false, "", e
	}
	return r, ok, reason, nil
}
func (s *Store) GetLatestNativeSetup(ctx context.Context, server string) (*NativeSetupAttempt, error) {
	return latestNativeSetup(ctx, s.db, server)
}
func (s *Store) GetNativeSetupAttempt(ctx context.Context, id string) (*NativeSetupAttempt, error) {
	return scanNativeSetup(s.db.QueryRowContext(ctx, "SELECT "+nativeSetupCols+" FROM native_setup_attempts WHERE id=?", id))
}
func nativeSetupAuth(ctx context.Context, tx *platformdb.Tx, actor int64, token string, audit int64, server, action string) error {
	if e := sshAuthorize(ctx, tx, actor, token); e != nil {
		if errors.Is(e, ErrSSHForbidden) {
			return ErrNativeSetupForbidden
		}
		return e
	}
	var count int
	if e := tx.QueryRowContext(ctx, "SELECT count(*) FROM audit_entries a JOIN servers s ON s.id=a.target WHERE a.id=? AND a.actor_id=? AND a.action=? AND a.target=? AND a.outcome='pending' AND a.finished_at=0 AND a.http_status=0 AND s.mode='agent'", audit, actor, action, server).Scan(&count); e != nil {
		return e
	}
	if count != 1 {
		return ErrNativeSetupForbidden
	}
	return nil
}
func nativeSetupWriter(ctx context.Context, tx *platformdb.Tx) error {
	_, e := tx.ExecContext(ctx, "UPDATE native_setup_attempts SET updated_at=updated_at WHERE 1 = 0")
	return e
}
func nativeSetupOne(r sql.Result, e error) error {
	if e != nil {
		return e
	}
	n, e := r.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return ErrNativeSetupConflict
	}
	return nil
}
func validNativeSetupConfig(server, hash string, hp, sp int, dir string) bool {
	if !sshServerID.MatchString(server) || !nativeSetupHex64.MatchString(hash) || hp < 1 || hp > 65535 || sp < 1 || sp > 65535 || hp == sp || !utf8.ValidString(dir) || len(dir) < 2 || len(dir) > 1024 || !path.IsAbs(dir) || path.Clean(dir) != dir || strings.TrimSpace(dir) != dir {
		return false
	}
	for _, r := range dir {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func (s *Store) PrepareNativeSetup(ctx context.Context, actor int64, sessionToken string, audit int64, server, hash string, hp, sp int, dir string) (*NativeSetupAttempt, string, error) {
	if !validNativeSetupConfig(server, hash, hp, sp, dir) || audit < 1 {
		return nil, "", ErrNativeSetupInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, "", e
	}
	defer tx.Rollback()
	if e = nativeSetupWriter(ctx, tx); e != nil {
		return nil, "", e
	}
	if e = nativeSetupAuth(ctx, tx, actor, sessionToken, audit, server, "POST /api/servers/{id}/web/native-setup/prepare"); e != nil {
		return nil, "", e
	}
	previous, ok, _, e := nativeSetupStatus(ctx, tx, server)
	if e != nil {
		return nil, "", e
	}
	if !ok {
		return nil, "", ErrNativeSetupConflict
	}
	now := time.Now().Unix()
	var total, own int
	if e = tx.QueryRowContext(ctx, "SELECT count(*), COALESCE(SUM(CASE WHEN actor_id = ? AND server_id = ? THEN 1 ELSE 0 END), 0) FROM native_setup_attempts WHERE status='prepared' AND expires_at>?", actor, server, now).Scan(&total, &own); e != nil {
		return nil, "", e
	}
	if total >= 1000 || own > 0 {
		return nil, "", ErrNativeSetupConflict
	}
	var history int
	if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM native_setup_attempts").Scan(&history); e != nil {
		return nil, "", e
	}
	if history >= 10000 {
		return nil, "", ErrNativeSetupConflict
	}
	token := RandomToken(32)
	r := &NativeSetupAttempt{ID: RandomToken(16), ServerID: server, ActorID: actor, SessionHash: HashToken(sessionToken), TokenHash: HashToken(token), ConfigSHA256: hash, HTTPPort: hp, HTTPSPort: sp, BaseDir: dir, PrepareAuditID: audit, Status: "prepared", CreatedAt: now, UpdatedAt: now, ExpiresAt: now + 300, DiagnosticJSON: "{}"}
	if previous != nil {
		r.PreviousID = previous.ID
		r.PreviousStatus = previous.Status
	}
	r.Sequence, e = tx.InsertReturningID(ctx, "INSERT INTO native_setup_attempts(id,server_id,actor_id,session_hash,token_hash,config_sha256,http_port,https_port,base_dir,prepare_audit_id,previous_id,previous_status,status,created_at,expires_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", "sequence", r.ID, r.ServerID, r.ActorID, r.SessionHash, r.TokenHash, r.ConfigSHA256, hp, sp, dir, audit, r.PreviousID, r.PreviousStatus, r.Status, now, r.ExpiresAt, now)
	if e != nil {
		return nil, "", e
	}
	if e = tx.Commit(); e != nil {
		return nil, "", e
	}
	return r, token, nil
}
func (s *Store) ClaimNativeSetup(ctx context.Context, actor int64, sessionToken string, audit int64, server, hash, id, token string) (*NativeSetupAttempt, error) {
	if !nativeSetupHex32.MatchString(id) || !nativeSetupHex64.MatchString(token) || !nativeSetupHex64.MatchString(hash) || audit < 1 {
		return nil, ErrNativeSetupInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if e = nativeSetupWriter(ctx, tx); e != nil {
		return nil, e
	}
	if e = nativeSetupAuth(ctx, tx, actor, sessionToken, audit, server, "POST /api/servers/{id}/web/env"); e != nil {
		return nil, e
	}
	r, e := scanNativeSetup(tx.QueryRowContext(ctx, "SELECT "+nativeSetupCols+" FROM native_setup_attempts WHERE id=?", id))
	if e != nil {
		return nil, e
	}
	if r.Status != "prepared" || r.ExpiresAt <= time.Now().Unix() || r.ActorID != actor || subtle.ConstantTimeCompare([]byte(r.SessionHash), []byte(HashToken(sessionToken))) != 1 || subtle.ConstantTimeCompare([]byte(r.TokenHash), []byte(HashToken(token))) != 1 || r.ServerID != server || r.ConfigSHA256 != hash {
		return nil, ErrNativeSetupConflict
	}
	var preparedReceipt int
	if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM audit_entries WHERE id=? AND actor_id=? AND target=? AND action=? AND outcome='response_recorded' AND finished_at>0 AND http_status=200", r.PrepareAuditID, actor, server, "POST /api/servers/{id}/web/native-setup/prepare").Scan(&preparedReceipt); e != nil {
		return nil, e
	}
	if preparedReceipt != 1 {
		return nil, ErrNativeSetupConflict
	}
	previous, ok, _, e := nativeSetupStatus(ctx, tx, server)
	if e != nil {
		return nil, e
	}
	if !ok {
		return nil, ErrNativeSetupConflict
	}
	if (previous == nil && r.PreviousID != "") || (previous != nil && (r.PreviousID != previous.ID || r.PreviousStatus != previous.Status)) {
		return nil, ErrNativeSetupConflict
	}
	r.Status = "reserved"
	r.ExecuteAuditID = audit
	r.UpdatedAt = time.Now().Unix()
	if e = nativeSetupOne(tx.ExecContext(ctx, "UPDATE native_setup_attempts SET status='reserved',execute_audit_id=?,updated_at=? WHERE id=? AND status='prepared'", audit, r.UpdatedAt, id)); e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return r, nil
}
func (s *Store) MarkNativeSetupDispatch(ctx context.Context, id string, actor int64, sessionToken string, audit int64) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = nativeSetupWriter(ctx, tx); e != nil {
		return e
	}
	r, e := scanNativeSetup(tx.QueryRowContext(ctx, "SELECT "+nativeSetupCols+" FROM native_setup_attempts WHERE id=?", id))
	if e != nil {
		return e
	}
	if r.Status != "reserved" || r.ActorID != actor || subtle.ConstantTimeCompare([]byte(r.SessionHash), []byte(HashToken(sessionToken))) != 1 || r.ExecuteAuditID != audit {
		return ErrNativeSetupConflict
	}
	if e = nativeSetupAuth(ctx, tx, actor, sessionToken, audit, r.ServerID, "POST /api/servers/{id}/web/env"); e != nil {
		return e
	}
	now := time.Now().Unix()
	if e = nativeSetupOne(tx.ExecContext(ctx, "UPDATE native_setup_attempts SET status='dispatching',started_at=?,updated_at=? WHERE id=? AND status='reserved'", now, now, id)); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *Store) FinishNativeSetup(ctx context.Context, id, status, diagnostic string) error {
	from := "dispatching"
	if status == "not_started" {
		from = "reserved"
	} else if status != "completed" && status != "needs_review" {
		return ErrNativeSetupInvalid
	}
	if !nativeSetupHex32.MatchString(id) || len(diagnostic) > 8192 || !json.Valid([]byte(diagnostic)) || !strings.HasPrefix(strings.TrimSpace(diagnostic), "{") {
		return ErrNativeSetupInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	now := time.Now().Unix()
	finished := now
	return nativeSetupOne(s.db.ExecContext(ctx, "UPDATE native_setup_attempts SET status=?,diagnostic_json=?,updated_at=?,finished_at=? WHERE id=? AND status=?", status, diagnostic, now, finished, id, from))
}

// CheckNativeSetupReserved revalidates the claimed authorization before any
// preflight RPC. Dispatch still performs its own transactional check later.
func (s *Store) CheckNativeSetupReserved(ctx context.Context, id string, actor int64, session string, audit int64) (*NativeSetupAttempt, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	r, e := scanNativeSetup(tx.QueryRowContext(ctx, "SELECT "+nativeSetupCols+" FROM native_setup_attempts WHERE id=?", id))
	if e != nil {
		return nil, e
	}
	if r.Status != "reserved" || r.ActorID != actor || subtle.ConstantTimeCompare([]byte(r.SessionHash), []byte(HashToken(session))) != 1 || r.ExecuteAuditID != audit {
		return nil, ErrNativeSetupForbidden
	}
	if e = nativeSetupAuth(ctx, tx, actor, session, audit, r.ServerID, "POST /api/servers/{id}/web/env"); e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return r, nil
}
