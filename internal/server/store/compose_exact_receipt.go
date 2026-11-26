package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

type ComposeExactReceipt struct {
	Project string
	Action  string
	Status  string
}

// ReadComposeExactReceipt matches one existing controller receipt, not the
// audit's HTTP outcome. Only the original actor with a currently valid
// session can view the match. The durable guard retains the current row per
// project; an older replaced row is unavailable, never a successful result.
func (s *Store) ReadComposeExactReceipt(ctx context.Context, actor int64, token, server string, auditID int64) (ComposeExactReceipt, error) {
	var result ComposeExactReceipt
	if actor <= 0 || token == "" {
		return result, ErrComposeReceiptSession
	}
	if !composeHostSyntax.MatchString(server) || auditID <= 0 {
		return result, ErrNotFound
	}
	var project, status, auditTarget sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT r.project, r.status, original.target
FROM sessions AS live
JOIN users AS viewer ON viewer.id=live.user_id
LEFT JOIN servers AS target ON target.id=? AND target.mode='agent'
LEFT JOIN audit_entries AS original
 ON original.id=? AND original.actor_id=viewer.id AND original.action=?
LEFT JOIN compose_operation_receipts AS r ON r.audit_id=original.id AND r.server_id=target.id
WHERE viewer.id=? AND live.token_hash=? AND live.expires_at>?`, server, auditID,
		ComposeActionAuditPattern, actor, HashToken(token), time.Now().Unix()).Scan(&project, &status, &auditTarget)
	if errors.Is(err, sql.ErrNoRows) {
		return result, ErrComposeReceiptSession
	}
	if err != nil {
		return result, err
	}
	if !project.Valid || !status.Valid || !auditTarget.Valid ||
		!ValidComposeOperationScope(server, project.String) ||
		(status.String != "unresolved" && status.String != "completed") {
		return result, ErrNotFound
	}
	action, exact := strings.CutPrefix(auditTarget.String, server+" / "+project.String+" / ")
	switch action {
	case "up", "down", "start", "stop", "restart", "update":
		if exact {
			return ComposeExactReceipt{Project: project.String, Action: action, Status: status.String}, nil
		}
	}
	return result, ErrNotFound
}
