package store

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"time"
)

const composeOperationReceiptsMigration = `CREATE TABLE compose_operation_receipts (
 server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
 project TEXT NOT NULL CHECK(length(project) BETWEEN 1 AND 128),
 audit_id INTEGER NOT NULL UNIQUE CHECK(audit_id>0),
 status TEXT NOT NULL CHECK(status IN ('unresolved','completed')),
 PRIMARY KEY(server_id, project)
);`

const ComposeActionAuditPattern = "POST /api/servers/{id}/docker/compose/{project}/{action}"

var ErrComposeOperationUnresolved = errors.New("compose operation unresolved or stale")
var ErrComposeOperationInvalid = errors.New("compose operation scope invalid")

var composeProjectSyntax = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)
var composeHostSyntax = regexp.MustCompile(`^[0-9a-f]{16}$`)

func ValidComposeOperationScope(server, project string) bool {
	return composeHostSyntax.MatchString(server) && composeProjectSyntax.MatchString(project)
}

// ReserveComposeOperation persists an unresolved receipt before any Compose
// mutation. All actors/actions share the exact server/project guard. Only the
// live pre-request audit entry for this exact action and scope may acquire it.
func (s *Store) ReserveComposeOperation(ctx context.Context, server, project, action string, auditID int64) error {
	if !ValidComposeOperationScope(server, project) || auditID <= 0 {
		return ErrComposeOperationInvalid
	}
	target := server + " / " + project + " / " + action
	result, err := s.db.ExecContext(ctx, `INSERT INTO compose_operation_receipts(server_id,project,audit_id,status)
SELECT ?,?,?,'unresolved' WHERE EXISTS (
 SELECT 1 FROM audit_entries WHERE id=? AND action=? AND target=? AND outcome='pending' AND http_status=0
)
ON CONFLICT(server_id,project) DO UPDATE SET audit_id=excluded.audit_id,status='unresolved'
WHERE compose_operation_receipts.status='completed' AND compose_operation_receipts.audit_id<excluded.audit_id`,
		server, project, auditID, auditID, ComposeActionAuditPattern, target)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrComposeOperationUnresolved
	}
	return nil
}

// CompleteComposeOperation records success only after all requested steps
// returned a verified zero exit from the existing runner. No timer, replay,
// reopen, read, or failure clears an unresolved receipt.
func (s *Store) CompleteComposeOperation(ctx context.Context, server, project string, auditID int64) error {
	result, err := s.db.ExecContext(ctx, `UPDATE compose_operation_receipts SET status='completed'
WHERE server_id=? AND project=? AND audit_id=? AND status='unresolved'`, server, project, auditID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrComposeOperationUnresolved
	}
	return nil
}

const maxComposeUnresolvedProjects = 100

var ErrComposeReceiptSession = errors.New("compose receipt session no longer valid")

// ReadComposeUnresolvedProjects projects only the currently selected target.
// The legacy console grants all authenticated users visibility of registered
// servers; no new organization or delegated permission is implied. Session
// revalidation and target admission happen in the same SQLite read snapshot.
func (s *Store) ReadComposeUnresolvedProjects(ctx context.Context, actor int64, sessionToken, server string) ([]string, bool, error) {
	if actor <= 0 || sessionToken == "" {
		return nil, false, ErrComposeReceiptSession
	}
	if !composeHostSyntax.MatchString(server) {
		return nil, false, ErrNotFound
	}
	rows, err := s.db.QueryContext(ctx, `SELECT target.id, receipts.project
FROM sessions AS sess
JOIN users AS actor ON actor.id=sess.user_id
LEFT JOIN servers AS target ON target.id=? AND target.mode='agent'
LEFT JOIN compose_operation_receipts AS receipts
  ON receipts.server_id=target.id AND receipts.status='unresolved'
WHERE actor.id=? AND sess.token_hash=? AND sess.expires_at>?
ORDER BY receipts.project
LIMIT ?`, server, actor, HashToken(sessionToken), time.Now().Unix(), maxComposeUnresolvedProjects+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	projects := make([]string, 0)
	authorized := false
	for rows.Next() {
		authorized = true
		var id, project sql.NullString
		if err := rows.Scan(&id, &project); err != nil {
			return nil, false, err
		}
		if !id.Valid || id.String != server {
			return nil, false, ErrNotFound
		}
		if project.Valid {
			if !composeProjectSyntax.MatchString(project.String) {
				return nil, false, ErrComposeOperationInvalid
			}
			projects = append(projects, project.String)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if !authorized {
		return nil, false, ErrComposeReceiptSession
	}
	if len(projects) > maxComposeUnresolvedProjects {
		return projects[:maxComposeUnresolvedProjects], true, nil
	}
	return projects, false, nil
}
