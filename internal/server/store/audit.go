package store

import (
	"context"
	"errors"
	"time"
)

type AuditEntry struct {
	ID           int64  `json:"id"`
	OrgID        string `json:"org_id,omitempty"`
	CreatedAt    int64  `json:"created_at"`
	ActorID      int64  `json:"actor_id"`
	Username     string `json:"username"`
	Module       string `json:"module,omitempty"`
	Action       string `json:"action"`
	Target       string `json:"target"`
	ClientIP     string `json:"client_ip,omitempty"`
	RequestID    string `json:"request_id,omitempty"`
	HTTPStatus   int    `json:"http_status"`
	Outcome      string `json:"outcome"`
	MetadataJSON string `json:"metadata_json,omitempty"`
	FinishedAt   int64  `json:"finished_at"`
}

// StartAuditEntry records the request before a handler can change any state.
func (s *Store) StartAuditEntry(ctx context.Context, user *User, action, target string) (int64, error) {
	if !s.wave1aReady {
		return s.db.InsertReturningID(ctx, `
			INSERT INTO audit_entries (created_at, actor_id, username, action, target)
			VALUES (?, ?, ?, ?, ?)`, "id",
			time.Now().Unix(), user.ID, user.Username, action, target)
	}
	meta := AuditMetaFromContext(ctx)
	orgID := meta.OrgID
	if orgID == "" {
		if user != nil && user.OrgID != "" {
			orgID = user.OrgID
		} else {
			orgID = "default"
		}
	}
	module := meta.Module
	if module == "" {
		module = deriveAuditModule(action)
	}
	metaJSON := meta.MetadataJSON
	if metaJSON == "" {
		metaJSON = "{}"
	}
	return s.db.InsertReturningID(ctx, `
		INSERT INTO audit_entries (created_at, actor_id, username, action, target, org_id, module, client_ip, request_id, metadata_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, "id",
		time.Now().Unix(), user.ID, user.Username, action, target, orgID, module, meta.ClientIP, meta.RequestID, metaJSON)
}

func (s *Store) FinishAuditEntry(ctx context.Context, id int64, status int) error {
	return s.CompleteAuditEntry(ctx, id, status, "response_recorded")
}

// CompleteAuditEntry records request transport completion only. Even HTTP 200
// may contain per-operation failures; interruption never implies rollback.
// Status 101 (Switching Protocols) is accepted for WebSocket terminal sessions.
func (s *Store) CompleteAuditEntry(ctx context.Context, id int64, status int, outcome string) error {
	if id <= 0 || (outcome != "response_recorded" && outcome != "interrupted") ||
		(status != 0 && status != 101 && (status < 200 || status > 599)) || (outcome == "response_recorded" && status == 0) {
		return errors.New("invalid audit completion")
	}
	result, err := s.db.ExecContext(ctx, `UPDATE audit_entries SET http_status=?, outcome=?, finished_at=? WHERE id=? AND outcome='pending'`, status, outcome, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("audit entry not pending")
	}
	return nil
}

func (s *Store) ListAuditEntries(ctx context.Context, before int64, limit int) ([]AuditEntry, error) {
	return s.ListAuditEntriesByOrg(ctx, "", before, limit)
}

// ListAuditEntriesByOrg returns audit entries scoped to orgID (or all orgs when
// orgID is empty for legacy internal callers).
func (s *Store) ListAuditEntriesByOrg(ctx context.Context, orgID string, before int64, limit int) ([]AuditEntry, error) {
	if before < 0 || limit < 1 || limit > 1000 {
		return nil, errors.New("invalid audit pagination")
	}
	if !s.wave1aReady {
		query := `SELECT id, created_at, actor_id, username, action, target, http_status, outcome, finished_at FROM audit_entries`
		var args []any
		if before > 0 {
			query += ` WHERE id < ?`
			args = append(args, before)
		}
		rows, err := s.db.QueryContext(ctx, query+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		entries := make([]AuditEntry, 0)
		for rows.Next() {
			var entry AuditEntry
			if err := rows.Scan(&entry.ID, &entry.CreatedAt, &entry.ActorID, &entry.Username, &entry.Action, &entry.Target, &entry.HTTPStatus, &entry.Outcome, &entry.FinishedAt); err != nil {
				return nil, err
			}
			entries = append(entries, entry)
		}
		return entries, rows.Err()
	}
	query := `SELECT id, org_id, created_at, actor_id, username, module, action, target, client_ip, request_id, http_status, outcome, metadata_json, finished_at FROM audit_entries`
	var clauses []string
	var args []any
	if orgID != "" {
		clauses = append(clauses, `org_id = ?`)
		args = append(args, orgID)
	}
	if before > 0 {
		clauses = append(clauses, `id < ?`)
		args = append(args, before)
	}
	if len(clauses) > 0 {
		query += ` WHERE ` + clauses[0]
		for _, c := range clauses[1:] {
			query += ` AND ` + c
		}
	}
	rows, err := s.db.QueryContext(ctx, query+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	entries := make([]AuditEntry, 0)
	for rows.Next() {
		var entry AuditEntry
		if err := rows.Scan(&entry.ID, &entry.OrgID, &entry.CreatedAt, &entry.ActorID, &entry.Username, &entry.Module, &entry.Action, &entry.Target, &entry.ClientIP, &entry.RequestID, &entry.HTTPStatus, &entry.Outcome, &entry.MetadataJSON, &entry.FinishedAt); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}
