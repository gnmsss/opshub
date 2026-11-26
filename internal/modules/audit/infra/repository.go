// Package infra implements portable SQLite/PostgreSQL audit trail persistence
// and multi-dimensional query/export repositories.
package infra

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"opshub/internal/modules/audit/domain"
	platformdb "opshub/internal/platform/db"
)

const (
	defaultOrgID     = "default"
	defaultPageLimit = 50
	maxPageLimit     = 1000
	maxExportRows    = 10000
)

// Repository implements domain.AuditSink and domain.AuditQueryRepository.
type Repository struct {
	db *platformdb.DB
}

var (
	_ domain.AuditSink            = (*Repository)(nil)
	_ domain.AuditQueryRepository = (*Repository)(nil)
)

// NewRepository creates an audit Repository backed by db.
func NewRepository(db *platformdb.DB) *Repository {
	return &Repository{db: db}
}

func (r *Repository) Start(ctx context.Context, ev domain.AuditEvent) (string, error) {
	orgID := ev.OrgID
	if orgID == "" {
		orgID = defaultOrgID
	}
	actorID, _ := strconv.ParseInt(ev.ActorID, 10, 64)
	createdAt := ev.CreatedAt.Unix()
	if ev.CreatedAt.IsZero() {
		createdAt = time.Now().UTC().Unix()
	}
	metaJSON := "{}"
	if len(ev.Metadata) > 0 {
		if b, err := json.Marshal(ev.Metadata); err == nil {
			metaJSON = string(b)
		}
	}
	id, err := r.db.InsertReturningID(ctx, `
		INSERT INTO audit_entries (created_at, actor_id, username, action, target, org_id, module, client_ip, request_id, metadata_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, "id",
		createdAt, actorID, ev.Username, ev.Action, ev.Target, orgID, ev.Module, ev.ClientIP, ev.RequestID, metaJSON,
	)
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(id, 10), nil
}

func (r *Repository) Complete(ctx context.Context, id string, httpStatus int, outcome string) error {
	numID, err := strconv.ParseInt(id, 10, 64)
	if err != nil || numID <= 0 {
		return errors.New("audit: invalid audit entry id")
	}
	res, err := r.db.ExecContext(ctx,
		`UPDATE audit_entries SET http_status = ?, outcome = ?, finished_at = ? WHERE id = ? AND outcome = 'pending'`,
		httpStatus, outcome, time.Now().UTC().Unix(), numID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("audit: entry not pending")
	}
	return nil
}

func (r *Repository) Record(ctx context.Context, ev domain.AuditEvent) error {
	orgID := ev.OrgID
	if orgID == "" {
		orgID = defaultOrgID
	}
	actorID, _ := strconv.ParseInt(ev.ActorID, 10, 64)
	now := time.Now().UTC().Unix()
	createdAt := ev.CreatedAt.Unix()
	if ev.CreatedAt.IsZero() {
		createdAt = now
	}
	finishedAt := ev.FinishedAt.Unix()
	if ev.FinishedAt.IsZero() {
		finishedAt = createdAt
	}
	outcome := ev.Outcome
	if outcome == "" {
		outcome = "response_recorded"
	}
	metaJSON := "{}"
	if len(ev.Metadata) > 0 {
		if b, err := json.Marshal(ev.Metadata); err == nil {
			metaJSON = string(b)
		}
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO audit_entries (created_at, actor_id, username, action, target, http_status, outcome, finished_at, org_id, module, client_ip, request_id, metadata_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		createdAt, actorID, ev.Username, ev.Action, ev.Target, ev.HTTPStatus, outcome, finishedAt, orgID, ev.Module, ev.ClientIP, ev.RequestID, metaJSON,
	)
	return err
}

func buildWhereClause(filter domain.AuditFilter) (string, []any, error) {
	clauses := make([]string, 0, 10)
	args := make([]any, 0, 12)

	orgID := strings.TrimSpace(filter.OrgID)
	if orgID == "" {
		orgID = defaultOrgID
	}
	clauses = append(clauses, "org_id = ?")
	args = append(args, orgID)

	if filter.ActorID != "" {
		if id, err := strconv.ParseInt(filter.ActorID, 10, 64); err == nil {
			clauses = append(clauses, "actor_id = ?")
			args = append(args, id)
		} else {
			clauses = append(clauses, "LOWER(username) = LOWER(?)")
			args = append(args, filter.ActorID)
		}
	}
	if actor := strings.TrimSpace(filter.Actor); actor != "" {
		if id, err := strconv.ParseInt(actor, 10, 64); err == nil {
			clauses = append(clauses, "(actor_id = ? OR LOWER(username) = LOWER(?))")
			args = append(args, id, actor)
		} else {
			clauses = append(clauses, "LOWER(username) LIKE LOWER(?)")
			args = append(args, "%"+actor+"%")
		}
	}
	if mod := strings.TrimSpace(filter.Module); mod != "" {
		clauses = append(clauses, "LOWER(module) = LOWER(?)")
		args = append(args, mod)
	}
	if action := strings.TrimSpace(filter.Action); action != "" {
		clauses = append(clauses, "LOWER(action) LIKE LOWER(?)")
		args = append(args, "%"+action+"%")
	}
	if target := strings.TrimSpace(filter.Target); target != "" {
		clauses = append(clauses, "LOWER(target) LIKE LOWER(?)")
		args = append(args, "%"+target+"%")
	}
	if outcome := strings.TrimSpace(filter.Outcome); outcome != "" {
		clauses = append(clauses, "outcome = ?")
		args = append(args, outcome)
	}
	switch strings.ToLower(strings.TrimSpace(filter.Status)) {
	case "":
	case "success", "ok":
		clauses = append(clauses, "http_status >= 200 AND http_status < 400 AND outcome != 'interrupted'")
	case "failed", "error":
		clauses = append(clauses, "(http_status >= 400 OR outcome = 'interrupted')")
	default:
		return "", nil, errors.New("audit: status must be success or failed")
	}
	if filter.FromTime != nil {
		clauses = append(clauses, "created_at >= ?")
		args = append(args, filter.FromTime.UTC().Unix())
	}
	if filter.ToTime != nil {
		clauses = append(clauses, "created_at <= ?")
		args = append(args, filter.ToTime.UTC().Unix())
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		like := "%" + strings.ToLower(q) + "%"
		clauses = append(clauses, "(LOWER(username) LIKE ? OR LOWER(module) LIKE ? OR LOWER(action) LIKE ? OR LOWER(target) LIKE ? OR LOWER(client_ip) LIKE ? OR LOWER(request_id) LIKE ?)")
		args = append(args, like, like, like, like, like, like)
	}
	if cur := strings.TrimSpace(filter.Cursor); cur != "" {
		beforeID, err := strconv.ParseInt(cur, 10, 64)
		if err != nil || beforeID <= 0 {
			return "", nil, errors.New("audit: invalid cursor")
		}
		clauses = append(clauses, "id < ?")
		args = append(args, beforeID)
	}

	return "WHERE " + strings.Join(clauses, " AND "), args, nil
}

func (r *Repository) queryRows(ctx context.Context, filter domain.AuditFilter, limit int) ([]domain.AuditEvent, error) {
	where, args, err := buildWhereClause(filter)
	if err != nil {
		return nil, err
	}
	query := `SELECT id, org_id, actor_id, username, module, action, target, client_ip, request_id, http_status, outcome, metadata_json, created_at, finished_at FROM audit_entries ` + where + ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	events := make([]domain.AuditEvent, 0)
	for rows.Next() {
		var (
			id, actorID, createdAt, finishedAt int64
			ev                                 domain.AuditEvent
			metaJSON                           string
		)
		if err := rows.Scan(
			&id, &ev.OrgID, &actorID, &ev.Username, &ev.Module, &ev.Action, &ev.Target,
			&ev.ClientIP, &ev.RequestID, &ev.HTTPStatus, &ev.Outcome, &metaJSON, &createdAt, &finishedAt,
		); err != nil {
			return nil, err
		}
		ev.ID = strconv.FormatInt(id, 10)
		ev.ActorID = strconv.FormatInt(actorID, 10)
		if createdAt > 0 {
			ev.CreatedAt = time.Unix(createdAt, 0).UTC()
		}
		if finishedAt > 0 {
			ev.FinishedAt = time.Unix(finishedAt, 0).UTC()
		}
		if metaJSON != "" && metaJSON != "{}" {
			var m map[string]any
			if err := json.Unmarshal([]byte(metaJSON), &m); err == nil && len(m) > 0 {
				ev.Metadata = m
			}
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}

func (r *Repository) Query(ctx context.Context, filter domain.AuditFilter) (*domain.AuditPage, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = defaultPageLimit
	}
	if limit > maxPageLimit {
		limit = maxPageLimit
	}
	rows, err := r.queryRows(ctx, filter, limit+1)
	if err != nil {
		return nil, err
	}
	page := &domain.AuditPage{Entries: rows}
	if len(rows) > limit {
		page.Entries = rows[:limit]
		page.NextCursor = page.Entries[limit-1].ID
	}
	return page, nil
}

func (r *Repository) Export(ctx context.Context, filter domain.AuditFilter, maxRows int) ([]domain.AuditEvent, error) {
	if maxRows <= 0 || maxRows > maxExportRows {
		maxRows = maxExportRows
	}
	return r.queryRows(ctx, filter, maxRows)
}
