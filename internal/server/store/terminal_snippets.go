package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// TerminalSnippet represents a reusable shell command snippet stored in terminal_snippets.
type TerminalSnippet struct {
	ID          string `json:"id"`
	OrgID       string `json:"org_id"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Command     string `json:"command"`
	Description string `json:"description"`
	IsBuiltin   bool   `json:"is_builtin"`
	CreatedBy   string `json:"created_by"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

// ListTerminalSnippets lists snippets visible to orgID (including built-in default snippets).
func (s *Store) ListTerminalSnippets(ctx context.Context, orgID, category, query string) ([]TerminalSnippet, error) {
	if orgID == "" {
		orgID = "default"
	}
	q := `SELECT id, org_id, name, category, command, description, is_builtin, created_by, created_at, updated_at
		FROM terminal_snippets
		WHERE (org_id = ? OR is_builtin = 1)`
	args := []any{orgID}
	if cat := strings.TrimSpace(category); cat != "" {
		q += ` AND category = ?`
		args = append(args, cat)
	}
	if search := strings.TrimSpace(query); search != "" {
		like := "%" + strings.ToLower(search) + "%"
		q += ` AND (LOWER(name) LIKE ? OR LOWER(command) LIKE ? OR LOWER(description) LIKE ?)`
		args = append(args, like, like, like)
	}
	q += ` ORDER BY is_builtin DESC, category ASC, created_at DESC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TerminalSnippet, 0)
	for rows.Next() {
		var sn TerminalSnippet
		var builtin int
		if err := rows.Scan(&sn.ID, &sn.OrgID, &sn.Name, &sn.Category, &sn.Command, &sn.Description, &builtin, &sn.CreatedBy, &sn.CreatedAt, &sn.UpdatedAt); err != nil {
			return nil, err
		}
		sn.IsBuiltin = builtin == 1
		out = append(out, sn)
	}
	return out, rows.Err()
}

// GetTerminalSnippet retrieves a snippet by ID scoped to orgID (or builtin).
func (s *Store) GetTerminalSnippet(ctx context.Context, orgID, id string) (*TerminalSnippet, error) {
	if orgID == "" {
		orgID = "default"
	}
	var sn TerminalSnippet
	var builtin int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, org_id, name, category, command, description, is_builtin, created_by, created_at, updated_at
		FROM terminal_snippets
		WHERE id = ? AND (org_id = ? OR is_builtin = 1)`, id, orgID).
		Scan(&sn.ID, &sn.OrgID, &sn.Name, &sn.Category, &sn.Command, &sn.Description, &builtin, &sn.CreatedBy, &sn.CreatedAt, &sn.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sn.IsBuiltin = builtin == 1
	return &sn, nil
}

// CreateTerminalSnippet inserts a new custom snippet.
func (s *Store) CreateTerminalSnippet(ctx context.Context, sn TerminalSnippet) (*TerminalSnippet, error) {
	if sn.OrgID == "" {
		sn.OrgID = "default"
	}
	if sn.ID == "" {
		sn.ID = "snip_" + RandomToken(8)
	}
	if sn.Category == "" {
		sn.Category = "general"
	}
	now := time.Now().UTC().Unix()
	sn.CreatedAt = now
	sn.UpdatedAt = now
	sn.IsBuiltin = false
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO terminal_snippets (id, org_id, name, category, command, description, is_builtin, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
		sn.ID, sn.OrgID, sn.Name, sn.Category, sn.Command, sn.Description, sn.CreatedBy, sn.CreatedAt, sn.UpdatedAt,
	); err != nil {
		return nil, err
	}
	return &sn, nil
}

// UpdateTerminalSnippet updates name, category, command, and description for a custom snippet.
func (s *Store) UpdateTerminalSnippet(ctx context.Context, orgID, id string, name, category, command, description *string) (*TerminalSnippet, error) {
	if orgID == "" {
		orgID = "default"
	}
	existing, err := s.GetTerminalSnippet(ctx, orgID, id)
	if err != nil {
		return nil, err
	}
	if existing.IsBuiltin || existing.OrgID != orgID {
		return nil, ErrNotFound
	}
	if name != nil {
		existing.Name = *name
	}
	if category != nil {
		existing.Category = *category
	}
	if command != nil {
		existing.Command = *command
	}
	if description != nil {
		existing.Description = *description
	}
	existing.UpdatedAt = time.Now().UTC().Unix()
	res, err := s.db.ExecContext(ctx, `
		UPDATE terminal_snippets
		SET name = ?, category = ?, command = ?, description = ?, updated_at = ?
		WHERE id = ? AND org_id = ? AND is_builtin = 0`,
		existing.Name, existing.Category, existing.Command, existing.Description, existing.UpdatedAt, id, orgID,
	)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return existing, nil
}

// DeleteTerminalSnippet deletes a custom snippet by ID in orgID.
func (s *Store) DeleteTerminalSnippet(ctx context.Context, orgID, id string) error {
	if orgID == "" {
		orgID = "default"
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM terminal_snippets WHERE id = ? AND org_id = ? AND is_builtin = 0`, id, orgID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
