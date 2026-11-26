package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"

	platformdb "opshub/internal/platform/db"
)

var ErrConflict = errors.New("conflict")

const nodeGroupsTagsMigration = `CREATE TABLE IF NOT EXISTS server_groups (
	id          TEXT PRIMARY KEY,
	org_id      TEXT NOT NULL DEFAULT 'default',
	name        TEXT NOT NULL,
	color       TEXT NOT NULL DEFAULT '#6366f1',
	description TEXT NOT NULL DEFAULT '',
	sort_order  INTEGER NOT NULL DEFAULT 0,
	created_at  BIGINT NOT NULL,
	updated_at  BIGINT NOT NULL,
	UNIQUE (org_id, name)
);
CREATE INDEX IF NOT EXISTS idx_server_groups_org_sort ON server_groups (org_id, sort_order, name);

CREATE TABLE IF NOT EXISTS server_tags (
	org_id      TEXT NOT NULL DEFAULT 'default',
	server_id   TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
	tag         TEXT NOT NULL,
	PRIMARY KEY (server_id, tag)
);
CREATE INDEX IF NOT EXISTS idx_server_tags_org_tag ON server_tags (org_id, tag);

ALTER TABLE servers ADD COLUMN group_id TEXT REFERENCES server_groups(id) ON DELETE SET NULL;
ALTER TABLE servers ADD COLUMN mtls_enabled INTEGER NOT NULL DEFAULT 0 CHECK (mtls_enabled IN (0, 1));
ALTER TABLE servers ADD COLUMN active_cert_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN note TEXT NOT NULL DEFAULT '';`

// ServerGroup represents a logical asset group for organizing managed hosts.
type ServerGroup struct {
	ID          string `json:"id"`
	OrgID       string `json:"org_id"`
	Name        string `json:"name"`
	Color       string `json:"color"`
	Description string `json:"description"`
	SortOrder   int    `json:"sort_order"`
	HostCount   int    `json:"host_count"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

// ServerMetadataPatch describes partial updates applied to a managed server.
type ServerMetadataPatch struct {
	Name    *string
	GroupID *string // nil = unchanged; "" = unassign; non-empty = assign group ID
	Tags    *[]string
	Note    *string
}

func isUniqueViolation(err error) bool {
	return platformdb.IsUniqueViolation(err)
}

func (s *Store) ListServerGroups(ctx context.Context, orgID string) ([]*ServerGroup, error) {
	if orgID == "" {
		orgID = "default"
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT g.id, g.org_id, g.name, g.color, g.description, g.sort_order,
		       COUNT(s.id) AS host_count, g.created_at, g.updated_at
		FROM server_groups g
		LEFT JOIN servers s ON s.group_id = g.id
		WHERE g.org_id = ?
		GROUP BY g.id, g.org_id, g.name, g.color, g.description, g.sort_order, g.created_at, g.updated_at
		ORDER BY g.sort_order ASC, g.name ASC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ServerGroup{}
	for rows.Next() {
		g := &ServerGroup{}
		if err := rows.Scan(&g.ID, &g.OrgID, &g.Name, &g.Color, &g.Description, &g.SortOrder, &g.HostCount, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) GetServerGroup(ctx context.Context, id string) (*ServerGroup, error) {
	g := &ServerGroup{}
	err := s.db.QueryRowContext(ctx, `
		SELECT g.id, g.org_id, g.name, g.color, g.description, g.sort_order,
		       COUNT(s.id) AS host_count, g.created_at, g.updated_at
		FROM server_groups g
		LEFT JOIN servers s ON s.group_id = g.id
		WHERE g.id = ?
		GROUP BY g.id, g.org_id, g.name, g.color, g.description, g.sort_order, g.created_at, g.updated_at`, id).
		Scan(&g.ID, &g.OrgID, &g.Name, &g.Color, &g.Description, &g.SortOrder, &g.HostCount, &g.CreatedAt, &g.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return g, err
}

func (s *Store) CreateServerGroup(ctx context.Context, g *ServerGroup) (*ServerGroup, error) {
	now := time.Now().UTC().Unix()
	out := *g
	if out.ID == "" {
		out.ID = "grp_" + RandomToken(8)
	}
	if out.OrgID == "" {
		out.OrgID = "default"
	}
	if out.Color == "" {
		out.Color = "#6366f1"
	}
	out.CreatedAt = now
	out.UpdatedAt = now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO server_groups (id, org_id, name, color, description, sort_order, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		out.ID, out.OrgID, out.Name, out.Color, out.Description, out.SortOrder, out.CreatedAt, out.UpdatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return &out, nil
}

func (s *Store) UpdateServerGroup(ctx context.Context, id string, name, color, description *string, sortOrder *int) (*ServerGroup, error) {
	cur, err := s.GetServerGroup(ctx, id)
	if err != nil {
		return nil, err
	}
	if name != nil {
		cur.Name = *name
	}
	if color != nil {
		cur.Color = *color
	}
	if description != nil {
		cur.Description = *description
	}
	if sortOrder != nil {
		cur.SortOrder = *sortOrder
	}
	cur.UpdatedAt = time.Now().UTC().Unix()
	_, err = s.db.ExecContext(ctx, `
		UPDATE server_groups SET name = ?, color = ?, description = ?, sort_order = ?, updated_at = ?
		WHERE id = ?`,
		cur.Name, cur.Color, cur.Description, cur.SortOrder, cur.UpdatedAt, id)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return cur, nil
}

// DeleteServerGroup deletes a group while cleanly unassigning all its hosts
// (never deleting any hosts).
func (s *Store) DeleteServerGroup(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `UPDATE servers SET group_id = NULL WHERE group_id = ?`, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM server_groups WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

func (s *Store) ListServerTagsMap(ctx context.Context) (map[string][]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT server_id, tag FROM server_tags ORDER BY server_id ASC, tag ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var sid, tag string
		if err := rows.Scan(&sid, &tag); err != nil {
			return nil, err
		}
		out[sid] = append(out[sid], tag)
	}
	return out, rows.Err()
}

func (s *Store) GetServerTags(ctx context.Context, serverID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tag FROM server_tags WHERE server_id = ? ORDER BY tag ASC`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var tag string
		if err := rows.Scan(&tag); err != nil {
			return nil, err
		}
		out = append(out, tag)
	}
	return out, rows.Err()
}

// UpdateServerMetadata applies a partial metadata update (name, group_id, tags, note)
// atomically. Renaming via this path remains agent-only to preserve SSH CAS separation.
func (s *Store) UpdateServerMetadata(ctx context.Context, id string, patch ServerMetadataPatch) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var mode string
	var curName, curNote string
	var curGroup sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT mode, name, group_id, note FROM servers WHERE id = ?`, id).
		Scan(&mode, &curName, &curGroup, &curNote)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	if patch.Name != nil {
		if mode != "agent" {
			return ErrNotFound
		}
		curName = *patch.Name
	}

	if patch.GroupID != nil {
		if *patch.GroupID == "" {
			curGroup = sql.NullString{}
		} else {
			var one int
			if err := tx.QueryRowContext(ctx, `SELECT 1 FROM server_groups WHERE id = ?`, *patch.GroupID).Scan(&one); errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			} else if err != nil {
				return err
			}
			curGroup = sql.NullString{String: *patch.GroupID, Valid: true}
		}
	}

	if patch.Note != nil {
		curNote = *patch.Note
	}

	if _, err := tx.ExecContext(ctx, `UPDATE servers SET name = ?, group_id = ?, note = ? WHERE id = ?`,
		curName, curGroup, curNote, id); err != nil {
		return err
	}

	if patch.Tags != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_tags WHERE server_id = ?`, id); err != nil {
			return err
		}
		seen := map[string]struct{}{}
		deduped := make([]string, 0, len(*patch.Tags))
		for _, t := range *patch.Tags {
			if _, ok := seen[t]; ok {
				continue
			}
			seen[t] = struct{}{}
			deduped = append(deduped, t)
		}
		sort.Strings(deduped)
		for _, tag := range deduped {
			if _, err := tx.ExecContext(ctx, `INSERT INTO server_tags (org_id, server_id, tag) VALUES ('default', ?, ?)`, id, tag); err != nil {
				return err
			}
		}
	}

	return tx.Commit()
}
