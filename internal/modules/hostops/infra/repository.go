// Package infra implements HostOps persistence repositories (portable SQLite +
// PostgreSQL via internal/platform/db) and the remote HostExecutor over AgentRouter.
package infra

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"

	"opshub/internal/modules/hostops/domain"
	platformdb "opshub/internal/platform/db"
)

// Repository implements FirewallNoteRepository and FileTrashRepository using portable SQL.
type Repository struct {
	db *platformdb.DB
}

// NewRepository wraps pdb for HostOps persistence.
func NewRepository(pdb *platformdb.DB) *Repository {
	return &Repository{db: pdb}
}

func newID(prefix string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

var _ domain.LockoutJTIStore = (*Repository)(nil)

// MarkUsed atomically inserts jti into lockout_token_jtis using portable
// ON CONFLICT DO NOTHING and returns true ONLY if this call inserted the row
// (cross-replica atomic single-use guarantee on PostgreSQL and SQLite).
func (r *Repository) MarkUsed(ctx context.Context, jti string, expiresAt int64) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO lockout_token_jtis (jti, expires_at) VALUES (?, ?) ON CONFLICT (jti) DO NOTHING`,
		jti, expiresAt,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// ---- FirewallNoteRepository ----

func (r *Repository) ListFirewallNotes(ctx context.Context, serverID, backend string) (map[string]string, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT rule_key, comment FROM firewall_rule_notes WHERE server_id = ? AND backend = ?`,
		serverID, backend,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var k, c string
		if err := rows.Scan(&k, &c); err != nil {
			return nil, err
		}
		out[k] = c
	}
	return out, rows.Err()
}

func (r *Repository) UpsertFirewallNote(ctx context.Context, orgID, serverID, backend, ruleKey, comment string, updatedAt int64) error {
	if orgID == "" {
		orgID = "default"
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO firewall_rule_notes (id, org_id, server_id, backend, rule_key, comment, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (server_id, backend, rule_key) DO UPDATE SET comment = EXCLUDED.comment, updated_at = EXCLUDED.updated_at`,
		newID("fwn_"), orgID, serverID, backend, ruleKey, comment, updatedAt,
	)
	return err
}

func (r *Repository) DeleteFirewallNote(ctx context.Context, serverID, backend, ruleKey string) error {
	_, err := r.db.ExecContext(ctx,
		`DELETE FROM firewall_rule_notes WHERE server_id = ? AND backend = ? AND rule_key = ?`,
		serverID, backend, ruleKey,
	)
	return err
}

// ---- FileTrashRepository ----

func (r *Repository) CreateTrashRecord(ctx context.Context, rec domain.FileTrashRecord) error {
	orgID := rec.OrgID
	if orgID == "" {
		orgID = "default"
	}
	isDir := 0
	if rec.IsDir {
		isDir = 1
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO file_trash_records (id, org_id, server_id, original_path, trash_path, is_dir, size_bytes, deleted_by, deleted_at, expires_at, restored_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, orgID, rec.ServerID, rec.OriginalPath, rec.TrashPath, isDir, rec.SizeBytes, rec.DeletedBy, rec.DeletedAt, rec.ExpiresAt, rec.RestoredAt,
	)
	return err
}

func scanTrashRecord(row interface{ Scan(...any) error }) (domain.FileTrashRecord, error) {
	var (
		rec   domain.FileTrashRecord
		isDir int
	)
	if err := row.Scan(
		&rec.ID, &rec.OrgID, &rec.ServerID, &rec.OriginalPath, &rec.TrashPath,
		&isDir, &rec.SizeBytes, &rec.DeletedBy, &rec.DeletedAt, &rec.ExpiresAt, &rec.RestoredAt,
	); err != nil {
		return domain.FileTrashRecord{}, err
	}
	rec.IsDir = isDir == 1
	return rec, nil
}

const trashCols = `id, org_id, server_id, original_path, trash_path, is_dir, size_bytes, deleted_by, deleted_at, expires_at, restored_at`

func (r *Repository) ListTrashRecords(ctx context.Context, serverID string) ([]domain.FileTrashRecord, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+trashCols+` FROM file_trash_records WHERE server_id = ? AND restored_at = 0 ORDER BY deleted_at DESC`,
		serverID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.FileTrashRecord, 0)
	for rows.Next() {
		rec, err := scanTrashRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (r *Repository) GetTrashRecord(ctx context.Context, serverID, id string) (*domain.FileTrashRecord, error) {
	rec, err := scanTrashRecord(r.db.QueryRowContext(ctx,
		`SELECT `+trashCols+` FROM file_trash_records WHERE server_id = ? AND id = ?`,
		serverID, id,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: trash item %q not found", domain.ErrNotFound, id)
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (r *Repository) MarkTrashRestored(ctx context.Context, serverID, id string, restoredAt int64) error {
	res, err := r.db.ExecContext(ctx,
		`UPDATE file_trash_records SET restored_at = ? WHERE server_id = ? AND id = ? AND restored_at = 0`,
		restoredAt, serverID, id,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: trash item %q not found or already restored", domain.ErrNotFound, id)
	}
	return nil
}

func (r *Repository) DeleteTrashRecord(ctx context.Context, serverID, id string) error {
	_, err := r.db.ExecContext(ctx,
		`DELETE FROM file_trash_records WHERE server_id = ? AND id = ?`,
		serverID, id,
	)
	return err
}

func (r *Repository) ListExpiredTrashRecords(ctx context.Context, serverID string, nowUnix int64) ([]domain.FileTrashRecord, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+trashCols+` FROM file_trash_records WHERE server_id = ? AND restored_at = 0 AND expires_at <= ? ORDER BY expires_at ASC`,
		serverID, nowUnix,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.FileTrashRecord, 0)
	for rows.Next() {
		rec, err := scanTrashRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
