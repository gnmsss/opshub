package infra

import (
	"context"
	"database/sql"
	"errors"

	"opshub/internal/modules/container/domain"
	platformdb "opshub/internal/platform/db"
)

// SQLComposeRepository implements domain.ComposeRepository with portable SQL.
type SQLComposeRepository struct {
	db *platformdb.DB
}

// NewSQLComposeRepository constructs a SQLComposeRepository.
func NewSQLComposeRepository(db *platformdb.DB) *SQLComposeRepository {
	return &SQLComposeRepository{db: db}
}

const composeProjectCols = `id, org_id, server_id, name, work_dir, compose_file, env_enc, revision, key_version, created_at, updated_at`

func scanComposeProject(row interface{ Scan(...any) error }) (*domain.ComposeProject, error) {
	p := &domain.ComposeProject{}
	if err := row.Scan(
		&p.ID, &p.OrgID, &p.ServerID, &p.Name, &p.WorkDir, &p.ComposeFile,
		&p.EnvEnc, &p.Revision, &p.KeyVersion, &p.CreatedAt, &p.UpdatedAt,
	); err != nil {
		return nil, err
	}
	return p, nil
}

func (r *SQLComposeRepository) GetByName(ctx context.Context, orgID, serverID, name string) (*domain.ComposeProject, error) {
	if orgID == "" {
		orgID = "default"
	}
	row := r.db.QueryRowContext(ctx,
		"SELECT "+composeProjectCols+" FROM compose_projects WHERE org_id = ? AND server_id = ? AND name = ?",
		orgID, serverID, name,
	)
	p, err := scanComposeProject(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrComposeNotFound
	}
	return p, err
}

func (r *SQLComposeRepository) ListByServer(ctx context.Context, orgID, serverID string) ([]*domain.ComposeProject, error) {
	if orgID == "" {
		orgID = "default"
	}
	rows, err := r.db.QueryContext(ctx,
		"SELECT "+composeProjectCols+" FROM compose_projects WHERE org_id = ? AND server_id = ? ORDER BY name ASC",
		orgID, serverID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*domain.ComposeProject{}
	for rows.Next() {
		p, err := scanComposeProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (r *SQLComposeRepository) Create(ctx context.Context, proj *domain.ComposeProject) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO compose_projects (id, org_id, server_id, name, work_dir, compose_file, env_enc, revision, key_version, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		proj.ID, proj.OrgID, proj.ServerID, proj.Name, proj.WorkDir, proj.ComposeFile,
		proj.EnvEnc, proj.Revision, proj.KeyVersion, proj.CreatedAt, proj.UpdatedAt,
	)
	return err
}

func (r *SQLComposeRepository) UpdateWithRevision(ctx context.Context, proj *domain.ComposeProject, expectedRevision int) error {
	res, err := r.db.ExecContext(ctx,
		`UPDATE compose_projects
		 SET work_dir = ?, compose_file = ?, env_enc = ?, revision = ?, key_version = ?, updated_at = ?
		 WHERE id = ? AND org_id = ? AND revision = ?`,
		proj.WorkDir, proj.ComposeFile, proj.EnvEnc, proj.Revision, proj.KeyVersion, proj.UpdatedAt,
		proj.ID, proj.OrgID, expectedRevision,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	// Distinguish not found vs stale revision conflict.
	var exists int
	if err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM compose_projects WHERE id = ? AND org_id = ?`,
		proj.ID, proj.OrgID,
	).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		return domain.ErrComposeRevisionConflict
	}
	return domain.ErrComposeNotFound
}

func (r *SQLComposeRepository) Delete(ctx context.Context, orgID, serverID, name string) error {
	if orgID == "" {
		orgID = "default"
	}
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM compose_projects WHERE org_id = ? AND server_id = ? AND name = ?`,
		orgID, serverID, name,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrComposeNotFound
	}
	return nil
}
