package infra

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"opshub/internal/modules/runtime/domain"
	platformdb "opshub/internal/platform/db"
	platformsecret "opshub/internal/platform/secret"
)

// Repository implements domain.Repository using portable SQL and AEAD-bound secret encryption.
type Repository struct {
	db  *platformdb.DB
	box *platformsecret.Box
}

// NewRepository constructs a portable SQL runtime repository.
func NewRepository(db *platformdb.DB, box *platformsecret.Box) *Repository {
	return &Repository{db: db, box: box}
}

func isUniqueErr(err error) bool {
	return platformdb.IsUniqueViolation(err)
}

func (r *Repository) encryptEnv(id string, revision int64, env map[string]string) (string, int, error) {
	if len(env) == 0 {
		kv := 1
		if r.box != nil && r.box.CurrentKeyVersion() > 0 {
			kv = r.box.CurrentKeyVersion()
		}
		return "", kv, nil
	}
	if r.box == nil {
		return "", 0, errors.New("runtime: secret box is required to encrypt app instance env")
	}
	aad, err := platformsecret.FormatAAD("app_instances", id, "env_enc", revision)
	if err != nil {
		return "", 0, err
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return "", 0, err
	}
	kv := r.box.CurrentKeyVersion()
	enc, err := r.box.EncryptBound(kv, aad, raw)
	if err != nil {
		return "", 0, err
	}
	return enc, kv, nil
}

func (r *Repository) decryptEnv(id string, revision int64, enc string) (map[string]string, error) {
	if strings.TrimSpace(enc) == "" {
		return map[string]string{}, nil
	}
	if r.box == nil {
		return nil, errors.New("runtime: secret box is required to decrypt app instance env")
	}
	aad, err := platformsecret.FormatAAD("app_instances", id, "env_enc", revision)
	if err != nil {
		return nil, err
	}
	plain, err := r.box.DecryptBound(aad, enc)
	if err != nil {
		return nil, fmt.Errorf("runtime: decrypt app_instances.env_enc: %w", err)
	}
	env := map[string]string{}
	if err := json.Unmarshal(plain, &env); err != nil {
		return nil, fmt.Errorf("runtime: unmarshal app_instances env: %w", err)
	}
	return env, nil
}

// ---- runtime_installations ----

func scanInstallation(row interface{ Scan(...any) error }) (*domain.RuntimeInstallation, error) {
	inst := &domain.RuntimeInstallation{}
	var lang, mode, status, metaJSON string
	if err := row.Scan(
		&inst.ID, &inst.OrgID, &inst.ServerID, &lang, &inst.Version, &mode,
		&inst.InstallPath, &status, &metaJSON, &inst.CreatedAt, &inst.UpdatedAt,
	); err != nil {
		return nil, err
	}
	inst.Language = domain.Language(lang)
	inst.Mode = domain.Mode(mode)
	inst.Status = domain.InstallStatus(status)
	if strings.TrimSpace(metaJSON) != "" {
		_ = json.Unmarshal([]byte(metaJSON), &inst.Meta)
	}
	return inst, nil
}

func (r *Repository) ListInstallations(ctx context.Context, orgID, serverID string) ([]*domain.RuntimeInstallation, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, org_id, server_id, language, version, mode, install_path, status, meta_json, created_at, updated_at
		FROM runtime_installations
		WHERE org_id = ? AND server_id = ?
		ORDER BY language, version, mode`, orgID, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*domain.RuntimeInstallation{}
	for rows.Next() {
		item, err := scanInstallation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (r *Repository) GetInstallation(ctx context.Context, orgID, id string) (*domain.RuntimeInstallation, error) {
	item, err := scanInstallation(r.db.QueryRowContext(ctx, `
		SELECT id, org_id, server_id, language, version, mode, install_path, status, meta_json, created_at, updated_at
		FROM runtime_installations
		WHERE org_id = ? AND id = ?`, orgID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return item, err
}

func (r *Repository) UpsertInstallation(ctx context.Context, inst *domain.RuntimeInstallation) error {
	metaBytes, err := json.Marshal(inst.Meta)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	if inst.CreatedAt == 0 {
		inst.CreatedAt = now
	}
	if inst.UpdatedAt == 0 {
		inst.UpdatedAt = now
	}
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO runtime_installations (id, org_id, server_id, language, version, mode, install_path, status, meta_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (server_id, language, version, mode) DO UPDATE SET
			install_path = EXCLUDED.install_path,
			status = EXCLUDED.status,
			meta_json = EXCLUDED.meta_json,
			updated_at = EXCLUDED.updated_at`,
		inst.ID, inst.OrgID, inst.ServerID, string(inst.Language), inst.Version, string(inst.Mode),
		inst.InstallPath, string(inst.Status), string(metaBytes), inst.CreatedAt, inst.UpdatedAt)
	if err != nil {
		return err
	}
	// Resolve canonical ID if an existing row was updated on conflict.
	var storedID string
	if qerr := r.db.QueryRowContext(ctx, `
		SELECT id FROM runtime_installations
		WHERE server_id = ? AND language = ? AND version = ? AND mode = ?`,
		inst.ServerID, string(inst.Language), inst.Version, string(inst.Mode)).Scan(&storedID); qerr == nil && storedID != "" {
		inst.ID = storedID
	}
	return nil
}

func (r *Repository) DeleteInstallation(ctx context.Context, orgID, serverID, id string) error {
	res, err := r.db.ExecContext(ctx, `
		DELETE FROM runtime_installations WHERE org_id = ? AND server_id = ? AND id = ?`,
		orgID, serverID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// ---- app_instances ----

const appInstanceCols = `id, org_id, server_id, name, language, runtime_version, mode, root_dir,
	start_argv_json, port, env_enc, run_as_user, auto_restart, status, pid_or_container_id,
	revision, key_version, created_at, updated_at`

func (r *Repository) scanInstance(row interface{ Scan(...any) error }) (*domain.AppInstance, error) {
	inst := &domain.AppInstance{}
	var lang, mode, argvJSON, envEnc, status string
	var autoRestart int
	if err := row.Scan(
		&inst.ID, &inst.OrgID, &inst.ServerID, &inst.Name, &lang, &inst.RuntimeVersion, &mode, &inst.RootDir,
		&argvJSON, &inst.Port, &envEnc, &inst.RunAsUser, &autoRestart, &status, &inst.PIDOrContainerID,
		&inst.Revision, &inst.KeyVersion, &inst.CreatedAt, &inst.UpdatedAt,
	); err != nil {
		return nil, err
	}
	inst.Language = domain.Language(lang)
	inst.Mode = domain.Mode(mode)
	inst.Status = domain.InstanceStatus(status)
	inst.AutoRestart = autoRestart != 0
	if err := json.Unmarshal([]byte(argvJSON), &inst.StartArgv); err != nil || inst.StartArgv == nil {
		inst.StartArgv = []string{}
	}
	env, err := r.decryptEnv(inst.ID, inst.Revision, envEnc)
	if err != nil {
		return nil, err
	}
	inst.Env = env
	inst.EnvKeys = domain.SortedEnvKeys(env)
	return inst, nil
}

func (r *Repository) ListInstances(ctx context.Context, orgID string, filter domain.InstanceFilter) ([]*domain.AppInstance, error) {
	var b strings.Builder
	b.WriteString(`SELECT ` + appInstanceCols + ` FROM app_instances WHERE org_id = ?`)
	args := []any{orgID}
	if filter.ServerID != "" {
		b.WriteString(` AND server_id = ?`)
		args = append(args, filter.ServerID)
	}
	if filter.Language != "" {
		b.WriteString(` AND language = ?`)
		args = append(args, string(filter.Language))
	}
	b.WriteString(` ORDER BY server_id, name`)

	rows, err := r.db.QueryContext(ctx, b.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*domain.AppInstance{}
	for rows.Next() {
		item, err := r.scanInstance(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (r *Repository) GetInstance(ctx context.Context, orgID, id string) (*domain.AppInstance, error) {
	item, err := r.scanInstance(r.db.QueryRowContext(ctx,
		`SELECT `+appInstanceCols+` FROM app_instances WHERE org_id = ? AND id = ?`,
		orgID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return item, err
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (r *Repository) CreateInstance(ctx context.Context, inst *domain.AppInstance) error {
	if inst.Revision < 1 {
		inst.Revision = 1
	}
	argvBytes, err := json.Marshal(inst.StartArgv)
	if err != nil {
		return err
	}
	envEnc, keyVer, err := r.encryptEnv(inst.ID, inst.Revision, inst.Env)
	if err != nil {
		return err
	}
	inst.KeyVersion = keyVer
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO app_instances (
			id, org_id, server_id, name, language, runtime_version, mode, root_dir,
			start_argv_json, port, env_enc, run_as_user, auto_restart, status,
			pid_or_container_id, revision, key_version, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inst.ID, inst.OrgID, inst.ServerID, inst.Name, string(inst.Language), inst.RuntimeVersion, string(inst.Mode), inst.RootDir,
		string(argvBytes), inst.Port, envEnc, inst.RunAsUser, boolToInt(inst.AutoRestart), string(inst.Status),
		inst.PIDOrContainerID, inst.Revision, inst.KeyVersion, inst.CreatedAt, inst.UpdatedAt)
	if err != nil {
		if isUniqueErr(err) {
			return domain.ErrConflict
		}
		return err
	}
	return nil
}

func (r *Repository) UpdateInstance(ctx context.Context, inst *domain.AppInstance) error {
	argvBytes, err := json.Marshal(inst.StartArgv)
	if err != nil {
		return err
	}
	envEnc, keyVer, err := r.encryptEnv(inst.ID, inst.Revision, inst.Env)
	if err != nil {
		return err
	}
	inst.KeyVersion = keyVer
	res, err := r.db.ExecContext(ctx, `
		UPDATE app_instances SET
			name = ?, runtime_version = ?, mode = ?, root_dir = ?, start_argv_json = ?,
			port = ?, env_enc = ?, run_as_user = ?, auto_restart = ?,
			revision = ?, key_version = ?, updated_at = ?
		WHERE org_id = ? AND id = ?`,
		inst.Name, inst.RuntimeVersion, string(inst.Mode), inst.RootDir, string(argvBytes),
		inst.Port, envEnc, inst.RunAsUser, boolToInt(inst.AutoRestart),
		inst.Revision, inst.KeyVersion, inst.UpdatedAt, inst.OrgID, inst.ID)
	if err != nil {
		if isUniqueErr(err) {
			return domain.ErrConflict
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *Repository) UpdateInstanceRuntimeState(ctx context.Context, orgID, id string, status domain.InstanceStatus, pidOrContainerID string) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE app_instances SET status = ?, pid_or_container_id = ?, updated_at = ?
		WHERE org_id = ? AND id = ?`,
		string(status), pidOrContainerID, time.Now().Unix(), orgID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *Repository) DeleteInstance(ctx context.Context, orgID, id string) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM app_instances WHERE org_id = ? AND id = ?`, orgID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}
