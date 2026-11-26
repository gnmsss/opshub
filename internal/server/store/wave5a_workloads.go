package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"opshub/internal/server/secret"
)

const (
	dockerRegistrySecretPurpose = "docker.registry.password"
	installedAppSecretPurpose   = "appstore.installed.params"
)

// DockerRegistry stores credentials for a private Docker registry.
// PasswordEnc is AAD-bound ciphertext (secret.Box.EncryptBound) and is never
// serialized to HTTP JSON responses.
type DockerRegistry struct {
	ID          string `json:"id"`
	OrgID       string `json:"org_id"`
	Name        string `json:"name"`
	ServerURL   string `json:"server_url"`
	Username    string `json:"username"`
	PasswordEnc string `json:"-"`
	HasPassword bool   `json:"has_password"`
	Email       string `json:"email,omitempty"`
	IsDefault   bool   `json:"is_default"`
	Revision    int64  `json:"revision"`
	KeyVersion  int    `json:"key_version"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

func (s *Store) encryptBound(purpose, id string, revision int64, plaintext []byte) (string, error) {
	if len(plaintext) == 0 {
		return "", nil
	}
	box := s.SecretBox()
	if box == nil {
		return "", errors.New("secret box unavailable")
	}
	return box.EncryptBound(secret.Binding{
		Purpose:  purpose,
		ServerID: id,
		Revision: revision,
	}, plaintext)
}

func (s *Store) decryptBound(purpose, id string, revision int64, ciphertext string) ([]byte, error) {
	if ciphertext == "" {
		return nil, nil
	}
	box := s.SecretBox()
	if box == nil {
		return nil, errors.New("secret box unavailable")
	}
	return box.DecryptBound(secret.Binding{
		Purpose:  purpose,
		ServerID: id,
		Revision: revision,
	}, ciphertext)
}

const dockerRegCols = `id, org_id, name, server_url, username, password_enc, email, is_default, revision, key_version, created_at, updated_at`

func scanDockerRegistry(row interface{ Scan(...any) error }) (*DockerRegistry, error) {
	r := &DockerRegistry{}
	var isDef int
	if err := row.Scan(
		&r.ID, &r.OrgID, &r.Name, &r.ServerURL, &r.Username, &r.PasswordEnc,
		&r.Email, &isDef, &r.Revision, &r.KeyVersion, &r.CreatedAt, &r.UpdatedAt,
	); err != nil {
		return nil, err
	}
	r.IsDefault = isDef != 0
	r.HasPassword = r.PasswordEnc != ""
	return r, nil
}

func (s *Store) ListDockerRegistries(ctx context.Context, orgID string) ([]*DockerRegistry, error) {
	orgID = normalizeOrgID(orgID)
	rows, err := s.db.QueryContext(ctx, `SELECT `+dockerRegCols+` FROM docker_registries WHERE org_id = ? ORDER BY is_default DESC, name ASC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DockerRegistry{}
	for rows.Next() {
		r, err := scanDockerRegistry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetDockerRegistry(ctx context.Context, orgID, id string) (*DockerRegistry, error) {
	orgID = normalizeOrgID(orgID)
	r, err := scanDockerRegistry(s.db.QueryRowContext(ctx, `SELECT `+dockerRegCols+` FROM docker_registries WHERE org_id = ? AND id = ?`, orgID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

func (s *Store) CreateDockerRegistry(ctx context.Context, r *DockerRegistry, plainPassword string) error {
	now := time.Now().Unix()
	r.OrgID = normalizeOrgID(r.OrgID)
	if r.ID == "" {
		r.ID = "reg-" + RandomToken(8)
	}
	r.Revision = 1
	if r.KeyVersion < 1 {
		r.KeyVersion = 1
	}
	r.CreatedAt = now
	r.UpdatedAt = now
	enc, err := s.encryptBound(dockerRegistrySecretPurpose, r.ID, r.Revision, []byte(plainPassword))
	if err != nil {
		return err
	}
	r.PasswordEnc = enc
	r.HasPassword = enc != ""
	if r.IsDefault {
		if _, err := s.db.ExecContext(ctx, `UPDATE docker_registries SET is_default = 0 WHERE org_id = ?`, r.OrgID); err != nil {
			return err
		}
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO docker_registries (id, org_id, name, server_url, username, password_enc, email, is_default, revision, key_version, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.OrgID, r.Name, r.ServerURL, r.Username, r.PasswordEnc, r.Email, boolToInt(r.IsDefault), r.Revision, r.KeyVersion, r.CreatedAt, r.UpdatedAt)
	return err
}

// UpdateDockerRegistry updates metadata and optionally rotates the password.
// When updatePassword is false, any existing password is re-encrypted under the
// incremented revision so AAD binding remains valid.
func (s *Store) UpdateDockerRegistry(ctx context.Context, r *DockerRegistry, plainPassword string, updatePassword bool) error {
	r.OrgID = normalizeOrgID(r.OrgID)
	existing, err := s.GetDockerRegistry(ctx, r.OrgID, r.ID)
	if err != nil {
		return err
	}
	secretPlain := plainPassword
	if !updatePassword {
		if existing.PasswordEnc != "" {
			raw, err := s.decryptBound(dockerRegistrySecretPurpose, existing.ID, existing.Revision, existing.PasswordEnc)
			if err != nil {
				return err
			}
			secretPlain = string(raw)
		} else {
			secretPlain = ""
		}
	}
	nextRev := existing.Revision + 1
	enc, err := s.encryptBound(dockerRegistrySecretPurpose, existing.ID, nextRev, []byte(secretPlain))
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	if r.IsDefault {
		if _, err := s.db.ExecContext(ctx, `UPDATE docker_registries SET is_default = 0 WHERE org_id = ? AND id <> ?`, r.OrgID, existing.ID); err != nil {
			return err
		}
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE docker_registries SET name = ?, server_url = ?, username = ?, password_enc = ?, email = ?, is_default = ?, revision = ?, updated_at = ?
		 WHERE org_id = ? AND id = ? AND revision = ?`,
		r.Name, r.ServerURL, r.Username, enc, r.Email, boolToInt(r.IsDefault), nextRev, now,
		r.OrgID, existing.ID, existing.Revision)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	r.Revision = nextRev
	r.PasswordEnc = enc
	r.HasPassword = enc != ""
	r.KeyVersion = existing.KeyVersion
	r.CreatedAt = existing.CreatedAt
	r.UpdatedAt = now
	return nil
}

func (s *Store) DeleteDockerRegistry(ctx context.Context, orgID, id string) error {
	orgID = normalizeOrgID(orgID)
	res, err := s.db.ExecContext(ctx, `DELETE FROM docker_registries WHERE org_id = ? AND id = ?`, orgID, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DecryptDockerRegistryPassword(r *DockerRegistry) (string, error) {
	if r == nil || r.PasswordEnc == "" {
		return "", nil
	}
	b, err := s.decryptBound(dockerRegistrySecretPurpose, r.ID, r.Revision, r.PasswordEnc)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// MatchDockerRegistry finds the best matching registry for an image reference
// (exact host match first, then default registry if no explicit registry host).
func (s *Store) MatchDockerRegistry(ctx context.Context, orgID, imageRef string) (*DockerRegistry, string, error) {
	regs, err := s.ListDockerRegistries(ctx, orgID)
	if err != nil || len(regs) == 0 {
		return nil, "", err
	}
	host := extractImageRegistryHost(imageRef)
	var def *DockerRegistry
	for _, r := range regs {
		if r.IsDefault && def == nil {
			def = r
		}
		if host != "" && strings.EqualFold(normalizeRegistryHost(r.ServerURL), host) {
			pw, err := s.DecryptDockerRegistryPassword(r)
			return r, pw, err
		}
	}
	if host == "" && def != nil {
		pw, err := s.DecryptDockerRegistryPassword(def)
		return def, pw, err
	}
	return nil, "", nil
}

func normalizeRegistryHost(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimSuffix(s, "/")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	return strings.ToLower(s)
}

func extractImageRegistryHost(ref string) string {
	ref = strings.TrimSpace(ref)
	slash := strings.IndexByte(ref, '/')
	if slash <= 0 {
		return ""
	}
	first := ref[:slash]
	if strings.ContainsAny(first, ".:") || first == "localhost" {
		return strings.ToLower(first)
	}
	return ""
}

// ---- Installed App Ledger ----

// InstalledApp tracks an application deployed from the App Store.
type InstalledApp struct {
	ID             string `json:"id"`
	OrgID          string `json:"org_id"`
	ServerID       string `json:"server_id"`
	AppKey         string `json:"app_key"`
	Name           string `json:"name"`
	Version        string `json:"version"`
	ComposeProject string `json:"compose_project"`
	WorkDir        string `json:"work_dir"`
	ParamsEnc      string `json:"-"`
	Status         string `json:"status"`
	Revision       int64  `json:"revision"`
	KeyVersion     int    `json:"key_version"`
	CreatedAt      int64  `json:"created_at"`
	UpdatedAt      int64  `json:"updated_at"`
}

const installedAppCols = `id, org_id, server_id, app_key, name, version, compose_project, work_dir, params_enc, status, revision, key_version, created_at, updated_at`

func scanInstalledApp(row interface{ Scan(...any) error }) (*InstalledApp, error) {
	a := &InstalledApp{}
	err := row.Scan(
		&a.ID, &a.OrgID, &a.ServerID, &a.AppKey, &a.Name, &a.Version,
		&a.ComposeProject, &a.WorkDir, &a.ParamsEnc, &a.Status,
		&a.Revision, &a.KeyVersion, &a.CreatedAt, &a.UpdatedAt,
	)
	return a, err
}

func (s *Store) ListInstalledApps(ctx context.Context, orgID, serverID, appKey string) ([]*InstalledApp, error) {
	orgID = normalizeOrgID(orgID)
	q := `SELECT ` + installedAppCols + ` FROM installed_apps WHERE org_id = ?`
	args := []any{orgID}
	if strings.TrimSpace(serverID) != "" {
		q += ` AND server_id = ?`
		args = append(args, strings.TrimSpace(serverID))
	}
	if strings.TrimSpace(appKey) != "" {
		q += ` AND app_key = ?`
		args = append(args, strings.TrimSpace(appKey))
	}
	q += ` ORDER BY updated_at DESC, created_at DESC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*InstalledApp{}
	for rows.Next() {
		item, err := scanInstalledApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) GetInstalledApp(ctx context.Context, orgID, id string) (*InstalledApp, error) {
	orgID = normalizeOrgID(orgID)
	item, err := scanInstalledApp(s.db.QueryRowContext(ctx, `SELECT `+installedAppCols+` FROM installed_apps WHERE org_id = ? AND id = ?`, orgID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return item, err
}

func (s *Store) CreateInstalledApp(ctx context.Context, app *InstalledApp, params map[string]string) error {
	now := time.Now().Unix()
	app.OrgID = normalizeOrgID(app.OrgID)
	if app.ID == "" {
		app.ID = "app-" + RandomToken(8)
	}
	if app.Version == "" {
		app.Version = "latest"
	}
	if app.Status == "" {
		app.Status = "running"
	}
	app.Revision = 1
	if app.KeyVersion < 1 {
		app.KeyVersion = 1
	}
	app.CreatedAt = now
	app.UpdatedAt = now
	var paramsEnc string
	if len(params) > 0 {
		raw, err := json.Marshal(params)
		if err != nil {
			return err
		}
		paramsEnc, err = s.encryptBound(installedAppSecretPurpose, app.ID, app.Revision, raw)
		if err != nil {
			return err
		}
	}
	app.ParamsEnc = paramsEnc
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO installed_apps (id, org_id, server_id, app_key, name, version, compose_project, work_dir, params_enc, status, revision, key_version, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		app.ID, app.OrgID, app.ServerID, app.AppKey, app.Name, app.Version,
		app.ComposeProject, app.WorkDir, app.ParamsEnc, app.Status,
		app.Revision, app.KeyVersion, app.CreatedAt, app.UpdatedAt)
	return err
}

func (s *Store) UpdateInstalledApp(ctx context.Context, app *InstalledApp, params map[string]string, updateParams bool) error {
	app.OrgID = normalizeOrgID(app.OrgID)
	existing, err := s.GetInstalledApp(ctx, app.OrgID, app.ID)
	if err != nil {
		return err
	}
	nextRev := existing.Revision + 1
	var rawParams []byte
	if updateParams {
		if len(params) > 0 {
			rawParams, err = json.Marshal(params)
			if err != nil {
				return err
			}
		}
	} else if existing.ParamsEnc != "" {
		rawParams, err = s.decryptBound(installedAppSecretPurpose, existing.ID, existing.Revision, existing.ParamsEnc)
		if err != nil {
			return err
		}
	}
	enc, err := s.encryptBound(installedAppSecretPurpose, existing.ID, nextRev, rawParams)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	if app.Name == "" {
		app.Name = existing.Name
	}
	if app.Version == "" {
		app.Version = existing.Version
	}
	if app.Status == "" {
		app.Status = existing.Status
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE installed_apps SET name = ?, version = ?, status = ?, params_enc = ?, revision = ?, updated_at = ?
		 WHERE org_id = ? AND id = ? AND revision = ?`,
		app.Name, app.Version, app.Status, enc, nextRev, now,
		app.OrgID, existing.ID, existing.Revision)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	app.ServerID = existing.ServerID
	app.AppKey = existing.AppKey
	app.ComposeProject = existing.ComposeProject
	app.WorkDir = existing.WorkDir
	app.ParamsEnc = enc
	app.Revision = nextRev
	app.KeyVersion = existing.KeyVersion
	app.CreatedAt = existing.CreatedAt
	app.UpdatedAt = now
	return nil
}

func (s *Store) DecryptInstalledAppParams(app *InstalledApp) (map[string]string, error) {
	out := map[string]string{}
	if app == nil || app.ParamsEnc == "" {
		return out, nil
	}
	raw, err := s.decryptBound(installedAppSecretPurpose, app.ID, app.Revision, app.ParamsEnc)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) DeleteInstalledApp(ctx context.Context, orgID, id string) error {
	orgID = normalizeOrgID(orgID)
	res, err := s.db.ExecContext(ctx, `DELETE FROM installed_apps WHERE org_id = ? AND id = ?`, orgID, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
