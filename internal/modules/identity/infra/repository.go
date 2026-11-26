// Package infra implements OpsHub's identity repositories over SQLite/PostgreSQL
// using portable SQL via internal/platform/db.
package infra

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"opshub/internal/modules/identity/domain"
	platformdb "opshub/internal/platform/db"
)

const (
	panelSecuritySettingKey    = "security.panel"
	pgAdminSeatQuotaLockKey int64 = 746192837464
)

// Repository implements domain.UserRepository, domain.MFARepository,
// domain.SessionRepository, and domain.SecuritySettingsRepository.
type Repository struct {
	db     *platformdb.DB
	seatMu sync.Mutex
}

var (
	_ domain.UserRepository             = (*Repository)(nil)
	_ domain.MFARepository              = (*Repository)(nil)
	_ domain.SessionRepository          = (*Repository)(nil)
	_ domain.SecuritySettingsRepository = (*Repository)(nil)
)

// NewRepository creates an identity Repository backed by db.
func NewRepository(db *platformdb.DB) *Repository {
	return &Repository{db: db}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// HashSessionToken returns the SHA-256 hex digest matching store.HashToken.
func HashSessionToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func isUniqueConstraintErr(err error) bool {
	return platformdb.IsUniqueViolation(err)
}

const userSelectCols = `id, org_id, username, display_name, email, password_hash, role, status, is_admin_seat, mfa_enabled, last_login_at, last_login_ip, created_at, updated_at`

func scanUser(row interface{ Scan(...any) error }) (*domain.User, error) {
	u := &domain.User{}
	var isAdminSeat, mfaEnabled int
	err := row.Scan(
		&u.ID, &u.OrgID, &u.Username, &u.DisplayName, &u.Email, &u.PasswordHash,
		&u.Role, &u.Status, &isAdminSeat, &mfaEnabled,
		&u.LastLoginAt, &u.LastLoginIP, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	u.IsAdminSeat = isAdminSeat == 1
	u.MFAEnabled = mfaEnabled == 1
	return u, nil
}

func (r *Repository) ListUsers(ctx context.Context, orgID string) ([]domain.User, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	rows, err := r.db.QueryContext(ctx, `SELECT `+userSelectCols+` FROM users WHERE org_id = ? ORDER BY id ASC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]domain.User, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (r *Repository) GetUserByID(ctx context.Context, id int64) (*domain.User, error) {
	u, err := scanUser(r.db.QueryRowContext(ctx, `SELECT `+userSelectCols+` FROM users WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return u, err
}

func (r *Repository) GetUserByUsername(ctx context.Context, username string) (*domain.User, error) {
	u, err := scanUser(r.db.QueryRowContext(ctx, `SELECT `+userSelectCols+` FROM users WHERE username = ?`, username))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return u, err
}

func (r *Repository) CountActiveAdminSeats(ctx context.Context, orgID string) (int, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	var n int
	err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM users WHERE org_id = ? AND status = 'active' AND is_admin_seat = 1`,
		orgID,
	).Scan(&n)
	return n, err
}

func (r *Repository) CountActiveOwners(ctx context.Context, orgID string) (int, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	var n int
	err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM users WHERE org_id = ? AND status = 'active' AND role = 'owner'`,
		orgID,
	).Scan(&n)
	return n, err
}

func syncOrgRoleBinding(ctx context.Context, tx *platformdb.Tx, orgID string, userID int64, role string, now int64) error {
	roleID := domain.RoleIDForRole(role)
	if roleID == "" {
		return nil
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM user_role_bindings WHERE org_id = ? AND user_id = ? AND group_id IS NULL`,
		orgID, userID,
	); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO user_role_bindings (id, org_id, user_id, role_id, group_id, created_at) VALUES (?, ?, ?, ?, NULL, ?)`,
		"urb_"+randomHex(10), orgID, userID, roleID, now,
	)
	return err
}

func (r *Repository) CreateUserWithQuota(ctx context.Context, u *domain.User, checkQuota func(used int) error) (*domain.User, error) {
	r.seatMu.Lock()
	defer r.seatMu.Unlock()

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := tx.AdvisoryXactLock(ctx, pgAdminSeatQuotaLockKey); err != nil {
		return nil, err
	}

	if u.OrgID == "" {
		u.OrgID = domain.DefaultOrgID
	}
	// Commercial license admin_seats quota is instance-wide across ALL organizations
	// (aligned with entitlement CountAdminSeats) to prevent multi-org quota bypass.
	if checkQuota != nil {
		var used int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM users WHERE status = 'active' AND is_admin_seat = 1`,
		).Scan(&used); err != nil {
			return nil, err
		}
		if err := checkQuota(used); err != nil {
			return nil, err
		}
	}

	id, err := tx.InsertReturningID(ctx, `
		INSERT INTO users (org_id, username, display_name, email, password_hash, role, status, is_admin_seat, mfa_enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`, "id",
		u.OrgID, u.Username, u.DisplayName, u.Email, u.PasswordHash,
		u.Role, u.Status, boolToInt(u.IsAdminSeat), u.CreatedAt, u.UpdatedAt,
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, domain.ErrConflict
		}
		return nil, err
	}
	if err := syncOrgRoleBinding(ctx, tx, u.OrgID, id, u.Role, u.CreatedAt); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	created := *u
	created.ID = id
	return &created, nil
}

func (r *Repository) UpdateUserWithQuota(ctx context.Context, id int64, patch domain.UserPatch, checkQuota func(used int) error) (*domain.User, error) {
	r.seatMu.Lock()
	defer r.seatMu.Unlock()

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := tx.AdvisoryXactLock(ctx, pgAdminSeatQuotaLockKey); err != nil {
		return nil, err
	}

	cur, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userSelectCols+` FROM users WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	next := *cur
	if patch.DisplayName != nil {
		next.DisplayName = *patch.DisplayName
	}
	if patch.Email != nil {
		next.Email = *patch.Email
	}
	if patch.Role != nil {
		next.Role = *patch.Role
	}
	if patch.Status != nil {
		next.Status = *patch.Status
	}
	if patch.IsAdminSeat != nil {
		next.IsAdminSeat = *patch.IsAdminSeat
	}
	if patch.PasswordHash != nil {
		next.PasswordHash = *patch.PasswordHash
	}
	next.UpdatedAt = patch.UpdatedAt

	// Guard against demoting or disabling the last active owner inside the tx.
	wasActiveOwner := cur.Status == domain.StatusActive && cur.Role == domain.RoleOwner
	willBeActiveOwner := next.Status == domain.StatusActive && next.Role == domain.RoleOwner
	if wasActiveOwner && !willBeActiveOwner {
		var ownerCount int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM users WHERE org_id = ? AND status = 'active' AND role = 'owner'`,
			cur.OrgID,
		).Scan(&ownerCount); err != nil {
			return nil, err
		}
		if ownerCount <= 1 {
			return nil, domain.ErrLastOwner
		}
	}

	// Enforce instance-wide admin seat quota across all organizations only when
	// transitioning from non-seat -> active admin seat.
	wasSeat := cur.Status == domain.StatusActive && cur.IsAdminSeat
	willBeSeat := next.Status == domain.StatusActive && next.IsAdminSeat
	if !wasSeat && willBeSeat && checkQuota != nil {
		var used int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM users WHERE status = 'active' AND is_admin_seat = 1`,
		).Scan(&used); err != nil {
			return nil, err
		}
		if err := checkQuota(used); err != nil {
			return nil, err
		}
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE users
		SET display_name = ?, email = ?, role = ?, status = ?, is_admin_seat = ?, password_hash = ?, updated_at = ?
		WHERE id = ?`,
		next.DisplayName, next.Email, next.Role, next.Status, boolToInt(next.IsAdminSeat), next.PasswordHash, next.UpdatedAt, id,
	); err != nil {
		return nil, err
	}

	if patch.Role != nil && *patch.Role != cur.Role {
		if err := syncOrgRoleBinding(ctx, tx, next.OrgID, id, next.Role, next.UpdatedAt); err != nil {
			return nil, err
		}
	}
	if patch.RevokeSessions || next.Status != domain.StatusActive {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &next, nil
}

func (r *Repository) DeleteUser(ctx context.Context, id int64) error {
	r.seatMu.Lock()
	defer r.seatMu.Unlock()

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := tx.AdvisoryXactLock(ctx, pgAdminSeatQuotaLockKey); err != nil {
		return err
	}

	cur, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userSelectCols+` FROM users WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ErrNotFound
	}
	if err != nil {
		return err
	}
	if cur.Status == domain.StatusActive && cur.Role == domain.RoleOwner {
		var ownerCount int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM users WHERE org_id = ? AND status = 'active' AND role = 'owner'`,
			cur.OrgID,
		).Scan(&ownerCount); err != nil {
			return err
		}
		if ownerCount <= 1 {
			return domain.ErrLastOwner
		}
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return tx.Commit()
}

func (r *Repository) RecordLogin(ctx context.Context, userID int64, ip string, at time.Time) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE users SET last_login_at = ?, last_login_ip = ?, updated_at = ? WHERE id = ?`,
		at.Unix(), ip, at.Unix(), userID,
	)
	return err
}

// ---- MFA ----

func (r *Repository) GetMFASecret(ctx context.Context, userID int64) (*domain.MFASecretRecord, error) {
	rec := &domain.MFASecretRecord{}
	err := r.db.QueryRowContext(ctx, `
		SELECT user_id, org_id, method, secret_enc, revision, key_version, last_used_step, verified_at, created_at, updated_at
		FROM user_mfa_secrets WHERE user_id = ?`, userID,
	).Scan(
		&rec.UserID, &rec.OrgID, &rec.Method, &rec.SecretEnc,
		&rec.Revision, &rec.KeyVersion, &rec.LastUsedStep,
		&rec.VerifiedAt, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return rec, err
}

func (r *Repository) UpsertMFASecret(ctx context.Context, rec *domain.MFASecretRecord) error {
	stmt, err := platformdb.UpsertSQL(
		r.db.Dialect(),
		"user_mfa_secrets",
		[]string{"user_id", "org_id", "method", "secret_enc", "revision", "key_version", "last_used_step", "verified_at", "created_at", "updated_at"},
		[]string{"user_id"},
		[]string{"org_id", "method", "secret_enc", "revision", "key_version", "last_used_step", "verified_at", "updated_at"},
	)
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, stmt,
		rec.UserID, rec.OrgID, rec.Method, rec.SecretEnc,
		rec.Revision, rec.KeyVersion, rec.LastUsedStep, rec.VerifiedAt, rec.CreatedAt, rec.UpdatedAt,
	)
	return err
}

func (r *Repository) ActivateMFA(ctx context.Context, userID int64, verifiedAt int64, lastUsedStep int64, recoveryCodeHashes []string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var orgID string
	if err := tx.QueryRowContext(ctx, `SELECT org_id FROM users WHERE id = ?`, userID).Scan(&orgID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		return err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE user_mfa_secrets SET verified_at = ?, last_used_step = ?, updated_at = ? WHERE user_id = ?`,
		verifiedAt, lastUsedStep, verifiedAt, userID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET mfa_enabled = 1, updated_at = ? WHERE id = ?`, verifiedAt, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_mfa_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, h := range recoveryCodeHashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_mfa_recovery_codes (id, org_id, user_id, code_hash, used_at, created_at) VALUES (?, ?, ?, ?, 0, ?)`,
			"mrc_"+randomHex(10), orgID, userID, h, verifiedAt,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (r *Repository) UpdateMFALastUsedStep(ctx context.Context, userID int64, prevStep, newStep int64) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		`UPDATE user_mfa_secrets SET last_used_step = ?, updated_at = ? WHERE user_id = ? AND last_used_step = ? AND last_used_step < ?`,
		newStep, time.Now().Unix(), userID, prevStep, newStep,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (r *Repository) ConsumeRecoveryCode(ctx context.Context, userID int64, codeHash string, usedAt int64) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		`UPDATE user_mfa_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at = 0`,
		usedAt, userID, codeHash,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (r *Repository) DisableMFA(ctx context.Context, userID int64) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM user_mfa_secrets WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_mfa_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET mfa_enabled = 0, updated_at = ? WHERE id = ?`, time.Now().Unix(), userID); err != nil {
		return err
	}
	return tx.Commit()
}

// ---- Sessions ----

func (r *Repository) CreateSessionWithMeta(ctx context.Context, userID int64, orgID, clientIP, userAgent string, mfaVerified bool, ttl time.Duration) (string, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	token := randomHex(32)
	sessID := "ses_" + randomHex(10)
	now := time.Now().UTC()
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO sessions (token_hash, id, org_id, user_id, client_ip, user_agent, mfa_verified, expires_at, last_active_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		HashSessionToken(token), sessID, orgID, userID, clientIP, userAgent,
		boolToInt(mfaVerified), now.Add(ttl).Unix(), now.Unix(), now.Unix(),
	)
	return token, err
}

func (r *Repository) ListUserSessions(ctx context.Context, userID int64, currentTokenHash string) ([]domain.Session, error) {
	now := time.Now().Unix()
	rows, err := r.db.QueryContext(ctx, `
		SELECT token_hash, id, org_id, user_id, client_ip, user_agent, mfa_verified, created_at, last_active_at, expires_at
		FROM sessions
		WHERE user_id = ? AND expires_at > ?
		ORDER BY created_at DESC`,
		userID, now,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]domain.Session, 0)
	for rows.Next() {
		var s domain.Session
		var tokenHash string
		var mfaVerified int
		if err := rows.Scan(&tokenHash, &s.ID, &s.OrgID, &s.UserID, &s.ClientIP, &s.UserAgent, &mfaVerified, &s.CreatedAt, &s.LastActiveAt, &s.ExpiresAt); err != nil {
			return nil, err
		}
		if s.ID == "" && len(tokenHash) >= 24 {
			s.ID = tokenHash[:24]
		}
		s.MFAVerified = mfaVerified == 1
		s.IsCurrent = currentTokenHash != "" && tokenHash == currentTokenHash
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *Repository) RevokeSession(ctx context.Context, userID int64, sessionID string) error {
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM sessions WHERE user_id = ? AND (id = ? OR (id = '' AND substr(token_hash, 1, 24) = ?))`,
		userID, sessionID, sessionID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *Repository) TouchSession(ctx context.Context, tokenHash string, at time.Time) error {
	_, err := r.db.ExecContext(ctx, `UPDATE sessions SET last_active_at = ? WHERE token_hash = ?`, at.Unix(), tokenHash)
	return err
}

// ---- Security Settings (stored in system_settings with revision & key_version) ----

type persistedSecuritySettings struct {
	IPAllowlist       []string `json:"ip_allowlist"`
	EntryPath         string   `json:"entry_path"`
	RequireMFA        bool     `json:"require_mfa"`
	SessionTTLSeconds int      `json:"session_ttl_seconds"`
}

func defaultSecuritySettings() *domain.SecuritySettings {
	return &domain.SecuritySettings{
		IPAllowlist:       []string{},
		EntryPath:         "",
		RequireMFA:        false,
		SessionTTLSeconds: 604800,
	}
}

func (r *Repository) LoadSecuritySettings(ctx context.Context, orgID string) (*domain.SecuritySettings, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	var raw string
	var revision int64
	var updatedAt int64
	err := r.db.QueryRowContext(ctx,
		`SELECT value, revision, updated_at FROM system_settings WHERE org_id = ? AND key = ?`,
		orgID, panelSecuritySettingKey,
	).Scan(&raw, &revision, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultSecuritySettings(), nil
	}
	if err != nil {
		return nil, err
	}
	var persisted persistedSecuritySettings
	if err := json.Unmarshal([]byte(raw), &persisted); err != nil {
		return nil, fmt.Errorf("identity: decode security settings: %w", err)
	}
	if persisted.IPAllowlist == nil {
		persisted.IPAllowlist = []string{}
	}
	if persisted.SessionTTLSeconds <= 0 {
		persisted.SessionTTLSeconds = 604800
	}
	return &domain.SecuritySettings{
		IPAllowlist:       persisted.IPAllowlist,
		EntryPath:         persisted.EntryPath,
		RequireMFA:        persisted.RequireMFA,
		SessionTTLSeconds: persisted.SessionTTLSeconds,
		Revision:          revision,
		UpdatedAt:         updatedAt,
	}, nil
}

func (r *Repository) SaveSecuritySettings(ctx context.Context, orgID string, settings *domain.SecuritySettings) (*domain.SecuritySettings, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var prevRev int64
	err = tx.QueryRowContext(ctx,
		`SELECT revision FROM system_settings WHERE org_id = ? AND key = ?`,
		orgID, panelSecuritySettingKey,
	).Scan(&prevRev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	nextRev := prevRev + 1
	if nextRev < 1 {
		nextRev = 1
	}

	payload, err := json.Marshal(persistedSecuritySettings{
		IPAllowlist:       settings.IPAllowlist,
		EntryPath:         settings.EntryPath,
		RequireMFA:        settings.RequireMFA,
		SessionTTLSeconds: settings.SessionTTLSeconds,
	})
	if err != nil {
		return nil, err
	}

	now := time.Now().Unix()
	upsert, err := platformdb.UpsertSQL(
		r.db.Dialect(),
		"system_settings",
		[]string{"org_id", "key", "value", "is_secret", "revision", "key_version", "updated_at"},
		[]string{"org_id", "key"},
		[]string{"value", "is_secret", "revision", "key_version", "updated_at"},
	)
	if err != nil {
		return nil, err
	}
	// Note: upsert is already dialect-rebound, so execute directly through the tx's dialect-aware path
	// using '?' placeholders via raw tx.ExecContext when SQLite, or rebound when PG.
	// Since UpsertSQL already called Rebind, call ExecContext with the non-rebound query form or Rebind is idempotent on $1.
	if _, err := tx.ExecContext(ctx, upsert, orgID, panelSecuritySettingKey, string(payload), 0, nextRev, 1, now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	saved := *settings
	saved.Revision = nextRev
	saved.UpdatedAt = now
	return &saved, nil
}
