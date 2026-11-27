package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	platformdb "opshub/internal/platform/db"
)

var ErrRotationInProgress = errors.New("certificate rotation already in progress")

const pkiTablesMigration = `CREATE TABLE pki_authorities (
	id          TEXT PRIMARY KEY,
	org_id      TEXT NOT NULL DEFAULT 'default',
	common_name TEXT NOT NULL,
	cert_pem    TEXT NOT NULL,
	key_enc     TEXT NOT NULL,
	revision    INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
	key_version INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
	fingerprint TEXT NOT NULL UNIQUE,
	is_active   INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
	not_before  BIGINT NOT NULL,
	not_after   BIGINT NOT NULL,
	created_at  BIGINT NOT NULL
);
CREATE INDEX idx_pki_authorities_org_active ON pki_authorities (org_id, is_active);

CREATE TABLE agent_certificates (
	id                 TEXT PRIMARY KEY,
	org_id             TEXT NOT NULL DEFAULT 'default',
	server_id          TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
	authority_id       TEXT NOT NULL REFERENCES pki_authorities(id),
	serial             TEXT NOT NULL UNIQUE,
	fingerprint_sha256 TEXT NOT NULL UNIQUE,
	cert_pem           TEXT NOT NULL,
	state              TEXT NOT NULL CHECK (state IN ('active', 'rotating', 'revoked', 'expired')),
	revoke_reason      TEXT NOT NULL DEFAULT '',
	not_before         BIGINT NOT NULL,
	not_after          BIGINT NOT NULL,
	revoked_at         BIGINT NOT NULL DEFAULT 0,
	created_at         BIGINT NOT NULL
);
CREATE INDEX idx_agent_certs_server_state ON agent_certificates (server_id, state);
CREATE INDEX idx_agent_certs_state_expiry ON agent_certificates (state, not_after);`

// PKIAuthority stores an encrypted internal Root CA for agent mTLS.
type PKIAuthority struct {
	ID          string `json:"id"`
	OrgID       string `json:"org_id"`
	CommonName  string `json:"common_name"`
	CertPEM     string `json:"cert_pem"`
	KeyEnc      string `json:"-"`
	Revision    int64  `json:"revision"`
	KeyVersion  int64  `json:"key_version"`
	Fingerprint string `json:"fingerprint"`
	IsActive    bool   `json:"is_active"`
	NotBefore   int64  `json:"not_before"`
	NotAfter    int64  `json:"not_after"`
	CreatedAt   int64  `json:"created_at"`
}

// AgentCertificate records a leaf client certificate issued to a managed agent.
type AgentCertificate struct {
	ID                string `json:"id"`
	OrgID             string `json:"org_id"`
	ServerID          string `json:"server_id"`
	AuthorityID       string `json:"authority_id"`
	Serial            string `json:"serial"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	CertPEM           string `json:"cert_pem"`
	State             string `json:"state"`
	RevokeReason      string `json:"revoke_reason,omitempty"`
	NotBefore         int64  `json:"not_before"`
	NotAfter          int64  `json:"not_after"`
	RevokedAt         int64  `json:"revoked_at,omitempty"`
	CreatedAt         int64  `json:"created_at"`
}

func (s *Store) GetActivePKIAuthority(ctx context.Context, orgID string) (*PKIAuthority, error) {
	if orgID == "" {
		orgID = "default"
	}
	a := &PKIAuthority{}
	var active int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, org_id, common_name, cert_pem, key_enc, revision, key_version,
		       fingerprint, is_active, not_before, not_after, created_at
		FROM pki_authorities
		WHERE org_id = ? AND is_active = 1
		ORDER BY created_at DESC LIMIT 1`, orgID).
		Scan(&a.ID, &a.OrgID, &a.CommonName, &a.CertPEM, &a.KeyEnc, &a.Revision, &a.KeyVersion,
			&a.Fingerprint, &active, &a.NotBefore, &a.NotAfter, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.IsActive = active == 1
	return a, nil
}

func (s *Store) SavePKIAuthority(ctx context.Context, a *PKIAuthority) error {
	if a.OrgID == "" {
		a.OrgID = "default"
	}
	if a.Revision <= 0 {
		a.Revision = 1
	}
	if a.KeyVersion <= 0 {
		a.KeyVersion = 1
	}
	if a.CreatedAt == 0 {
		a.CreatedAt = time.Now().UTC().Unix()
	}
	active := 0
	if a.IsActive {
		active = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO pki_authorities
			(id, org_id, common_name, cert_pem, key_enc, revision, key_version, fingerprint, is_active, not_before, not_after, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET
			common_name = excluded.common_name,
			cert_pem = excluded.cert_pem,
			key_enc = excluded.key_enc,
			revision = excluded.revision,
			key_version = excluded.key_version,
			fingerprint = excluded.fingerprint,
			is_active = excluded.is_active,
			not_before = excluded.not_before,
			not_after = excluded.not_after`,
		a.ID, a.OrgID, a.CommonName, a.CertPEM, a.KeyEnc, a.Revision, a.KeyVersion,
		a.Fingerprint, active, a.NotBefore, a.NotAfter, a.CreatedAt)
	return err
}

const agentCertCols = `id, org_id, server_id, authority_id, serial, fingerprint_sha256, cert_pem, state, revoke_reason, not_before, not_after, revoked_at, created_at`

func scanAgentCert(row interface{ Scan(...any) error }) (*AgentCertificate, error) {
	c := &AgentCertificate{}
	if err := row.Scan(&c.ID, &c.OrgID, &c.ServerID, &c.AuthorityID, &c.Serial, &c.FingerprintSHA256,
		&c.CertPEM, &c.State, &c.RevokeReason, &c.NotBefore, &c.NotAfter, &c.RevokedAt, &c.CreatedAt); err != nil {
		return nil, err
	}
	return c, nil
}

func insertAgentCertTx(ctx context.Context, tx *platformdb.Tx, c *AgentCertificate) error {
	if c.ID == "" {
		c.ID = RandomToken(12)
	}
	if c.OrgID == "" {
		c.OrgID = "default"
	}
	if c.CreatedAt == 0 {
		c.CreatedAt = time.Now().UTC().Unix()
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO agent_certificates
			(id, org_id, server_id, authority_id, serial, fingerprint_sha256, cert_pem, state, revoke_reason, not_before, not_after, revoked_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.OrgID, c.ServerID, c.AuthorityID, c.Serial, c.FingerprintSHA256,
		c.CertPEM, c.State, c.RevokeReason, c.NotBefore, c.NotAfter, c.RevokedAt, c.CreatedAt)
	return err
}

func (s *Store) ListAgentCertificatesByState(ctx context.Context, states ...string) ([]*AgentCertificate, error) {
	if len(states) == 0 {
		return []*AgentCertificate{}, nil
	}
	placeholders := make([]string, len(states))
	args := make([]any, len(states))
	for i, st := range states {
		placeholders[i] = "?"
		args[i] = st
	}
	q := `SELECT ` + agentCertCols + ` FROM agent_certificates WHERE state IN (` + strings.Join(placeholders, ",") + `) ORDER BY created_at ASC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AgentCertificate{}
	for rows.Next() {
		c, err := scanAgentCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListServerAgentCertificates(ctx context.Context, serverID string) ([]*AgentCertificate, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+agentCertCols+` FROM agent_certificates WHERE server_id = ? ORDER BY created_at DESC`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AgentCertificate{}
	for rows.Next() {
		c, err := scanAgentCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RegisterServerWithMTLS atomically validates and consumes the enrollment token,
// enforces QuotaGuard inside the transaction, creates the agent server with
// mtls_enabled = 1 and secret_hash = ”, and persists the initial active leaf certificate.
func (s *Store) RegisterServerWithMTLS(
	ctx context.Context,
	token string,
	host HostInfo,
	prepareGuard func(context.Context) (func(used int) error, error),
	signCert func(serverID string) (*AgentCertificate, error),
) (*Server, *AgentCertificate, error) {
	s.serverAddMu.Lock()
	defer s.serverAddMu.Unlock()

	var checkUsage func(used int) error
	if prepareGuard != nil {
		var err error
		checkUsage, err = prepareGuard(ctx)
		if err != nil {
			return nil, nil, err
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	if err := tx.AdvisoryXactLock(ctx, pgServerQuotaLockKey); err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC().Unix()
	var tokenValid int
	if err := tx.QueryRowContext(ctx,
		`SELECT 1 FROM enroll_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		HashToken(token), now,
	).Scan(&tokenValid); errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	} else if err != nil {
		return nil, nil, err
	}

	if checkUsage != nil {
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers`).Scan(&used); err != nil {
			return nil, nil, err
		}
		if err := checkUsage(used); err != nil {
			return nil, nil, err
		}
	}

	serverID := RandomToken(8)
	cert, err := signCert(serverID)
	if err != nil {
		return nil, nil, err
	}
	cert.ServerID = serverID
	cert.State = "active"

	res, err := tx.ExecContext(ctx, `UPDATE enroll_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		now, HashToken(token), now)
	if err != nil {
		return nil, nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, nil, ErrNotFound
	}

	hostJSON, _ := json.Marshal(host)
	srv := &Server{
		HostAddresses:    agentInventoryAddresses(host),
		Mode:             "agent",
		ID:               serverID,
		Name:             host.Hostname,
		Host:             host,
		MTLSEnabled:      true,
		ActiveCertSHA256: cert.FingerprintSHA256,
		CreatedAt:        now,
	}
	if srv.Name == "" {
		srv.Name = srv.ID
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO servers (id, name, secret_hash, host_json, created_at, mode, mtls_enabled, active_cert_sha256, lan_ip, public_ip, public_ip_source)
		VALUES (?, ?, '', ?, ?, 'agent', 1, ?, ?, ?, ?)`,
		srv.ID, srv.Name, string(hostJSON), srv.CreatedAt, srv.ActiveCertSHA256, srv.LANIP, srv.PublicIP, srv.PublicIPSource); err != nil {
		return nil, nil, err
	}
	if err := insertAgentCertTx(ctx, tx, cert); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return srv, cert, nil
}

// ActivateServerMTLS atomically and irreversibly transitions a legacy agent
// host (mtls_enabled = 0) to mTLS by recording its active certificate, setting
// mtls_enabled = 1, active_cert_sha256, and clearing secret_hash = ”.
func (s *Store) ActivateServerMTLS(ctx context.Context, serverID string, cert *AgentCertificate) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	now := time.Now().UTC().Unix()
	if _, err := tx.ExecContext(ctx, `
		UPDATE agent_certificates
		SET state = 'revoked', revoke_reason = 'replaced', revoked_at = ?
		WHERE server_id = ? AND state IN ('active', 'rotating')`, now, serverID); err != nil {
		return err
	}

	cert.ServerID = serverID
	cert.State = "active"
	if err := insertAgentCertTx(ctx, tx, cert); err != nil {
		return err
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE servers
		SET mtls_enabled = 1, active_cert_sha256 = ?, secret_hash = ''
		WHERE id = ? AND mode = 'agent'`, cert.FingerprintSHA256, serverID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// StageRotatingAgentCertificate persists a staged replacement certificate for
// zero-downtime dual-pin rotation. Unless force is true, it refuses to silently
// overwrite an already pending rotating certificate.
func (s *Store) StageRotatingAgentCertificate(ctx context.Context, serverID string, cert *AgentCertificate, force bool) (*AgentCertificate, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var existing *AgentCertificate
	row := tx.QueryRowContext(ctx, `SELECT `+agentCertCols+` FROM agent_certificates WHERE server_id = ? AND state = 'rotating' LIMIT 1`, serverID)
	c, err := scanAgentCert(row)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		if !force {
			return nil, ErrRotationInProgress
		}
		existing = c
		now := time.Now().UTC().Unix()
		if _, err := tx.ExecContext(ctx, `
			UPDATE agent_certificates SET state = 'revoked', revoke_reason = 'superseded', revoked_at = ?
			WHERE id = ?`, now, c.ID); err != nil {
			return nil, err
		}
	}

	cert.ServerID = serverID
	cert.State = "rotating"
	if err := insertAgentCertTx(ctx, tx, cert); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return existing, nil
}

// CommitRotatingAgentCertificate promotes the staged certificate matching
// newFingerprint to active, revokes the previous active certificate, and ensures
// servers.mtls_enabled = 1 and secret_hash = ”.
func (s *Store) CommitRotatingAgentCertificate(ctx context.Context, serverID, newFingerprint string) (*AgentCertificate, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var retired *AgentCertificate
	oldCert, err := scanAgentCert(tx.QueryRowContext(ctx,
		`SELECT `+agentCertCols+` FROM agent_certificates WHERE server_id = ? AND state = 'active' LIMIT 1`, serverID))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		retired = oldCert
	}

	now := time.Now().UTC().Unix()
	res, err := tx.ExecContext(ctx, `
		UPDATE agent_certificates SET state = 'active'
		WHERE server_id = ? AND fingerprint_sha256 = ? AND state = 'rotating'`,
		serverID, newFingerprint)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}

	if retired != nil {
		if _, err := tx.ExecContext(ctx, `
			UPDATE agent_certificates SET state = 'revoked', revoke_reason = 'rotated', revoked_at = ?
			WHERE id = ?`, now, retired.ID); err != nil {
			return nil, err
		}
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE servers SET mtls_enabled = 1, active_cert_sha256 = ?, secret_hash = ''
		WHERE id = ? AND mode = 'agent'`, newFingerprint, serverID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return retired, nil
}

func (s *Store) RevokeAgentCertificate(ctx context.Context, fingerprint, reason string) error {
	now := time.Now().UTC().Unix()
	res, err := s.db.ExecContext(ctx, `
		UPDATE agent_certificates SET state = 'revoked', revoke_reason = ?, revoked_at = ?
		WHERE fingerprint_sha256 = ? AND state <> 'revoked'`, reason, now, fingerprint)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
