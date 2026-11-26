package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const acmeAccountsMigration = `CREATE TABLE acme_accounts (
	id              TEXT PRIMARY KEY,
	org_id          TEXT NOT NULL DEFAULT 'default',
	directory_url   TEXT NOT NULL,
	email           TEXT NOT NULL DEFAULT '',
	account_uri     TEXT NOT NULL DEFAULT '',
	account_key_enc TEXT NOT NULL,
	revision        INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
	key_version     INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
	created_at      BIGINT NOT NULL,
	updated_at      BIGINT NOT NULL,
	UNIQUE (org_id, directory_url)
);`

// ACMEAccount persists an ACME account's AEAD-encrypted private key and metadata.
type ACMEAccount struct {
	ID            string `json:"id"`
	OrgID         string `json:"org_id"`
	DirectoryURL  string `json:"directory_url"`
	Email         string `json:"email"`
	AccountURI    string `json:"account_uri"`
	AccountKeyEnc string `json:"-"`
	Revision      int64  `json:"revision"`
	KeyVersion    int64  `json:"key_version"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

const acmeAccountCols = `id, org_id, directory_url, email, account_uri, account_key_enc, revision, key_version, created_at, updated_at`

func normalizeOrgID(orgID string) string {
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return "default"
	}
	return orgID
}

func (s *Store) GetACMEAccount(ctx context.Context, orgID, directoryURL string) (*ACMEAccount, error) {
	orgID = normalizeOrgID(orgID)
	a := &ACMEAccount{}
	err := s.db.QueryRowContext(ctx,
		`SELECT `+acmeAccountCols+` FROM acme_accounts WHERE org_id = ? AND directory_url = ?`,
		orgID, directoryURL,
	).Scan(&a.ID, &a.OrgID, &a.DirectoryURL, &a.Email, &a.AccountURI, &a.AccountKeyEnc,
		&a.Revision, &a.KeyVersion, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

func (s *Store) SaveACMEAccount(ctx context.Context, a *ACMEAccount) error {
	if a == nil || strings.TrimSpace(a.DirectoryURL) == "" || strings.TrimSpace(a.AccountKeyEnc) == "" {
		return errors.New("invalid ACME account")
	}
	now := time.Now().Unix()
	a.OrgID = normalizeOrgID(a.OrgID)
	if a.ID == "" {
		a.ID = RandomToken(16)
	}
	if a.Revision < 1 {
		a.Revision = 1
	}
	if a.KeyVersion < 1 {
		a.KeyVersion = 1
	}
	if a.CreatedAt == 0 {
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	_, err := s.db.ExecContext(ctx, `INSERT INTO acme_accounts (
		id, org_id, directory_url, email, account_uri, account_key_enc, revision, key_version, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(org_id, directory_url) DO UPDATE SET
		email = excluded.email,
		account_uri = excluded.account_uri,
		account_key_enc = excluded.account_key_enc,
		revision = excluded.revision,
		key_version = excluded.key_version,
		updated_at = excluded.updated_at`,
		a.ID, a.OrgID, a.DirectoryURL, a.Email, a.AccountURI, a.AccountKeyEnc,
		a.Revision, a.KeyVersion, a.CreatedAt, a.UpdatedAt)
	return err
}

func (s *Store) UpdateACMEAccountMeta(ctx context.Context, orgID, directoryURL, email, accountURI string) error {
	orgID = normalizeOrgID(orgID)
	_, err := s.db.ExecContext(ctx,
		`UPDATE acme_accounts SET email = ?, account_uri = ?, updated_at = ? WHERE org_id = ? AND directory_url = ?`,
		email, accountURI, time.Now().Unix(), orgID, directoryURL)
	return err
}
