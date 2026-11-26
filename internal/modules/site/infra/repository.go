package infra

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"opshub/internal/modules/site/domain"
	platformdb "opshub/internal/platform/db"
	platformsecret "opshub/internal/platform/secret"
)

// NewDNSProvider builds a live domain.DNSProvider from decrypted credentials,
// always locked to the provider's official HTTPS endpoint with an SSRF-hardened client.
func NewDNSProvider(provider domain.DNSProviderType, sec domain.DNSCredentialSecret, client *http.Client) (domain.DNSProvider, error) {
	var opts []DNSProviderOption
	if client != nil {
		opts = append(opts, WithHTTPClient(client))
	}
	switch provider {
	case domain.DNSProviderAliyun:
		return NewAliyunDNSProvider(sec.AccessKeyID, sec.AccessKeySecret, opts...)
	case domain.DNSProviderDNSPod:
		return NewDNSPodProvider(sec.SecretID, sec.SecretKey, opts...)
	case domain.DNSProviderCloudflare:
		return NewCloudflareDNSProvider(sec.APIToken, opts...)
	default:
		return nil, &domain.ValidationError{
			Field:   "provider",
			Message: fmt.Sprintf("unsupported DNS provider %q", provider),
		}
	}
}

// Repository persists dns_credentials (AEAD-encrypted) and site_config_revisions using portable SQL.
type Repository struct {
	db  *platformdb.DB
	box *platformsecret.Box
}

// NewRepository constructs a portable SQL site repository.
func NewRepository(db *platformdb.DB, box *platformsecret.Box) *Repository {
	return &Repository{db: db, box: box}
}

func isUniqueConstraint(err error) bool {
	return platformdb.IsUniqueViolation(err)
}

func (r *Repository) encryptDNSSecret(id string, revision int64, sec domain.DNSCredentialSecret) (string, int, error) {
	if r.box == nil {
		return "", 0, errors.New("site: secret box is required to encrypt DNS credentials")
	}
	aad, err := platformsecret.FormatAAD("dns_credentials", id, "credentials_enc", revision)
	if err != nil {
		return "", 0, err
	}
	raw, err := json.Marshal(sec)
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

func (r *Repository) decryptDNSSecret(id string, revision int64, enc string) (*domain.DNSCredentialSecret, error) {
	if r.box == nil {
		return nil, errors.New("site: secret box is required to decrypt DNS credentials")
	}
	aad, err := platformsecret.FormatAAD("dns_credentials", id, "credentials_enc", revision)
	if err != nil {
		return nil, err
	}
	plain, err := r.box.DecryptBound(aad, enc)
	if err != nil {
		return nil, fmt.Errorf("site: decrypt dns_credentials: %w", err)
	}
	var sec domain.DNSCredentialSecret
	if err := json.Unmarshal(plain, &sec); err != nil {
		return nil, fmt.Errorf("site: unmarshal dns_credentials: %w", err)
	}
	return &sec, nil
}

func (r *Repository) scanDNSCredential(row interface{ Scan(...any) error }) (*domain.DNSCredential, *domain.DNSCredentialSecret, error) {
	cred := &domain.DNSCredential{}
	var provider, enc string
	if err := row.Scan(
		&cred.ID, &cred.OrgID, &cred.Name, &provider, &enc,
		&cred.Revision, &cred.KeyVersion, &cred.CreatedAt, &cred.UpdatedAt,
	); err != nil {
		return nil, nil, err
	}
	cred.Provider = domain.DNSProviderType(provider)
	sec, err := r.decryptDNSSecret(cred.ID, cred.Revision, enc)
	if err != nil {
		return nil, nil, err
	}
	cred.CredentialHint, cred.ConfiguredFields = domain.MaskSecretHint(cred.Provider, *sec)
	return cred, sec, nil
}

func (r *Repository) ListDNSCredentials(ctx context.Context, orgID string) ([]*domain.DNSCredential, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, org_id, name, provider, credentials_enc, revision, key_version, created_at, updated_at
		FROM dns_credentials
		WHERE org_id = ?
		ORDER BY created_at DESC, name`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*domain.DNSCredential{}
	for rows.Next() {
		cred, _, err := r.scanDNSCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, cred)
	}
	return out, rows.Err()
}

func (r *Repository) GetDNSCredential(ctx context.Context, orgID, id string) (*domain.DNSCredential, *domain.DNSCredentialSecret, error) {
	cred, sec, err := r.scanDNSCredential(r.db.QueryRowContext(ctx, `
		SELECT id, org_id, name, provider, credentials_enc, revision, key_version, created_at, updated_at
		FROM dns_credentials
		WHERE org_id = ? AND id = ?`, orgID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, domain.ErrNotFound
	}
	return cred, sec, err
}

func (r *Repository) CreateDNSCredential(ctx context.Context, cred *domain.DNSCredential, sec domain.DNSCredentialSecret) error {
	if cred.Revision < 1 {
		cred.Revision = 1
	}
	enc, kv, err := r.encryptDNSSecret(cred.ID, cred.Revision, sec)
	if err != nil {
		return err
	}
	cred.KeyVersion = kv
	cred.CredentialHint, cred.ConfiguredFields = domain.MaskSecretHint(cred.Provider, sec)
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO dns_credentials (id, org_id, name, provider, credentials_enc, revision, key_version, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cred.ID, cred.OrgID, cred.Name, string(cred.Provider), enc,
		cred.Revision, cred.KeyVersion, cred.CreatedAt, cred.UpdatedAt)
	if err != nil {
		if isUniqueConstraint(err) {
			return domain.ErrConflict
		}
		return err
	}
	return nil
}

func (r *Repository) UpdateDNSCredential(ctx context.Context, cred *domain.DNSCredential, sec *domain.DNSCredentialSecret) error {
	var enc string
	var kv int
	if sec != nil {
		var err error
		enc, kv, err = r.encryptDNSSecret(cred.ID, cred.Revision, *sec)
		if err != nil {
			return err
		}
		cred.KeyVersion = kv
		cred.CredentialHint, cred.ConfiguredFields = domain.MaskSecretHint(cred.Provider, *sec)
		res, err := r.db.ExecContext(ctx, `
			UPDATE dns_credentials
			SET name = ?, provider = ?, credentials_enc = ?, revision = ?, key_version = ?, updated_at = ?
			WHERE org_id = ? AND id = ?`,
			cred.Name, string(cred.Provider), enc, cred.Revision, cred.KeyVersion, cred.UpdatedAt, cred.OrgID, cred.ID)
		if err != nil {
			if isUniqueConstraint(err) {
				return domain.ErrConflict
			}
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return domain.ErrNotFound
		}
		return nil
	}

	res, err := r.db.ExecContext(ctx, `
		UPDATE dns_credentials SET name = ?, updated_at = ?
		WHERE org_id = ? AND id = ?`,
		cred.Name, cred.UpdatedAt, cred.OrgID, cred.ID)
	if err != nil {
		if isUniqueConstraint(err) {
			return domain.ErrConflict
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *Repository) DeleteDNSCredential(ctx context.Context, orgID, id string) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM dns_credentials WHERE org_id = ? AND id = ?`, orgID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// ---- site_config_revisions ----

func (r *Repository) ListSiteRevisions(ctx context.Context, orgID string, siteID int64) ([]*domain.SiteConfigRevision, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, org_id, site_id, config_text, comment, actor, created_at
		FROM site_config_revisions
		WHERE org_id = ? AND site_id = ?
		ORDER BY created_at DESC, id DESC`, orgID, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*domain.SiteConfigRevision{}
	for rows.Next() {
		rev := &domain.SiteConfigRevision{}
		if err := rows.Scan(&rev.ID, &rev.OrgID, &rev.SiteID, &rev.ConfigText, &rev.Comment, &rev.Actor, &rev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, rev)
	}
	return out, rows.Err()
}

func (r *Repository) GetSiteRevision(ctx context.Context, orgID string, siteID int64, revID string) (*domain.SiteConfigRevision, error) {
	rev := &domain.SiteConfigRevision{}
	err := r.db.QueryRowContext(ctx, `
		SELECT id, org_id, site_id, config_text, comment, actor, created_at
		FROM site_config_revisions
		WHERE org_id = ? AND site_id = ? AND id = ?`, orgID, siteID, revID).
		Scan(&rev.ID, &rev.OrgID, &rev.SiteID, &rev.ConfigText, &rev.Comment, &rev.Actor, &rev.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return rev, nil
}

func (r *Repository) CreateSiteRevision(ctx context.Context, rev *domain.SiteConfigRevision) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO site_config_revisions (id, org_id, site_id, config_text, comment, actor, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		rev.ID, rev.OrgID, rev.SiteID, rev.ConfigText, rev.Comment, rev.Actor, rev.CreatedAt)
	return err
}
