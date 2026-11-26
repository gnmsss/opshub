package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/secret"
)

func TestSiteKeyPEMEncryptedAtRestAndLegacyCompatible(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "sites-enc.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	box, err := secret.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srvID := artifactTestServer(t, s, "tls-host")

	// 1. Insert a legacy plaintext key_pem row before configuring secretBox.
	legacyKey := "-----BEGIN PRIVATE KEY-----\nLEGACY-PLAINTEXT-KEY-MATERIAL\n-----END PRIVATE KEY-----\n"
	legacySite := &Site{
		ServerID:   srvID,
		Name:       "legacy.example.com",
		Domains:    []string{"legacy.example.com"},
		Type:       "static",
		Config:     SiteConfig{Root: "/var/www/legacy"},
		CertIssuer: "custom",
		CertPEM:    "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n",
		KeyPEM:     legacyKey,
	}
	if err := s.SaveSite(ctx, legacySite); err != nil {
		t.Fatal(err)
	}

	// Verify raw DB currently holds plaintext.
	var rawBefore string
	if err := s.db.QueryRowContext(ctx, `SELECT key_pem FROM sites WHERE id = ?`, legacySite.ID).Scan(&rawBefore); err != nil {
		t.Fatal(err)
	}
	if rawBefore != legacyKey {
		t.Fatalf("expected legacy plaintext before box enabled, got %q", rawBefore)
	}

	// 2. Enable SecretBox: legacy plaintext row must remain transparently readable.
	s.SetSecretBox(box)
	gotLegacy, err := s.GetSite(ctx, legacySite.ID)
	if err != nil {
		t.Fatalf("read legacy plaintext row with box: %v", err)
	}
	if gotLegacy.KeyPEM != legacyKey {
		t.Fatalf("legacy key mismatch: got %q", gotLegacy.KeyPEM)
	}

	// 3. MigratePlaintextSiteKeys transparently encrypts legacy rows in place.
	migrated, err := s.MigratePlaintextSiteKeys(ctx)
	if err != nil {
		t.Fatalf("migrate legacy site keys: %v", err)
	}
	if migrated != 1 {
		t.Fatalf("expected 1 migrated row, got %d", migrated)
	}
	var rawAfter string
	if err := s.db.QueryRowContext(ctx, `SELECT key_pem FROM sites WHERE id = ?`, legacySite.ID).Scan(&rawAfter); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawAfter, "enc:v1:") || strings.Contains(rawAfter, "LEGACY-PLAINTEXT") {
		t.Fatalf("expected encrypted ciphertext in DB, got %q", rawAfter)
	}
	// Re-running migration is a no-op.
	if migrated2, err := s.MigratePlaintextSiteKeys(ctx); err != nil || migrated2 != 0 {
		t.Fatalf("second migration: count=%d err=%v", migrated2, err)
	}
	// Reading back decrypts transparently.
	gotDecrypted, err := s.GetSite(ctx, legacySite.ID)
	if err != nil || gotDecrypted.KeyPEM != legacyKey {
		t.Fatalf("decrypted legacy key mismatch: err=%v key=%q", err, gotDecrypted.KeyPEM)
	}

	// 4. New SaveSite encrypts key_pem at rest while preserving plaintext in memory.
	freshKey := "-----BEGIN EC PRIVATE KEY-----\nFRESH-SECRET-KEY\n-----END EC PRIVATE KEY-----\n"
	freshSite := &Site{
		ServerID:   srvID,
		Name:       "fresh.example.com",
		Domains:    []string{"fresh.example.com"},
		Type:       "static",
		Config:     SiteConfig{Root: "/var/www/fresh"},
		CertIssuer: "letsencrypt",
		CertPEM:    "-----BEGIN CERTIFICATE-----\nFRESH\n-----END CERTIFICATE-----\n",
		KeyPEM:     freshKey,
	}
	if err := s.SaveSite(ctx, freshSite); err != nil {
		t.Fatal(err)
	}
	if freshSite.KeyPEM != freshKey {
		t.Fatalf("SaveSite mutated in-memory KeyPEM: %q", freshSite.KeyPEM)
	}
	var rawFresh string
	if err := s.db.QueryRowContext(ctx, `SELECT key_pem FROM sites WHERE id = ?`, freshSite.ID).Scan(&rawFresh); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawFresh, "enc:v1:") || strings.Contains(rawFresh, "FRESH-SECRET-KEY") {
		t.Fatalf("fresh key was not encrypted at rest: %q", rawFresh)
	}
	sites, err := s.ListSites(ctx, srvID)
	if err != nil || len(sites) != 2 {
		t.Fatalf("ListSites: len=%d err=%v", len(sites), err)
	}
	for _, st := range sites {
		if strings.HasPrefix(st.KeyPEM, "enc:v1:") {
			t.Fatalf("ListSites returned ciphertext instead of decrypted key for %s", st.Name)
		}
	}
}

func TestACMEAccountsPersistence(t *testing.T) {
	ctx := t.Context()
	s := open(t)

	if _, err := s.GetACMEAccount(ctx, "default", "https://acme.example/dir"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	acct := &ACMEAccount{
		ID:            RandomToken(16),
		OrgID:         "default",
		DirectoryURL:  "https://acme.example/dir",
		Email:         "ops@example.com",
		AccountKeyEnc: "enc:bound:v1:opaque-ciphertext",
		Revision:      1,
		KeyVersion:    1,
	}
	if err := s.SaveACMEAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetACMEAccount(ctx, "default", "https://acme.example/dir")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != acct.ID || got.Email != "ops@example.com" || got.AccountKeyEnc != acct.AccountKeyEnc || got.Revision != 1 || got.KeyVersion != 1 {
		t.Fatalf("unexpected ACME account: %+v", got)
	}
	if err := s.UpdateACMEAccountMeta(ctx, "default", "https://acme.example/dir", "new@example.com", "https://acme.example/acct/42"); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetACMEAccount(ctx, "default", "https://acme.example/dir")
	if err != nil || got.Email != "new@example.com" || got.AccountURI != "https://acme.example/acct/42" {
		t.Fatalf("metadata update failed: %+v err=%v", got, err)
	}
}

func TestSiteDomainsSyncAndCollision(t *testing.T) {
	ctx := t.Context()
	s := open(t)
	h1 := artifactTestServer(t, s, "web-1")
	h2 := artifactTestServer(t, s, "web-2")

	s1 := &Site{
		ServerID: h1,
		Name:     "alpha.example.com",
		Domains:  []string{"Alpha.Example.COM", "www.alpha.example.com"},
		Type:     "static",
		Config:   SiteConfig{Root: "/var/www/alpha"},
	}
	if err := s.SaveSite(ctx, s1); err != nil {
		t.Fatal(err)
	}
	doms, err := s.ListSiteDomains(ctx, h1)
	if err != nil || len(doms) != 2 {
		t.Fatalf("expected 2 site_domains rows, got %+v err=%v", doms, err)
	}

	// Duplicate domain on same server must fail with ErrSiteDomainConflict.
	s2 := &Site{
		ServerID: h1,
		Name:     "beta.example.com",
		Domains:  []string{"beta.example.com", "WWW.ALPHA.EXAMPLE.COM"},
		Type:     "static",
		Config:   SiteConfig{Root: "/var/www/beta"},
	}
	if err := s.SaveSite(ctx, s2); !errors.Is(err, ErrSiteDomainConflict) {
		t.Fatalf("expected ErrSiteDomainConflict, got %v", err)
	}
	// Ensure s2 was not partially inserted.
	if list, err := s.ListSites(ctx, h1); err != nil || len(list) != 1 {
		t.Fatalf("failed create left partial site: len=%d err=%v", len(list), err)
	}

	// Same domain on a DIFFERENT server is permitted.
	sOtherHost := &Site{
		ServerID: h2,
		Name:     "alpha.example.com",
		Domains:  []string{"alpha.example.com", "www.alpha.example.com"},
		Type:     "static",
		Config:   SiteConfig{Root: "/var/www/alpha"},
	}
	if err := s.SaveSite(ctx, sOtherHost); err != nil {
		t.Fatalf("same domain on different server failed: %v", err)
	}

	// Updating s1 releases old domain so s2 can claim it.
	s1.Domains = []string{"alpha.example.com"}
	if err := s.SaveSite(ctx, s1); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSite(ctx, s2); err != nil {
		t.Fatalf("released domain should be claimable: %v", err)
	}

	// Deleting s2 frees its domains.
	if err := s.DeleteSite(ctx, s2.ID); err != nil {
		t.Fatal(err)
	}
	doms, err = s.ListSiteDomains(ctx, h1)
	if err != nil || len(doms) != 1 || doms[0].Domain != "alpha.example.com" {
		t.Fatalf("site_domains after delete: %+v err=%v", doms, err)
	}
}

func TestSiteDomainsBackfillOnUpgrade(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "upgrade.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_version (version INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for i, m := range migrations {
		if m == siteDomainsMigration {
			break
		}
		if _, err := db.ExecContext(ctx, m); err != nil {
			t.Fatalf("migration %d: %v", i+1, err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO schema_version (version) VALUES (?)`, i+1); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Unix()
	if _, err := db.ExecContext(ctx, `INSERT INTO servers (id, name, secret_hash, created_at, mode) VALUES ('srv-old', 'old', 'h', ?, 'agent')`, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO sites (server_id, name, domains, type, config, created_at, updated_at)
		VALUES ('srv-old', 'old.example.com', '["old.example.com","www.old.example.com"]', 'static', '{}', ?, ?)`, now, now); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	doms, err := s.ListSiteDomains(ctx, "srv-old")
	if err != nil || len(doms) != 2 {
		t.Fatalf("expected 2 backfilled site_domains, got %+v err=%v", doms, err)
	}
}

func TestNonMetricsStoreSQLPortability(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	forbidden := []string{
		"typeof(",
		"NOT GLOB",
		"INSERT OR REPLACE",
		"unixepoch(",
		"WHERE 0)",
		"WHERE 0\"",
		"WHERE 0`",
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "metrics.go" {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		content := string(data)
		for _, tok := range forbidden {
			if strings.Contains(content, tok) {
				t.Errorf("%s contains non-portable SQLite construct %q", name, tok)
			}
		}
	}
}
