package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"opshub/internal/modules/site/domain"
	"opshub/internal/modules/site/infra"
)

const defaultOrgID = "default"

// ProviderFactory builds a domain.DNSProvider from decrypted credentials.
type ProviderFactory func(provider domain.DNSProviderType, sec domain.DNSCredentialSecret, client *http.Client) (domain.DNSProvider, error)

// Service implements site rewrite presets, DNS-01 credential management, and config revision history.
type Service struct {
	dnsRepo         domain.DNSCredentialRepository
	revRepo         domain.RevisionRepository
	providerFactory ProviderFactory
	httpClient      *http.Client
}

// NewService constructs a Site application service.
func NewService(dnsRepo domain.DNSCredentialRepository, revRepo domain.RevisionRepository) *Service {
	return &Service{
		dnsRepo:         dnsRepo,
		revRepo:         revRepo,
		providerFactory: infra.NewDNSProvider,
		httpClient:      infra.NewHardenedDNSHTTPClient(),
	}
}

func normOrg(orgID string) string {
	if strings.TrimSpace(orgID) == "" {
		return defaultOrgID
	}
	return orgID
}

func newID(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

// RewritePresets returns the built-in Nginx rewrite preset catalog.
func (s *Service) RewritePresets() []domain.RewritePreset {
	return domain.RewritePresets()
}

// CreateDNSCredentialInput holds parameters for POST /api/dns-credentials.
type CreateDNSCredentialInput struct {
	Name        string                     `json:"name"`
	Provider    domain.DNSProviderType     `json:"provider"`
	Credentials domain.DNSCredentialSecret `json:"credentials"`
}

// UpdateDNSCredentialInput holds partial updates for PATCH /api/dns-credentials/{id}.
type UpdateDNSCredentialInput struct {
	Name        *string                     `json:"name,omitempty"`
	Credentials *domain.DNSCredentialSecret `json:"credentials,omitempty"`
}

// ListDNSCredentials returns safe metadata views for all DNS credentials (never plaintext secrets).
func (s *Service) ListDNSCredentials(ctx context.Context, orgID string) ([]*domain.DNSCredential, error) {
	return s.dnsRepo.ListDNSCredentials(ctx, normOrg(orgID))
}

// CreateDNSCredential validates, encrypts, and stores a DNS provider credential.
func (s *Service) CreateDNSCredential(ctx context.Context, orgID string, in CreateDNSCredentialInput) (*domain.DNSCredential, error) {
	in.Name = strings.TrimSpace(in.Name)
	if err := domain.ValidateDNSCredential(in.Name, in.Provider, in.Credentials); err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	cred := &domain.DNSCredential{
		ID:         newID("dnsc"),
		OrgID:      normOrg(orgID),
		Name:       in.Name,
		Provider:   in.Provider,
		Revision:   1,
		KeyVersion: 1,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if err := s.dnsRepo.CreateDNSCredential(ctx, cred, in.Credentials); err != nil {
		return nil, err
	}
	return cred, nil
}

// UpdateDNSCredential updates name and/or rotates encrypted credentials (incrementing revision).
func (s *Service) UpdateDNSCredential(ctx context.Context, orgID, id string, in UpdateDNSCredentialInput) (*domain.DNSCredential, error) {
	cred, existingSec, err := s.dnsRepo.GetDNSCredential(ctx, normOrg(orgID), id)
	if err != nil {
		return nil, err
	}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" || len(name) > 128 || strings.ContainsAny(name, "\r\n\x00") {
			return nil, &domain.ValidationError{Field: "name", Message: "name must be 1-128 characters without control bytes"}
		}
		cred.Name = name
	}
	var newSec *domain.DNSCredentialSecret
	if in.Credentials != nil {
		if err := domain.ValidateDNSCredential(cred.Name, cred.Provider, *in.Credentials); err != nil {
			return nil, err
		}
		cred.Revision++
		newSec = in.Credentials
	} else {
		// Preserve existing hint/fields from decrypted copy without modifying secret.
		cred.CredentialHint, cred.ConfiguredFields = domain.MaskSecretHint(cred.Provider, *existingSec)
	}
	cred.UpdatedAt = time.Now().Unix()
	if err := s.dnsRepo.UpdateDNSCredential(ctx, cred, newSec); err != nil {
		return nil, err
	}
	return cred, nil
}

// DeleteDNSCredential removes a DNS credential.
func (s *Service) DeleteDNSCredential(ctx context.Context, orgID, id string) error {
	return s.dnsRepo.DeleteDNSCredential(ctx, normOrg(orgID), id)
}

// BuildDNSProvider decrypts credID and constructs a live domain.DNSProvider for ACME DNS-01.
func (s *Service) BuildDNSProvider(ctx context.Context, orgID, credID string) (domain.DNSProvider, error) {
	if strings.TrimSpace(credID) == "" {
		return nil, &domain.ValidationError{Field: "dns_credential_id", Message: "dns_credential_id is required for dns-01 challenge"}
	}
	cred, sec, err := s.dnsRepo.GetDNSCredential(ctx, normOrg(orgID), credID)
	if err != nil {
		return nil, err
	}
	return s.providerFactory(cred.Provider, *sec, s.httpClient)
}

// ---- site_config_revisions ----

// RecordRevision saves an applied Nginx config snapshot for 1-click rollback.
func (s *Service) RecordRevision(ctx context.Context, orgID string, siteID int64, configText, comment, actor string) (*domain.SiteConfigRevision, error) {
	if siteID <= 0 {
		return nil, &domain.ValidationError{Field: "site_id", Message: "site_id must be positive"}
	}
	rev := &domain.SiteConfigRevision{
		ID:         newID("srev"),
		OrgID:      normOrg(orgID),
		SiteID:     siteID,
		ConfigText: configText,
		Comment:    strings.TrimSpace(comment),
		Actor:      strings.TrimSpace(actor),
		CreatedAt:  time.Now().Unix(),
	}
	if err := s.revRepo.CreateSiteRevision(ctx, rev); err != nil {
		return nil, err
	}
	return rev, nil
}

// ListRevisions returns saved config revisions for siteID newest first.
func (s *Service) ListRevisions(ctx context.Context, orgID string, siteID int64) ([]*domain.SiteConfigRevision, error) {
	return s.revRepo.ListSiteRevisions(ctx, normOrg(orgID), siteID)
}

// GetRevision returns a specific saved config revision for siteID.
func (s *Service) GetRevision(ctx context.Context, orgID string, siteID int64, revID string) (*domain.SiteConfigRevision, error) {
	return s.revRepo.GetSiteRevision(ctx, normOrg(orgID), siteID, revID)
}
