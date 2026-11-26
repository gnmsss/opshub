package domain

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// DNSProviderType identifies a supported DNS-01 ACME challenge provider.
type DNSProviderType string

const (
	DNSProviderAliyun     DNSProviderType = "aliyun"
	DNSProviderDNSPod     DNSProviderType = "dnspod"
	DNSProviderCloudflare DNSProviderType = "cloudflare"
)

var (
	ErrNotFound   = errors.New("site: not found")
	ErrConflict   = errors.New("site: already exists")
	ErrValidation = errors.New("site: validation failed")
)

// ValidationError describes a structured domain validation failure.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string { return e.Message }
func (e *ValidationError) Unwrap() error { return ErrValidation }

// DNSProvider manages ACME DNS-01 TXT records for wildcard and standard certificates.
type DNSProvider interface {
	Name() string
	Present(ctx context.Context, domain, value string) error
	CleanUp(ctx context.Context, domain, value string) error
}

// DNSCredentialSecret holds plaintext provider credentials in memory only.
// Never serialize this struct directly in GET HTTP responses.
type DNSCredentialSecret struct {
	// Aliyun DNS
	AccessKeyID     string `json:"access_key_id,omitempty"`
	AccessKeySecret string `json:"access_key_secret,omitempty"`

	// Tencent Cloud DNSPod
	SecretID  string `json:"secret_id,omitempty"`
	SecretKey string `json:"secret_key,omitempty"`

	// Cloudflare
	APIToken string `json:"api_token,omitempty"`
}

// DNSCredential is the safe metadata view of a stored DNS credential (never contains secrets).
type DNSCredential struct {
	ID               string          `json:"id"`
	OrgID            string          `json:"org_id"`
	Name             string          `json:"name"`
	Provider         DNSProviderType `json:"provider"`
	CredentialHint   string          `json:"credential_hint"`
	ConfiguredFields []string        `json:"configured_fields"`
	Revision         int64           `json:"revision"`
	KeyVersion       int             `json:"key_version"`
	CreatedAt        int64           `json:"created_at"`
	UpdatedAt        int64           `json:"updated_at"`
}

// SiteConfigRevision stores a historical Nginx configuration snapshot for 1-click rollback.
type SiteConfigRevision struct {
	ID         string `json:"id"`
	OrgID      string `json:"org_id"`
	SiteID     int64  `json:"site_id"`
	ConfigText string `json:"config_text"`
	Comment    string `json:"comment"`
	Actor      string `json:"actor"`
	CreatedAt  int64  `json:"created_at"`
}

// DNSCredentialRepository persists AEAD-encrypted DNS provider credentials.
type DNSCredentialRepository interface {
	ListDNSCredentials(ctx context.Context, orgID string) ([]*DNSCredential, error)
	GetDNSCredential(ctx context.Context, orgID, id string) (*DNSCredential, *DNSCredentialSecret, error)
	CreateDNSCredential(ctx context.Context, cred *DNSCredential, secret DNSCredentialSecret) error
	UpdateDNSCredential(ctx context.Context, cred *DNSCredential, secret *DNSCredentialSecret) error
	DeleteDNSCredential(ctx context.Context, orgID, id string) error
}

// RevisionRepository persists site_config_revisions entries.
type RevisionRepository interface {
	ListSiteRevisions(ctx context.Context, orgID string, siteID int64) ([]*SiteConfigRevision, error)
	GetSiteRevision(ctx context.Context, orgID string, siteID int64, revID string) (*SiteConfigRevision, error)
	CreateSiteRevision(ctx context.Context, rev *SiteConfigRevision) error
}

// ValidateDNSProviderType checks that p is one of aliyun, dnspod, cloudflare.
func ValidateDNSProviderType(p DNSProviderType) error {
	switch p {
	case DNSProviderAliyun, DNSProviderDNSPod, DNSProviderCloudflare:
		return nil
	default:
		return &ValidationError{
			Field:   "provider",
			Message: fmt.Sprintf("unsupported DNS provider %q (allowed: aliyun, dnspod, cloudflare)", p),
		}
	}
}

// ValidateDNSCredential validates name, provider, and required secret fields.
func ValidateDNSCredential(name string, provider DNSProviderType, secret DNSCredentialSecret) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 128 || strings.ContainsAny(name, "\r\n\x00") {
		return &ValidationError{Field: "name", Message: "name must be 1-128 characters without control bytes"}
	}
	if err := ValidateDNSProviderType(provider); err != nil {
		return err
	}
	switch provider {
	case DNSProviderAliyun:
		if strings.TrimSpace(secret.AccessKeyID) == "" || strings.TrimSpace(secret.AccessKeySecret) == "" {
			return &ValidationError{Field: "credentials", Message: "aliyun requires access_key_id and access_key_secret"}
		}
	case DNSProviderDNSPod:
		if strings.TrimSpace(secret.SecretID) == "" || strings.TrimSpace(secret.SecretKey) == "" {
			return &ValidationError{Field: "credentials", Message: "dnspod requires secret_id and secret_key"}
		}
	case DNSProviderCloudflare:
		if strings.TrimSpace(secret.APIToken) == "" {
			return &ValidationError{Field: "credentials", Message: "cloudflare requires api_token"}
		}
	}
	return nil
}

// MaskSecretHint produces a non-sensitive masked display hint for a credential identifier.
func MaskSecretHint(provider DNSProviderType, secret DNSCredentialSecret) (string, []string) {
	mask := func(s string) string {
		s = strings.TrimSpace(s)
		if len(s) <= 4 {
			return "****"
		}
		if len(s) <= 8 {
			return s[:2] + "****" + s[len(s)-2:]
		}
		return s[:4] + "****" + s[len(s)-4:]
	}
	var fields []string
	hint := "****"
	switch provider {
	case DNSProviderAliyun:
		if secret.AccessKeyID != "" {
			fields = append(fields, "access_key_id")
			hint = mask(secret.AccessKeyID)
		}
		if secret.AccessKeySecret != "" {
			fields = append(fields, "access_key_secret")
		}
	case DNSProviderDNSPod:
		if secret.SecretID != "" {
			fields = append(fields, "secret_id")
			hint = mask(secret.SecretID)
		}
		if secret.SecretKey != "" {
			fields = append(fields, "secret_key")
		}
	case DNSProviderCloudflare:
		if secret.APIToken != "" {
			fields = append(fields, "api_token")
			hint = mask(secret.APIToken)
		}
	}
	return hint, fields
}

// StripDomain normalizes a domain or wildcard domain ("*.Example.COM.") to "example.com".
func StripDomain(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimSuffix(d, ".")
	d = strings.TrimPrefix(d, "*.")
	return d
}

// ACMEChallengeFQDN returns "_acme-challenge.<stripped_domain>".
func ACMEChallengeFQDN(domain string) string {
	return "_acme-challenge." + StripDomain(domain)
}

// CandidateZones returns candidate DNS apex zones from most specific to least specific
// (e.g. "a.b.example.com" -> ["a.b.example.com", "b.example.com", "example.com"]).
func CandidateZones(domain string) []string {
	d := StripDomain(domain)
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return nil
	}
	var zones []string
	for i := 0; i <= len(labels)-2; i++ {
		zones = append(zones, strings.Join(labels[i:], "."))
	}
	return zones
}

// RelativeRecordName computes the relative RR/subdomain label for fqdn within zone.
// For fqdn="_acme-challenge.sub.example.com" and zone="example.com", returns "_acme-challenge.sub".
func RelativeRecordName(fqdn, zone string) string {
	fqdn = strings.TrimSuffix(strings.ToLower(fqdn), ".")
	zone = strings.TrimSuffix(strings.ToLower(zone), ".")
	if fqdn == zone {
		return "@"
	}
	return strings.TrimSuffix(fqdn, "."+zone)
}
