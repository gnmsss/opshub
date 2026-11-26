package app

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
	"time"

	"opshub/internal/modules/node/domain"
	"opshub/internal/platform/mtls"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
)

const (
	defaultCACommonName   = "OpsHub Internal Agent CA"
	defaultCAValidity     = 10 * 365 * 24 * time.Hour
	defaultAgentCertValid = 90 * 24 * time.Hour
)

// CAManager manages the persistent built-in Ed25519 Root CA, leaf pin registry,
// and revocation list hydrated from pki_authorities and agent_certificates.
type CAManager struct {
	repo        domain.PKIRepository
	orgID       string
	authorityID string
	ca          *mtls.CA
	pins        *mtls.PinRegistry
	revocations *mtls.RevocationList

	mutMu      sync.RWMutex
	onMutation func(ctx context.Context, event string)
}

// InitCAManager loads the active internal CA from repo (or generates and
// persists a new Ed25519 CA on first boot) and hydrates active/rotating pins
// and unexpired revocations into memory.
func InitCAManager(ctx context.Context, repo domain.PKIRepository, orgID string) (*CAManager, error) {
	if orgID == "" {
		orgID = "default"
	}
	authID, certPEM, keyPEM, err := repo.LoadActiveCA(ctx, orgID)
	var ca *mtls.CA
	if errors.Is(err, domain.ErrNotFound) {
		ca, err = mtls.GenerateCA(defaultCACommonName, defaultCAValidity)
		if err != nil {
			return nil, fmt.Errorf("generate internal CA: %w", err)
		}
		certPEM, keyPEM, err = ca.MarshalPEM()
		if err != nil {
			return nil, fmt.Errorf("marshal internal CA: %w", err)
		}
		authID = "ca_" + store.RandomToken(8)
		if err := repo.SaveActiveCA(ctx, orgID, authID, defaultCACommonName, ca.Fingerprint(), certPEM, keyPEM, ca.Cert.NotBefore.Unix(), ca.Cert.NotAfter.Unix()); err != nil {
			clear(keyPEM)
			return nil, fmt.Errorf("persist internal CA: %w", err)
		}
		clear(keyPEM)
	} else if err != nil {
		return nil, err
	} else {
		defer clear(keyPEM)
		ca, err = mtls.ParseCA(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("parse persisted CA: %w", err)
		}
	}

	mgr := &CAManager{
		repo:        repo,
		orgID:       orgID,
		authorityID: authID,
		ca:          ca,
		pins:        mtls.NewPinRegistry(),
		revocations: mtls.NewRevocationList(),
	}
	if err := mgr.hydrate(ctx, time.Now().UTC()); err != nil {
		return nil, err
	}
	return mgr, nil
}

func (m *CAManager) hydrate(ctx context.Context, now time.Time) error {
	certs, err := m.repo.ListAgentCertificatesByState(ctx, "active", "rotating", "revoked")
	if err != nil {
		return err
	}
	active := make(map[string][32]byte)
	rotating := make(map[string][32]byte)
	revoked := make([]mtls.RevocationEntry, 0)
	for _, c := range certs {
		fp, ok := hub.ParseFingerprintHex(c.FingerprintSHA256)
		if !ok {
			continue
		}
		switch c.State {
		case "active":
			active[c.ServerID] = fp
		case "rotating":
			rotating[c.ServerID] = fp
		case "revoked":
			exp := time.Unix(c.NotAfter, 0).UTC()
			if exp.After(now) {
				revoked = append(revoked, mtls.RevocationEntry{
					Fingerprint: fp,
					Reason:      c.RevokeReason,
					RevokedAt:   time.Unix(c.RevokedAt, 0).UTC(),
					ExpiresAt:   exp,
				})
			}
		}
	}
	m.pins.Sync(active, rotating)
	m.revocations.Sync(revoked)
	return nil
}

// Reload refreshes the in-memory leaf pin registry and CRL revocation cache
// directly from agent_certificates in the shared database.
func (m *CAManager) Reload(ctx context.Context) error {
	if m == nil || m.repo == nil {
		return nil
	}
	return m.hydrate(ctx, time.Now().UTC())
}

// SetOnMutation registers a callback invoked whenever an agent certificate is
// revoked or leaf pins change (used by EE HA ClusterBus CRL broadcast).
func (m *CAManager) SetOnMutation(fn func(ctx context.Context, event string)) {
	if m == nil {
		return
	}
	m.mutMu.Lock()
	m.onMutation = fn
	m.mutMu.Unlock()
}

func (m *CAManager) notifyMutation(ctx context.Context, event string) {
	if m == nil {
		return
	}
	m.mutMu.RLock()
	fn := m.onMutation
	m.mutMu.RUnlock()
	if fn != nil {
		fn(ctx, event)
	}
}

// RevokeCertificate revokes the certificate with fingerprint in the database,
// refreshes local CRL/pins immediately, and emits "mtls.crl.updated".
func (m *CAManager) RevokeCertificate(ctx context.Context, fingerprint, reason string) error {
	if m == nil || m.repo == nil {
		return errors.New("ca manager unavailable")
	}
	if err := m.repo.RevokeAgentCertificate(ctx, fingerprint, reason); err != nil {
		return err
	}
	if err := m.Reload(ctx); err != nil {
		return err
	}
	m.notifyMutation(ctx, "mtls.crl.updated")
	return nil
}

func (m *CAManager) CA() *mtls.CA                     { return m.ca }
func (m *CAManager) AuthorityID() string              { return m.authorityID }
func (m *CAManager) CertPool() *x509.CertPool         { return m.ca.CertPool() }
func (m *CAManager) Pins() *mtls.PinRegistry          { return m.pins }
func (m *CAManager) Revocations() *mtls.RevocationList { return m.revocations }

// PruneExpiredRevocations removes revocation entries whose certificates have expired.
func (m *CAManager) PruneExpiredRevocations(now time.Time) int {
	return m.revocations.PruneExpired(now)
}

// HubConfig returns the hub.MTLSConfig wired to this CAManager.
func (m *CAManager) HubConfig(disableLegacyAgentAuth bool) hub.MTLSConfig {
	return hub.MTLSConfig{
		CA:                     m.ca,
		AuthorityID:            m.authorityID,
		Pins:                   m.pins,
		Revocations:            m.revocations,
		CertValidity:           defaultAgentCertValid,
		DisableLegacyAgentAuth: disableLegacyAgentAuth,
		OnCertStateChanged: func(ctx context.Context, event string) {
			m.notifyMutation(ctx, event)
		},
	}
}
