package infra

import (
	"context"
	"errors"
	"fmt"

	"opshub/internal/modules/node/domain"
	"opshub/internal/platform/extension"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func actorOrgFromCtx(ctx context.Context) string {
	if actor, ok := extension.ActorFromContext(ctx); ok && actor.OrgID != "" {
		return actor.OrgID
	}
	return ""
}

func normOrg(orgID string) string {
	if orgID == "" {
		return "default"
	}
	return orgID
}

// StoreAdapter implements GroupRepository, ServerRepository, and PKIRepository
// backed by *store.Store and AEAD-bound *secret.Box.
type StoreAdapter struct {
	st  *store.Store
	box *secret.Box
}

// NewStoreAdapter creates a Node store adapter. box is required for PKI key encryption.
func NewStoreAdapter(st *store.Store, box *secret.Box) *StoreAdapter {
	return &StoreAdapter{st: st, box: box}
}

func toDomainGroup(g *store.ServerGroup) *domain.ServerGroup {
	if g == nil {
		return nil
	}
	return &domain.ServerGroup{
		ID:          g.ID,
		OrgID:       g.OrgID,
		Name:        g.Name,
		Color:       g.Color,
		Description: g.Description,
		SortOrder:   g.SortOrder,
		HostCount:   g.HostCount,
		CreatedAt:   g.CreatedAt,
		UpdatedAt:   g.UpdatedAt,
	}
}

func mapStoreErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return domain.ErrNotFound
	case errors.Is(err, store.ErrConflict):
		return domain.ErrConflict
	default:
		return err
	}
}

func (a *StoreAdapter) ListGroups(ctx context.Context, orgID string) ([]*domain.ServerGroup, error) {
	if aOrg := actorOrgFromCtx(ctx); aOrg != "" {
		orgID = aOrg
	}
	rows, err := a.st.ListServerGroups(ctx, orgID)
	if err != nil {
		return nil, err
	}
	out := make([]*domain.ServerGroup, 0, len(rows))
	for _, g := range rows {
		out = append(out, toDomainGroup(g))
	}
	return out, nil
}

func (a *StoreAdapter) GetGroup(ctx context.Context, id string) (*domain.ServerGroup, error) {
	g, err := a.st.GetServerGroup(ctx, id)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if aOrg := actorOrgFromCtx(ctx); aOrg != "" && normOrg(g.OrgID) != aOrg {
		return nil, domain.ErrNotFound
	}
	return toDomainGroup(g), nil
}

func (a *StoreAdapter) CreateGroup(ctx context.Context, in domain.GroupCreateInput) (*domain.ServerGroup, error) {
	orgID := in.OrgID
	if aOrg := actorOrgFromCtx(ctx); aOrg != "" {
		orgID = aOrg
	}
	g, err := a.st.CreateServerGroup(ctx, &store.ServerGroup{
		OrgID:       orgID,
		Name:        in.Name,
		Color:       in.Color,
		Description: in.Description,
		SortOrder:   in.SortOrder,
	})
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return toDomainGroup(g), nil
}

func (a *StoreAdapter) UpdateGroup(ctx context.Context, id string, patch domain.GroupPatch) (*domain.ServerGroup, error) {
	if aOrg := actorOrgFromCtx(ctx); aOrg != "" {
		existing, err := a.st.GetServerGroup(ctx, id)
		if err != nil {
			return nil, mapStoreErr(err)
		}
		if normOrg(existing.OrgID) != aOrg {
			return nil, domain.ErrNotFound
		}
	}
	g, err := a.st.UpdateServerGroup(ctx, id, patch.Name, patch.Color, patch.Description, patch.SortOrder)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return toDomainGroup(g), nil
}

func (a *StoreAdapter) DeleteGroup(ctx context.Context, id string) error {
	if aOrg := actorOrgFromCtx(ctx); aOrg != "" {
		existing, err := a.st.GetServerGroup(ctx, id)
		if err != nil {
			return mapStoreErr(err)
		}
		if normOrg(existing.OrgID) != aOrg {
			return domain.ErrNotFound
		}
	}
	return mapStoreErr(a.st.DeleteServerGroup(ctx, id))
}

func (a *StoreAdapter) ListServers(ctx context.Context) ([]*store.Server, error) {
	all, err := a.st.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	aOrg := actorOrgFromCtx(ctx)
	if aOrg == "" {
		return all, nil
	}
	out := make([]*store.Server, 0, len(all))
	for _, s := range all {
		if normOrg(s.OrgID) == aOrg {
			out = append(out, s)
		}
	}
	return out, nil
}

func (a *StoreAdapter) ListServerTagsMap(ctx context.Context) (map[string][]string, error) {
	return a.st.ListServerTagsMap(ctx)
}

func (a *StoreAdapter) UpdateServerMetadata(ctx context.Context, id string, patch domain.ServerPatch) error {
	return mapStoreErr(a.st.UpdateServerMetadata(ctx, id, store.ServerMetadataPatch{
		Name:    patch.Name,
		GroupID: patch.GroupID,
		Tags:    patch.Tags,
		Note:    patch.Note,
	}))
}

func pkiBinding(orgID, authorityID string, revision, keyVersion int64) secret.Binding {
	if orgID == "" {
		orgID = "default"
	}
	return secret.Binding{
		Purpose:  fmt.Sprintf("pki_authority.kv%d", keyVersion),
		ServerID: orgID + "_" + authorityID,
		Revision: revision,
	}
}

func (a *StoreAdapter) LoadActiveCA(ctx context.Context, orgID string) (string, []byte, []byte, error) {
	if a.box == nil {
		return "", nil, nil, errors.New("node: secret box unavailable for PKI CA")
	}
	rec, err := a.st.GetActivePKIAuthority(ctx, orgID)
	if err != nil {
		return "", nil, nil, mapStoreErr(err)
	}
	keyPEM, err := a.box.DecryptBound(pkiBinding(rec.OrgID, rec.ID, rec.Revision, rec.KeyVersion), rec.KeyEnc)
	if err != nil {
		return "", nil, nil, fmt.Errorf("node: decrypt pki authority key: %w", err)
	}
	return rec.ID, []byte(rec.CertPEM), keyPEM, nil
}

func (a *StoreAdapter) SaveActiveCA(ctx context.Context, orgID, authorityID, commonName, fingerprint string, certPEM, keyPEM []byte, notBefore, notAfter int64) error {
	if a.box == nil {
		return errors.New("node: secret box unavailable for PKI CA")
	}
	if orgID == "" {
		orgID = "default"
	}
	const (
		initialRevision   int64 = 1
		initialKeyVersion int64 = 1
	)
	keyEnc, err := a.box.EncryptBound(pkiBinding(orgID, authorityID, initialRevision, initialKeyVersion), keyPEM)
	if err != nil {
		return fmt.Errorf("node: encrypt pki authority key: %w", err)
	}
	return a.st.SavePKIAuthority(ctx, &store.PKIAuthority{
		ID:          authorityID,
		OrgID:       orgID,
		CommonName:  commonName,
		CertPEM:     string(certPEM),
		KeyEnc:      keyEnc,
		Revision:    initialRevision,
		KeyVersion:  initialKeyVersion,
		Fingerprint: fingerprint,
		IsActive:    true,
		NotBefore:   notBefore,
		NotAfter:    notAfter,
	})
}

func (a *StoreAdapter) ListAgentCertificatesByState(ctx context.Context, states ...string) ([]*store.AgentCertificate, error) {
	return a.st.ListAgentCertificatesByState(ctx, states...)
}

func (a *StoreAdapter) RevokeAgentCertificate(ctx context.Context, fingerprint, reason string) error {
	return mapStoreErr(a.st.RevokeAgentCertificate(ctx, fingerprint, reason))
}
