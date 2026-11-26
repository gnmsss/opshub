// Package infra provides the SQLite store adapter for OpsHub's entitlement module.
package infra

import (
	"context"

	"opshub/internal/modules/entitlement/domain"
	"opshub/internal/server/store"
)

const licenseSettingKey = "system.license_token"

// StoreAdapter implements domain.UsageCounter and domain.LicenseRepository on top of *store.Store.
type StoreAdapter struct {
	st *store.Store
}

var (
	_ domain.UsageCounter       = (*StoreAdapter)(nil)
	_ domain.LicenseRepository  = (*StoreAdapter)(nil)
	_ domain.UISettingsProvider = (*StoreAdapter)(nil)
)

// NewStoreAdapter wraps st to satisfy entitlement persistence ports.
func NewStoreAdapter(st *store.Store) *StoreAdapter {
	return &StoreAdapter{st: st}
}

func (a *StoreAdapter) CountManagedHosts(ctx context.Context) (int, error) {
	return a.st.CountServers(ctx)
}

func (a *StoreAdapter) CountAdminSeats(ctx context.Context) (int, error) {
	return a.st.CountActiveAdminSeats(ctx)
}

func (a *StoreAdapter) LoadLicenseToken(ctx context.Context) (string, error) {
	return a.st.GetSetting(ctx, licenseSettingKey)
}

func (a *StoreAdapter) SaveLicenseToken(ctx context.Context, token string) error {
	return a.st.SetSetting(ctx, licenseSettingKey, token)
}

func (a *StoreAdapter) DeleteLicenseToken(ctx context.Context) error {
	return a.st.DeleteSetting(ctx, licenseSettingKey)
}

func (a *StoreAdapter) LoadUISettings(ctx context.Context) (string, string, error) {
	gs, err := a.st.GetGeneralSettings(ctx, "default")
	if err != nil {
		return "", "", err
	}
	return gs.PanelName, gs.DefaultTheme, nil
}
