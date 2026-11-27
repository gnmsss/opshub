package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"opshub/internal/server/store"
)

// NativeSetupConfigHash binds the exact normalized, non-secret setup parameters.
func NativeSetupConfigHash(e *store.WebEnv) string {
	b, _ := json.Marshal(struct {
		Mode         string `json:"mode"`
		BaseDir      string `json:"base_dir"`
		HTTPPort     int    `json:"http_port"`
		HTTPSPort    int    `json:"https_port"`
		NginxBin     string `json:"nginx_bin,omitempty"`
		NginxConfDir string `json:"nginx_conf_dir,omitempty"`
	}{e.Mode, e.BaseDir, e.HTTPPort, e.HTTPSPort, e.NginxBin, e.NginxConfDir})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// SetupNativeReserved cannot perform a mutation before durable dispatch admission.
// The lock is process-local convenience; Store CAS is the cross-process guard.
func (m *Manager) SetupNativeReserved(ctx context.Context, e *store.WebEnv, id string, actor int64, session string, auditID int64, logf func(string)) error {
	defer m.lock(e.ServerID)()
	row, err := m.store.CheckNativeSetupReserved(ctx, id, actor, session, auditID)
	if err != nil || row.ID != id || row.ServerID != e.ServerID || row.Status != "reserved" || e.Mode != "native" || row.ConfigSHA256 != NativeSetupConfigHash(e) {
		return newNativeSetupDiagnostic("control")
	}
	c, err := m.dialControl(ctx, e.ServerID)
	if err != nil {
		return newNativeSetupDiagnostic("control")
	}
	return m.setupEnvWithAdmission(ctx, e, c, logf, func() error { return m.store.MarkNativeSetupDispatch(ctx, id, actor, session, auditID) })
}
