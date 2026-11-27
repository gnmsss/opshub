package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
	"strings"
	"time"
)

type nativeSetupConfig struct {
	Mode         string `json:"mode"`
	BaseDir      string `json:"base_dir"`
	HTTPPort     int    `json:"http_port"`
	HTTPSPort    int    `json:"https_port"`
	NginxBin     string `json:"nginx_bin,omitempty"`
	NginxConfDir string `json:"nginx_conf_dir,omitempty"`
}

func (c *nativeSetupConfig) normalize() bool {
	if c.BaseDir == "" {
		c.BaseDir = "/opt/opshub"
	}
	c.BaseDir = strings.TrimRight(c.BaseDir, "/")
	return c.Mode == "native" && web.ValidNativePaths(c.Mode, c.NginxBin, c.NginxConfDir) && web.BaseDirRe.MatchString(c.BaseDir) && !strings.Contains(c.BaseDir, "..") && c.BaseDir != "" && c.HTTPPort > 0 && c.HTTPPort <= 65535 && c.HTTPSPort > 0 && c.HTTPSPort <= 65535 && c.HTTPPort != c.HTTPSPort
}
func (c nativeSetupConfig) env(id string) *store.WebEnv {
	return &store.WebEnv{ServerID: id, Mode: c.Mode, BaseDir: c.BaseDir, HTTPPort: c.HTTPPort, HTTPSPort: c.HTTPSPort, NginxBin: c.NginxBin, NginxConfDir: c.NginxConfDir}
}

type nativeSetupAttemptView struct {
	ID           string                     `json:"id"`
	ServerID     string                     `json:"server_id"`
	Status       string                     `json:"status"`
	CreatedAt    int64                      `json:"created_at"`
	StartedAt    int64                      `json:"started_at"`
	FinishedAt   int64                      `json:"finished_at"`
	ConfigSHA256 string                     `json:"config_sha256"`
	PreviousID   string                     `json:"previous_id"`
	Diagnostic   *web.NativeSetupDiagnostic `json:"diagnostic"`
}

func nativeAttemptView(row *store.NativeSetupAttempt) *nativeSetupAttemptView {
	if row == nil {
		return nil
	}
	v := &nativeSetupAttemptView{ID: row.ID, ServerID: row.ServerID, Status: row.Status, CreatedAt: row.CreatedAt, StartedAt: row.StartedAt, FinishedAt: row.FinishedAt, ConfigSHA256: row.ConfigSHA256, PreviousID: row.PreviousID}
	if row.DiagnosticJSON != "" && row.DiagnosticJSON != "{}" {
		var d web.NativeSetupDiagnostic
		if json.Unmarshal([]byte(row.DiagnosticJSON), &d) == nil {
			v.Diagnostic = &d
		}
	}
	return v
}
func nativeSetupStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNativeSetupForbidden):
		writeErr(w, 403, "本次会话或审计授权不可用")
	case errors.Is(err, store.ErrNativeSetupConflict):
		writeErr(w, 409, "环境设置记录已变化或仍需核查，请重新读取状态，不要重发")
	case errors.Is(err, store.ErrNativeSetupInvalid):
		writeErr(w, 400, "无效的环境设置确认")
	default:
		writeErr(w, 503, "无法确认持久环境设置状态，未继续操作")
	}
}
func (a *API) nativeSetupStatus(w http.ResponseWriter, r *http.Request) {
	row, can, reason, err := a.store.StatusNativeSetup(r.Context(), r.PathValue("id"))
	if err != nil {
		nativeSetupStoreError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"server_id": r.PathValue("id"), "can_prepare": can, "reason": reason, "latest": nativeAttemptView(row)})
}
func (a *API) prepareNativeSetup(w http.ResponseWriter, r *http.Request) {
	var c nativeSetupConfig
	if readJSON(r, &c) != nil || !c.normalize() {
		writeErr(w, 400, "无效的本机环境配置")
		return
	}
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		writeErr(w, 403, "会话不可用")
		return
	}
	id := r.PathValue("id")
	hash := web.NativeSetupConfigHash(c.env(id))
	row, token, err := a.store.PrepareNativeSetup(r.Context(), userFrom(r.Context()).ID, cookie.Value, auditEntryID(r.Context()), id, hash, c.HTTPPort, c.HTTPSPort, c.BaseDir)
	if err != nil {
		nativeSetupStoreError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"server_id": id, "attempt_id": row.ID, "token": token, "expires_at": row.ExpiresAt, "config_sha256": hash, "previous_id": row.PreviousID, "previous_status": row.PreviousStatus, "config": c})
}
func (a *API) executeNativeSetup(w http.ResponseWriter, r *http.Request, e *store.WebEnv, attemptID, token, confirmation string) {
	if confirmation != "confirm-native-setup-v1" {
		writeErr(w, 400, "需要本次明确确认")
		return
	}
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		writeErr(w, 403, "会话不可用")
		return
	}
	actor := userFrom(r.Context()).ID
	auditID := auditEntryID(r.Context())
	row, err := a.store.ClaimNativeSetup(r.Context(), actor, cookie.Value, auditID, e.ServerID, web.NativeSetupConfigHash(e), attemptID, token)
	if err != nil {
		nativeSetupStoreError(w, err)
		return
	}
	out := newNDJSON(w)
	err = a.web.SetupNativeReserved(r.Context(), e, row.ID, actor, cookie.Value, auditID, func(s string) { out.log(e.ServerID, []byte(s+"\n")) })
	state := "completed"
	var d *web.NativeSetupDiagnostic
	diagnostic := "{}"
	if err != nil {
		state = "needs_review"
		if errors.As(err, &d) {
			if d.Outcome == "not_started" {
				state = "not_started"
			}
			b, _ := json.Marshal(d)
			diagnostic = string(b)
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	finishErr := a.store.FinishNativeSetup(ctx, row.ID, state, diagnostic)
	current, readErr := a.store.GetLatestNativeSetup(ctx, e.ServerID)
	if finishErr != nil || readErr != nil || current.ID != row.ID {
		out.send(map[string]any{"type": "done", "server_id": e.ServerID, "ok": false, "error": "操作完成回执未确认，请只读核查，不要重发", "setup_attempt": nil})
	} else {
		result := map[string]any{"type": "done", "server_id": e.ServerID, "ok": err == nil, "error": "", "setup_attempt": nativeAttemptView(current)}
		if err != nil {
			result["error"] = "本机环境设置未完成，请人工核查，不要自动重试"
			if d != nil {
				result["error"] = d.Error()
				result["setup_diagnostic"] = d
			}
		}
		out.send(result)
	}
	out.send(map[string]string{"type": "end"})
}
