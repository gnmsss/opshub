// Package http implements HTTP JSON handlers for the HostOps bounded context.
package http

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"opshub/internal/agent/control"
	auditdomain "opshub/internal/modules/audit/domain"
	"opshub/internal/modules/hostops/app"
	"opshub/internal/modules/hostops/domain"
	nodedomain "opshub/internal/modules/node/domain"
	"opshub/internal/platform/httpkit"
)

const CodeLockoutConfirmRequired = "LOCKOUT_CONFIRM_REQUIRED"

// Handler serves HostOps HTTP endpoints.
type Handler struct {
	svc *app.Service
}

// NewHandler creates a HostOps HTTP handler.
func NewHandler(svc *app.Service) *Handler {
	return &Handler{svc: svc}
}

func validateServerID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !nodedomain.ValidServerID(id) {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid server id", map[string]any{"server_id": id}))
		return "", false
	}
	return id, true
}

func decodeJSONStrict(r *http.Request, dst any, allowEmpty bool) error {
	if r.Body == nil {
		if allowEmpty {
			return nil
		}
		return errors.New("request body is required")
	}
	ct := r.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(ct, "application/json") {
		return errors.New("content-type must be application/json")
	}
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		if allowEmpty {
			return nil
		}
		return errors.New("request body is required")
	}
	if ct == "" {
		return errors.New("content-type must be application/json")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func writeHostOpsErr(w http.ResponseWriter, r *http.Request, err error) {
	var lockoutErr *domain.LockoutConfirmRequiredError
	if errors.As(err, &lockoutErr) {
		httpkit.WriteError(w, r, &httpkit.APIError{
			Status: http.StatusConflict,
			Detail: httpkit.ErrorDetail{
				Code:    CodeLockoutConfirmRequired,
				Message: lockoutErr.Warning,
				Details: map[string]any{
					"confirm_token":  lockoutErr.ConfirmToken,
					"expires_at":     lockoutErr.ExpiresAt,
					"affected_ports": lockoutErr.AffectedPorts,
					"warning":        lockoutErr.Warning,
					"action_summary": lockoutErr.ActionSummary,
					"ruleset_hash":   lockoutErr.RulesetHash,
				},
			},
		})
		return
	}
	var approvalErr *domain.ApprovalRequiredError
	if errors.As(err, &approvalErr) {
		httpkit.WriteError(w, r, httpkit.ApprovalRequired(approvalErr.ProposalID, approvalErr.Message, approvalErr.Details))
		return
	}
	var valErr *domain.ValidationError
	if errors.As(err, &valErr) {
		httpkit.WriteError(w, r, httpkit.ValidationError(valErr.Message, valErr.Details))
		return
	}
	var conflictErr *domain.ConflictError
	if errors.As(err, &conflictErr) {
		httpkit.WriteError(w, r, httpkit.Conflict(conflictErr.Message, conflictErr.Details))
		return
	}
	switch {
	case errors.Is(err, domain.ErrInvalidInput):
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
	case errors.Is(err, domain.ErrForbidden):
		httpkit.WriteError(w, r, httpkit.Forbidden(err.Error()))
	case errors.Is(err, domain.ErrNotFound):
		httpkit.WriteError(w, r, httpkit.NotFound(err.Error()))
	case errors.Is(err, auditdomain.ErrMaintenanceWindowPending):
		httpkit.WriteError(w, r, httpkit.Conflict(err.Error(), map[string]any{"reason": "maintenance_window_pending"}))
	case errors.Is(err, domain.ErrConflict):
		httpkit.WriteError(w, r, httpkit.Conflict(err.Error(), nil))
	case errors.Is(err, domain.ErrResourceExhausted):
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), map[string]any{"reason": "resource_exhausted"}))
	case errors.Is(err, domain.ErrPreconditionFailed):
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), map[string]any{"reason": "precondition_failed"}))
	case errors.Is(err, domain.ErrTimeout):
		httpkit.WriteError(w, r, &httpkit.APIError{
			Status: http.StatusGatewayTimeout,
			Detail: httpkit.ErrorDetail{Code: "TIMEOUT", Message: err.Error()},
		})
	case errors.Is(err, domain.ErrAgentUnavailable):
		httpkit.WriteError(w, r, &httpkit.APIError{
			Status: http.StatusServiceUnavailable,
			Detail: httpkit.ErrorDetail{Code: "AGENT_UNAVAILABLE", Message: err.Error()},
		})
	default:
		httpkit.WriteError(w, r, httpkit.InternalError("hostops operation failed"))
	}
}

// ---- Systemd Service Management ----

func (h *Handler) ListServices(w http.ResponseWriter, r *http.Request) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	res, err := h.svc.ListServices(r.Context(), serverID, r.URL.Query().Get("status"), r.URL.Query().Get("q"))
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) ControlService(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	unit := r.PathValue("unit")
	action := r.PathValue("action")
	res, err := h.svc.ControlService(r.Context(), actor, serverID, unit, action)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"unit": res,
	})
}

func (h *Handler) GetServiceLogs(w http.ResponseWriter, r *http.Request) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	unit := r.PathValue("unit")
	lines := domain.DefaultServiceLogLines
	if raw := strings.TrimSpace(r.URL.Query().Get("lines")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			httpkit.WriteError(w, r, httpkit.ValidationError("lines must be a positive integer", map[string]any{"lines": raw}))
			return
		}
		lines = n
	}
	since := r.URL.Query().Get("since")
	res, err := h.svc.GetServiceLogs(r.Context(), serverID, unit, lines, since)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, res)
}

// ---- Processes & Listening Ports ----

func (h *Handler) ListProcesses(w http.ResponseWriter, r *http.Request) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	qPorts := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("ports")))
	includePorts := qPorts == "true" || qPorts == "1"
	res, err := h.svc.ListProcesses(r.Context(), serverID, includePorts)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) ListPorts(w http.ResponseWriter, r *http.Request) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	ports, err := h.svc.ListPorts(r.Context(), serverID)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"ports": ports})
}

func (h *Handler) KillProcess(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	pidStr := r.PathValue("pid")
	pid, err := strconv.Atoi(pidStr)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid pid", map[string]any{"pid": pidStr}))
		return
	}
	var body struct {
		Signal string `json:"signal"`
	}
	if err := decodeJSONStrict(r, &body, true); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	if err := h.svc.KillProcess(r.Context(), actor, serverID, pid, body.Signal); err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "pid": pid})
}

// ---- Firewall Management with CTO Frozen L2 Anti-Lockout ----

func (h *Handler) GetFirewall(w http.ResponseWriter, r *http.Request) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	res, err := h.svc.GetFirewall(r.Context(), serverID)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func rejectForceOverride(w http.ResponseWriter, r *http.Request, rawFlag *bool) bool {
	if rawFlag != nil || r.URL.Query().Has("force_override_lockout_guard") {
		httpkit.WriteError(w, r, httpkit.ValidationError(
			"force_override_lockout_guard is strictly forbidden in HTTP API; complete the two-step L2 confirm_token flow instead",
			map[string]any{"field": "force_override_lockout_guard"},
		))
		return true
	}
	return false
}

func (h *Handler) ToggleFirewall(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	var body struct {
		Enabled                   bool   `json:"enabled"`
		EnsureSSHAllowed          bool   `json:"ensure_ssh_allowed"`
		ExpectedRulesetHash       string `json:"expected_ruleset_hash"`
		ConfirmToken              string `json:"confirm_token"`
		ConfirmTarget             string `json:"confirm_target"`
		ForceOverrideLockoutGuard *bool  `json:"force_override_lockout_guard"`
	}
	if err := decodeJSONStrict(r, &body, false); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	if rejectForceOverride(w, r, body.ForceOverrideLockoutGuard) {
		return
	}
	res, err := h.svc.ToggleFirewall(r.Context(), actor, serverID, domain.ToggleFirewallRequest{
		Enabled:             body.Enabled,
		EnsureSSHAllowed:    body.EnsureSSHAllowed,
		ExpectedRulesetHash: body.ExpectedRulesetHash,
		ConfirmToken:        body.ConfirmToken,
		ConfirmTarget:       body.ConfirmTarget,
	})
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) AddFirewallRule(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	var body struct {
		Direction                 string `json:"direction"`
		Action                    string `json:"action"`
		Protocol                  string `json:"protocol"`
		Port                      string `json:"port"`
		PortSpec                  string `json:"port_spec"`
		SourceCIDR                string `json:"source_cidr"`
		Zone                      string `json:"zone"`
		Comment                   string `json:"comment"`
		ExpectedRulesetHash       string `json:"expected_ruleset_hash"`
		ConfirmToken              string `json:"confirm_token"`
		ConfirmTarget             string `json:"confirm_target"`
		ForceOverrideLockoutGuard *bool  `json:"force_override_lockout_guard"`
	}
	if err := decodeJSONStrict(r, &body, false); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	if rejectForceOverride(w, r, body.ForceOverrideLockoutGuard) {
		return
	}
	portSpec := body.PortSpec
	if portSpec == "" {
		portSpec = body.Port
	}
	res, err := h.svc.AddFirewallRule(r.Context(), actor, serverID, domain.AddFirewallRuleRequest{
		Direction:           body.Direction,
		Action:              body.Action,
		Protocol:            body.Protocol,
		PortSpec:            portSpec,
		SourceCIDR:          body.SourceCIDR,
		Zone:                body.Zone,
		Comment:             body.Comment,
		ExpectedRulesetHash: body.ExpectedRulesetHash,
		ConfirmToken:        body.ConfirmToken,
		ConfirmTarget:       body.ConfirmTarget,
	})
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) DeleteFirewallRule(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	ruleID := r.PathValue("ruleId")
	var body struct {
		ExpectedRulesetHash       string `json:"expected_ruleset_hash"`
		ConfirmToken              string `json:"confirm_token"`
		ConfirmTarget             string `json:"confirm_target"`
		ForceOverrideLockoutGuard *bool  `json:"force_override_lockout_guard"`
	}
	if err := decodeJSONStrict(r, &body, true); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	if rejectForceOverride(w, r, body.ForceOverrideLockoutGuard) {
		return
	}
	expectedHash := body.ExpectedRulesetHash
	if expectedHash == "" {
		expectedHash = r.URL.Query().Get("expected_ruleset_hash")
	}
	confirmToken := body.ConfirmToken
	if confirmToken == "" {
		confirmToken = r.URL.Query().Get("confirm_token")
	}
	confirmTarget := body.ConfirmTarget
	if confirmTarget == "" {
		confirmTarget = r.URL.Query().Get("confirm_target")
	}

	res, err := h.svc.DeleteFirewallRule(r.Context(), actor, serverID, domain.DeleteFirewallRuleRequest{
		RuleID:              ruleID,
		ExpectedRulesetHash: expectedHash,
		ConfirmToken:        confirmToken,
		ConfirmTarget:       confirmTarget,
	})
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

// ---- File Manager P0 Tools & Safe Recycle Bin ----

func (h *Handler) CompressFiles(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	var req control.CompressRequest
	if err := decodeJSONStrict(r, &req, false); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	res, err := h.svc.CompressFiles(r.Context(), actor, serverID, req)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) ExtractArchive(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	var req control.ExtractRequest
	if err := decodeJSONStrict(r, &req, false); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	res, err := h.svc.ExtractArchive(r.Context(), actor, serverID, req)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) CopyFile(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	var req control.CopyMoveRequest
	if err := decodeJSONStrict(r, &req, false); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	res, err := h.svc.CopyFile(r.Context(), actor, serverID, req)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) MoveFile(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	var req control.CopyMoveRequest
	if err := decodeJSONStrict(r, &req, false); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	res, err := h.svc.MoveFile(r.Context(), actor, serverID, req)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) SearchFiles(w http.ResponseWriter, r *http.Request) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	var req control.SearchRequest
	if err := decodeJSONStrict(r, &req, false); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	res, err := h.svc.SearchFiles(r.Context(), serverID, req)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) DownloadURL(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	var body struct {
		URL             string `json:"url"`
		DestinationPath string `json:"destination_path"`
		Overwrite       bool   `json:"overwrite"`
		MaxBytes        uint64 `json:"max_bytes"`
		ExpectedSHA256  string `json:"expected_sha256"`
		MaxRedirects    uint32 `json:"max_redirects"`
		TimeoutSeconds  uint32 `json:"timeout_seconds"`
		AllowPrivateNet *bool  `json:"allow_private_net"`
	}
	if err := decodeJSONStrict(r, &body, false); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	if body.AllowPrivateNet != nil && *body.AllowPrivateNet {
		httpkit.WriteError(w, r, httpkit.Forbidden("allow_private_net override is forbidden by SSRF policy"))
		return
	}
	res, err := h.svc.DownloadURL(r.Context(), actor, serverID, control.DownloadURLRequest{
		URL:             body.URL,
		DestinationPath: body.DestinationPath,
		Overwrite:       body.Overwrite,
		MaxBytes:        body.MaxBytes,
		ExpectedSHA256:  body.ExpectedSHA256,
		MaxRedirects:    body.MaxRedirects,
		TimeoutSeconds:  body.TimeoutSeconds,
	})
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) TrashFiles(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	var req domain.TrashRequest
	if err := decodeJSONStrict(r, &req, false); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	items, err := h.svc.TrashFiles(r.Context(), actor, serverID, req)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) ListTrash(w http.ResponseWriter, r *http.Request) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	res, err := h.svc.ListTrash(r.Context(), serverID)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) RestoreTrash(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	tid := r.PathValue("tid")
	var body struct {
		Overwrite bool `json:"overwrite"`
	}
	if err := decodeJSONStrict(r, &body, true); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	res, err := h.svc.RestoreTrash(r.Context(), actor, serverID, tid, body.Overwrite)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) DeleteTrashItem(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	tid := r.PathValue("tid")
	res, err := h.svc.DeleteTrashItem(r.Context(), actor, serverID, tid)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) EmptyTrash(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	serverID, ok := validateServerID(w, r)
	if !ok {
		return
	}
	var body struct {
		ExpiredOnly bool `json:"expired_only"`
	}
	if err := decodeJSONStrict(r, &body, true); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	res, err := h.svc.EmptyTrash(r.Context(), actor, serverID, body.ExpiredOnly)
	if err != nil {
		writeHostOpsErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}
