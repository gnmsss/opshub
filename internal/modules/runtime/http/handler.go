package http

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"opshub/internal/modules/runtime/app"
	"opshub/internal/modules/runtime/domain"
	"opshub/internal/platform/httpkit"
)

// Handler serves HTTP endpoints for the multi-language runtime bounded context.
type Handler struct {
	svc *app.Service
}

// NewHandler creates a new Runtime HTTP handler.
func NewHandler(svc *app.Service) *Handler {
	return &Handler{svc: svc}
}

func decodeJSON(r *http.Request, dst any) error {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return errors.New("content-type must be application/json")
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func writeDomainError(w http.ResponseWriter, r *http.Request, err error) {
	var ve *domain.ValidationError
	switch {
	case errors.As(err, &ve):
		details := map[string]any{}
		if ve.Field != "" {
			details["field"] = ve.Field
		}
		httpkit.WriteError(w, r, httpkit.ValidationError(ve.Message, details))
	case errors.Is(err, domain.ErrValidation), errors.Is(err, domain.ErrUnsupported):
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
	case errors.Is(err, domain.ErrNotFound):
		httpkit.WriteError(w, r, httpkit.NotFound(err.Error()))
	case errors.Is(err, domain.ErrConflict):
		httpkit.WriteError(w, r, httpkit.Conflict(err.Error(), nil))
	case errors.Is(err, domain.ErrAgentOffline):
		httpkit.WriteError(w, r, &httpkit.APIError{
			Status: http.StatusServiceUnavailable,
			Detail: httpkit.ErrorDetail{Code: "AGENT_OFFLINE", Message: err.Error()},
		})
	default:
		httpkit.WriteError(w, r, httpkit.InternalError(err.Error()))
	}
}

// Catalog handles GET /api/runtimes/catalog.
func (h *Handler) Catalog(w http.ResponseWriter, r *http.Request) {
	httpkit.WriteJSON(w, http.StatusOK, h.svc.Catalog())
}

// ListServerRuntimes handles GET /api/servers/{id}/runtimes.
func (h *Handler) ListServerRuntimes(w http.ResponseWriter, r *http.Request, orgID string) {
	items, err := h.svc.ListInstallations(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, items)
}

// InstallServerRuntime handles POST /api/servers/{id}/runtimes/install.
func (h *Handler) InstallServerRuntime(w http.ResponseWriter, r *http.Request, orgID string) {
	var in app.InstallRuntimeInput
	if err := decodeJSON(r, &in); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	inst, err := h.svc.InstallRuntime(r.Context(), orgID, r.PathValue("id"), in)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, inst)
}

// DeleteServerRuntime handles DELETE /api/servers/{id}/runtimes/{rid}.
func (h *Handler) DeleteServerRuntime(w http.ResponseWriter, r *http.Request, orgID string) {
	if err := h.svc.DeleteInstallation(r.Context(), orgID, r.PathValue("id"), r.PathValue("rid")); err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// DetectServerRuntimes handles POST /api/servers/{id}/runtimes/detect.
func (h *Handler) DetectServerRuntimes(w http.ResponseWriter, r *http.Request, orgID string) {
	items, err := h.svc.DetectRuntimes(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, items)
}

// GetPHPIni handles GET /api/servers/{id}/runtimes/{rid}/php-ini.
func (h *Handler) GetPHPIni(w http.ResponseWriter, r *http.Request, orgID string) {
	cfg, iniPath, err := h.svc.GetPHPIni(r.Context(), orgID, r.PathValue("id"), r.PathValue("rid"))
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"path":   iniPath,
		"config": cfg,
	})
}

// UpdatePHPIni handles PUT /api/servers/{id}/runtimes/{rid}/php-ini.
func (h *Handler) UpdatePHPIni(w http.ResponseWriter, r *http.Request, orgID string) {
	var cfg domain.PHPIniConfig
	if err := decodeJSON(r, &cfg); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	updated, iniPath, err := h.svc.UpdatePHPIni(r.Context(), orgID, r.PathValue("id"), r.PathValue("rid"), cfg)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"path":   iniPath,
		"config": updated,
	})
}

// ListInstances handles GET /api/runtimes/instances?server_id=&language=.
func (h *Handler) ListInstances(w http.ResponseWriter, r *http.Request, orgID string) {
	filter := domain.InstanceFilter{
		ServerID: strings.TrimSpace(r.URL.Query().Get("server_id")),
		Language: domain.Language(strings.TrimSpace(r.URL.Query().Get("language"))),
	}
	items, err := h.svc.ListInstances(r.Context(), orgID, filter)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, items)
}

// CreateInstance handles POST /api/runtimes/instances.
func (h *Handler) CreateInstance(w http.ResponseWriter, r *http.Request, orgID string) {
	var in app.CreateInstanceInput
	if err := decodeJSON(r, &in); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	inst, err := h.svc.CreateInstance(r.Context(), orgID, in)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, inst)
}

// UpdateInstance handles PATCH /api/runtimes/instances/{iid}.
func (h *Handler) UpdateInstance(w http.ResponseWriter, r *http.Request, orgID string) {
	var in app.UpdateInstanceInput
	if err := decodeJSON(r, &in); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	inst, err := h.svc.UpdateInstance(r.Context(), orgID, r.PathValue("iid"), in)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, inst)
}

// DeleteInstance handles DELETE /api/runtimes/instances/{iid}.
func (h *Handler) DeleteInstance(w http.ResponseWriter, r *http.Request, orgID string) {
	if err := h.svc.DeleteInstance(r.Context(), orgID, r.PathValue("iid")); err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ControlInstance handles POST /api/runtimes/instances/{iid}/{action}.
func (h *Handler) ControlInstance(w http.ResponseWriter, r *http.Request, orgID string) {
	action := domain.ControlAction(strings.TrimSpace(r.PathValue("action")))
	inst, err := h.svc.ControlInstance(r.Context(), orgID, r.PathValue("iid"), action)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, inst)
}

// InstanceLogs handles GET /api/runtimes/instances/{iid}/logs.
func (h *Handler) InstanceLogs(w http.ResponseWriter, r *http.Request, orgID string) {
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	out, err := h.svc.InstanceLogs(r.Context(), orgID, r.PathValue("iid"), lines)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]string{"log": out})
}
