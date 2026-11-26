package http

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"opshub/internal/modules/site/app"
	"opshub/internal/modules/site/domain"
	"opshub/internal/platform/httpkit"
)

// Handler serves HTTP endpoints for rewrite presets, DNS credentials, and site config revisions.
type Handler struct {
	svc *app.Service
}

// NewHandler creates a new Site HTTP handler.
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

func writeSiteErr(w http.ResponseWriter, r *http.Request, err error) {
	var ve *domain.ValidationError
	switch {
	case errors.As(err, &ve):
		details := map[string]any{}
		if ve.Field != "" {
			details["field"] = ve.Field
		}
		httpkit.WriteError(w, r, httpkit.ValidationError(ve.Message, details))
	case errors.Is(err, domain.ErrValidation):
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
	case errors.Is(err, domain.ErrNotFound):
		httpkit.WriteError(w, r, httpkit.NotFound(err.Error()))
	case errors.Is(err, domain.ErrConflict):
		httpkit.WriteError(w, r, httpkit.Conflict(err.Error(), nil))
	default:
		httpkit.WriteError(w, r, httpkit.InternalError(err.Error()))
	}
}

// RewritePresets handles GET /api/sites/rewrite-presets.
func (h *Handler) RewritePresets(w http.ResponseWriter, r *http.Request) {
	httpkit.WriteJSON(w, http.StatusOK, h.svc.RewritePresets())
}

// ListDNSCredentials handles GET /api/dns-credentials (never exposes plaintext secrets).
func (h *Handler) ListDNSCredentials(w http.ResponseWriter, r *http.Request, orgID string) {
	items, err := h.svc.ListDNSCredentials(r.Context(), orgID)
	if err != nil {
		writeSiteErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, items)
}

// CreateDNSCredential handles POST /api/dns-credentials.
func (h *Handler) CreateDNSCredential(w http.ResponseWriter, r *http.Request, orgID string) {
	var in app.CreateDNSCredentialInput
	if err := decodeJSON(r, &in); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	cred, err := h.svc.CreateDNSCredential(r.Context(), orgID, in)
	if err != nil {
		writeSiteErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, cred)
}

// UpdateDNSCredential handles PATCH /api/dns-credentials/{id}.
func (h *Handler) UpdateDNSCredential(w http.ResponseWriter, r *http.Request, orgID string) {
	var in app.UpdateDNSCredentialInput
	if err := decodeJSON(r, &in); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	cred, err := h.svc.UpdateDNSCredential(r.Context(), orgID, r.PathValue("id"), in)
	if err != nil {
		writeSiteErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, cred)
}

// DeleteDNSCredential handles DELETE /api/dns-credentials/{id}.
func (h *Handler) DeleteDNSCredential(w http.ResponseWriter, r *http.Request, orgID string) {
	if err := h.svc.DeleteDNSCredential(r.Context(), orgID, r.PathValue("id")); err != nil {
		writeSiteErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ListRevisions handles GET /api/sites/{sid}/revisions.
func (h *Handler) ListRevisions(w http.ResponseWriter, r *http.Request, orgID string, siteID int64) {
	items, err := h.svc.ListRevisions(r.Context(), orgID, siteID)
	if err != nil {
		writeSiteErr(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, items)
}
