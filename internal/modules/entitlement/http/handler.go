// Package http exposes HTTP handlers for OpsHub's entitlement bounded context:
// public bootstrap, authenticated capabilities, and license install/remove.
package http

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"opshub/internal/modules/entitlement/app"
	"opshub/internal/modules/entitlement/domain"
	"opshub/internal/platform/httpkit"
)

// Handler serves entitlement HTTP endpoints.
type Handler struct {
	svc *app.Service
}

// NewHandler creates an HTTP handler backed by svc.
func NewHandler(svc *app.Service) *Handler {
	return &Handler{svc: svc}
}

// Bootstrap serves unauthenticated GET /api/public/bootstrap.
func (h *Handler) Bootstrap(w http.ResponseWriter, r *http.Request) {
	snap, err := h.svc.Bootstrap(r.Context())
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("unable to load bootstrap metadata"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, snap)
}

// Capabilities serves authenticated GET /api/system/capabilities.
func (h *Handler) Capabilities(w http.ResponseWriter, r *http.Request, actor domain.ActorSnapshot) {
	snap, err := h.svc.Capabilities(r.Context(), actor)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("unable to load system capabilities"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, snap)
}

// InstallLicense serves authenticated POST /api/system/license.
func (h *Handler) InstallLicense(w http.ResponseWriter, r *http.Request, actor domain.ActorSnapshot) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		httpkit.WriteError(w, r, httpkit.ValidationError("content-type must be application/json", nil))
		return
	}
	var req struct {
		License string `json:"license"`
		Token   string `json:"token"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid JSON license payload", nil))
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		httpkit.WriteError(w, r, httpkit.ValidationError("unexpected trailing data in request body", nil))
		return
	}
	token := strings.TrimSpace(req.License)
	if token == "" {
		token = strings.TrimSpace(req.Token)
	}
	if token == "" {
		httpkit.WriteError(w, r, httpkit.ValidationError("license token is required", map[string]any{"field": "license"}))
		return
	}
	snap, err := h.svc.InstallLicense(r.Context(), token, actor)
	if err != nil {
		if errors.Is(err, domain.ErrLicenseExpired) {
			httpkit.WriteError(w, r, httpkit.ValidationError("license token has already expired", map[string]any{"field": "license"}))
			return
		}
		if errors.Is(err, domain.ErrInvalidLicense) {
			httpkit.WriteError(w, r, httpkit.ValidationError("invalid or malformed license token signature", map[string]any{"field": "license"}))
			return
		}
		httpkit.WriteError(w, r, httpkit.InternalError("failed to persist license"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, snap)
}

// DeleteLicense serves authenticated DELETE /api/system/license.
func (h *Handler) DeleteLicense(w http.ResponseWriter, r *http.Request, actor domain.ActorSnapshot) {
	snap, err := h.svc.RemoveLicense(r.Context(), actor)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to remove license"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, snap)
}

// WriteQuotaError maps a domain.QuotaExceededError to the frozen HTTP 403 QUOTA_EXCEEDED envelope.
// Returns true if err was handled.
func WriteQuotaError(w http.ResponseWriter, r *http.Request, err error) bool {
	if err == nil {
		return false
	}
	var qe *domain.QuotaExceededError
	if errors.As(err, &qe) {
		httpkit.WriteError(w, r, httpkit.QuotaExceeded(
			string(qe.Resource),
			qe.Used,
			qe.Limit,
			string(qe.Edition),
			qe.Error(),
		))
		return true
	}
	return false
}
