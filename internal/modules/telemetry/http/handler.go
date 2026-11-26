// Package http exposes HTTP handlers for the Telemetry bounded context.
package http

import (
	"encoding/json"
	"net/http"

	"opshub/internal/modules/telemetry/app"
	"opshub/internal/platform/httpkit"
)

// Handler serves Telemetry HTTP endpoints.
type Handler struct {
	svc *app.Service
}

// NewHandler creates a Telemetry HTTP handler.
func NewHandler(svc *app.Service) *Handler {
	return &Handler{svc: svc}
}

// Overview handles GET /api/dashboard/overview.
func (h *Handler) Overview(w http.ResponseWriter, r *http.Request) {
	overview, err := h.svc.Overview(r.Context())
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("internal error"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(overview)
}
