// Package http exposes HTTP handlers for OpsHub's Alerting bounded context.
package http

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"opshub/internal/modules/alerting/app"
	"opshub/internal/modules/alerting/domain"
	"opshub/internal/platform/httpkit"
)

// Handler serves alerting rule and event endpoints.
type Handler struct {
	svc *app.Service
}

// NewHandler creates an HTTP handler backed by svc.
func NewHandler(svc *app.Service) *Handler {
	return &Handler{svc: svc}
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		httpkit.WriteError(w, r, httpkit.ValidationError("content-type must be application/json", nil))
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid JSON request payload", nil))
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		httpkit.WriteError(w, r, httpkit.ValidationError("unexpected trailing data in JSON body", nil))
		return false
	}
	return true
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
	case errors.Is(err, domain.ErrValidation):
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
	case errors.Is(err, domain.ErrNotFound):
		httpkit.WriteError(w, r, httpkit.NotFound("alert resource not found"))
	case errors.Is(err, domain.ErrBuiltinProtected):
		httpkit.WriteError(w, r, httpkit.Conflict("built-in alert rules cannot be deleted; disable the rule instead", nil))
	default:
		httpkit.WriteError(w, r, httpkit.InternalError("internal alerting error"))
	}
}

// ListEvents handles GET /api/alerts/events?state=&severity=&server_id=&q=&limit=
func (h *Handler) ListEvents(w http.ResponseWriter, r *http.Request, orgID string) {
	q := r.URL.Query()
	limit := 100
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			httpkit.WriteError(w, r, httpkit.ValidationError("limit must be a positive integer", map[string]any{"field": "limit"}))
			return
		}
		limit = n
	}
	events, err := h.svc.ListEvents(r.Context(), domain.EventFilter{
		OrgID:    orgID,
		State:    q.Get("state"),
		Severity: q.Get("severity"),
		ServerID: q.Get("server_id"),
		Query:    q.Get("q"),
		Limit:    limit,
	})
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	counts, _ := h.svc.ActiveAlertCounts(r.Context(), orgID, q.Get("server_id"))
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"events":  events,
		"summary": counts,
	})
}

// AckEvent handles POST /api/alerts/events/{id}/ack
func (h *Handler) AckEvent(w http.ResponseWriter, r *http.Request, orgID string) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		httpkit.WriteError(w, r, httpkit.ValidationError("event id is required", nil))
		return
	}
	ev, err := h.svc.AckEvent(r.Context(), orgID, id)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "event": ev})
}

// ListRules handles GET /api/alerts/rules
func (h *Handler) ListRules(w http.ResponseWriter, r *http.Request, orgID string) {
	rules, err := h.svc.ListRules(r.Context(), orgID)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

// CreateRule handles POST /api/alerts/rules
func (h *Handler) CreateRule(w http.ResponseWriter, r *http.Request, orgID string) {
	var req struct {
		Name             string           `json:"name"`
		MetricType       string           `json:"metric_type"`
		Operator         string           `json:"operator"`
		Threshold        float64          `json:"threshold"`
		DurationSeconds  int              `json:"duration_seconds"`
		SilenceSeconds   *int             `json:"silence_seconds"`
		Severity         string           `json:"severity"`
		NotifyOnRecovery *bool            `json:"notify_on_recovery"`
		ChannelIDs       []string         `json:"channel_ids"`
		Scope            domain.RuleScope `json:"scope"`
		Enabled          *bool            `json:"enabled"`
	}
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	silence := 900
	if req.SilenceSeconds != nil {
		silence = *req.SilenceSeconds
	}
	notifyRec := true
	if req.NotifyOnRecovery != nil {
		notifyRec = *req.NotifyOnRecovery
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	created, err := h.svc.CreateRule(r.Context(), orgID, domain.AlertRule{
		Name:             req.Name,
		MetricType:       req.MetricType,
		Operator:         req.Operator,
		Threshold:        req.Threshold,
		DurationSeconds:  req.DurationSeconds,
		SilenceSeconds:   silence,
		Severity:         req.Severity,
		NotifyOnRecovery: notifyRec,
		ChannelIDs:       req.ChannelIDs,
		Scope:            req.Scope,
		Enabled:          enabled,
	})
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusCreated, map[string]any{"rule": created})
}

// UpdateRule handles PATCH /api/alerts/rules/{id}
func (h *Handler) UpdateRule(w http.ResponseWriter, r *http.Request, orgID string) {
	id := strings.TrimSpace(r.PathValue("id"))
	var patch app.RulePatch
	if !decodeStrictJSON(w, r, &patch) {
		return
	}
	updated, err := h.svc.UpdateRule(r.Context(), orgID, id, patch)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"rule": updated})
}

// DeleteRule handles DELETE /api/alerts/rules/{id}
func (h *Handler) DeleteRule(w http.ResponseWriter, r *http.Request, orgID string) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := h.svc.DeleteRule(r.Context(), orgID, id); err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ToggleRule handles POST /api/alerts/rules/{id}/toggle
func (h *Handler) ToggleRule(w http.ResponseWriter, r *http.Request, orgID string) {
	id := strings.TrimSpace(r.PathValue("id"))
	var enabled *bool
	if r.Body != nil && r.ContentLength != 0 {
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		if !decodeStrictJSON(w, r, &req) {
			return
		}
		enabled = req.Enabled
	}
	updated, err := h.svc.ToggleRule(r.Context(), orgID, id, enabled)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"rule": updated})
}
