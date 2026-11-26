// Package http exposes HTTP query and export handlers for OpsHub's audit
// bounded context.
package http

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"opshub/internal/modules/audit/app"
	"opshub/internal/modules/audit/domain"
	identitydomain "opshub/internal/modules/identity/domain"
	"opshub/internal/platform/httpkit"
)

// Handler serves audit query and export endpoints.
type Handler struct {
	svc  *app.Service
	auth identitydomain.Authorizer
}

// NewHandler creates an audit HTTP Handler.
func NewHandler(svc *app.Service, auth identitydomain.Authorizer) *Handler {
	if auth == nil {
		auth = identitydomain.NewCEAuthorizer()
	}
	return &Handler{svc: svc, auth: auth}
}

func parseTimeParam(raw string) (*time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if sec, err := strconv.ParseInt(s, 10, 64); err == nil {
		t := time.Unix(sec, 0).UTC()
		return &t, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, fmt.Errorf("must be unix seconds or RFC3339 timestamp")
	}
	u := t.UTC()
	return &u, nil
}

func parseAuditFilter(r *http.Request, orgID string) (domain.AuditFilter, error) {
	q := r.URL.Query()
	f := domain.AuditFilter{
		OrgID:   orgID,
		Actor:   strings.TrimSpace(q.Get("actor")),
		ActorID: strings.TrimSpace(q.Get("actor_id")),
		Module:  strings.TrimSpace(q.Get("module")),
		Action:  strings.TrimSpace(q.Get("action")),
		Target:  strings.TrimSpace(q.Get("target")),
		Outcome: strings.TrimSpace(q.Get("outcome")),
		Status:  strings.TrimSpace(q.Get("status")),
		Query:   strings.TrimSpace(q.Get("q")),
		Cursor:  strings.TrimSpace(q.Get("cursor")),
	}
	if f.Cursor == "" {
		f.Cursor = strings.TrimSpace(q.Get("before"))
	}
	if f.Cursor != "" {
		id, err := strconv.ParseInt(f.Cursor, 10, 64)
		if err != nil || id <= 0 {
			return f, fmt.Errorf("invalid cursor parameter")
		}
	}
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 || n > 10000 {
			return f, fmt.Errorf("limit must be between 1 and 10000")
		}
		f.Limit = n
	}
	if f.Status != "" {
		switch strings.ToLower(f.Status) {
		case "success", "ok", "failed", "error":
		default:
			return f, fmt.Errorf("status must be success or failed")
		}
	}
	fromT, err := parseTimeParam(q.Get("from"))
	if err != nil {
		return f, fmt.Errorf("invalid from parameter: %w", err)
	}
	toT, err := parseTimeParam(q.Get("to"))
	if err != nil {
		return f, fmt.Errorf("invalid to parameter: %w", err)
	}
	if fromT != nil && toT != nil && fromT.After(*toT) {
		return f, fmt.Errorf("from must be <= to")
	}
	f.FromTime = fromT
	f.ToTime = toT
	return f, nil
}

// Query handles GET /api/audit (multi-dimensional filtering + cursor pagination).
func (h *Handler) Query(w http.ResponseWriter, r *http.Request, actor identitydomain.Actor) {
	if err := h.auth.Authorize(r.Context(), actor, identitydomain.Permission{
		OrgID:    actor.OrgID,
		Resource: "audit",
		Action:   "read",
	}); err != nil {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	filter, err := parseAuditFilter(r, actor.OrgID)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	page, err := h.svc.Query(r.Context(), filter)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("unable to query audit logs"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, page)
}

// Export handles GET /api/audit/export?format=csv|json with all filter params.
func (h *Handler) Export(w http.ResponseWriter, r *http.Request, actor identitydomain.Actor) {
	if err := h.auth.Authorize(r.Context(), actor, identitydomain.Permission{
		OrgID:    actor.OrgID,
		Resource: "audit",
		Action:   "export",
	}); err != nil {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}
	filter, err := parseAuditFilter(r, actor.OrgID)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	w.Header().Set("Cache-Control", "no-store")

	switch format {
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="opshub-audit-%s.csv"`, stamp))
		if err := h.svc.ExportCSV(r.Context(), filter, w); err != nil {
			return
		}
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="opshub-audit-%s.json"`, stamp))
		if err := h.svc.ExportJSON(r.Context(), filter, w); err != nil {
			return
		}
	default:
		httpkit.WriteError(w, r, httpkit.ValidationError("format must be csv or json", map[string]any{"field": "format"}))
	}
}
