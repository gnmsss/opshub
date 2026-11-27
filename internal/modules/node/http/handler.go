// Package http exposes HTTP handlers for the Node bounded context
// (server groups CRUD, filtered server listing, and server metadata patching).
package http

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"opshub/internal/modules/node/app"
	"opshub/internal/modules/node/domain"
	"opshub/internal/platform/httpkit"
)

// Handler serves Node HTTP endpoints.
type Handler struct {
	svc *app.Service
}

// NewHandler creates a Node HTTP handler.
func NewHandler(svc *app.Service) *Handler {
	return &Handler{svc: svc}
}

func readJSON(r *http.Request, v any) error {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return errors.New("content-type must be application/json")
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeDomainError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalidInput):
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid request parameters", nil))
	case errors.Is(err, domain.ErrNotFound):
		httpkit.WriteError(w, r, httpkit.NotFound("resource not found"))
	case errors.Is(err, domain.ErrConflict):
		httpkit.WriteError(w, r, httpkit.Conflict("group name already exists", nil))
	default:
		httpkit.WriteError(w, r, httpkit.InternalError("internal error"))
	}
}

// ListGroups handles GET /api/server-groups.
func (h *Handler) ListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := h.svc.ListGroups(r.Context())
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, groups)
}

// CreateGroup handles POST /api/server-groups.
func (h *Handler) CreateGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Color       string `json:"color"`
		Description string `json:"description"`
		SortOrder   int    `json:"sort_order"`
	}
	if err := readJSON(r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	group, err := h.svc.CreateGroup(r.Context(), domain.GroupCreateInput{
		Name:        req.Name,
		Color:       req.Color,
		Description: req.Description,
		SortOrder:   req.SortOrder,
	})
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, group)
}

// UpdateGroup handles PATCH /api/server-groups/{id}.
func (h *Handler) UpdateGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        *string `json:"name"`
		Color       *string `json:"color"`
		Description *string `json:"description"`
		SortOrder   *int    `json:"sort_order"`
	}
	if err := readJSON(r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	group, err := h.svc.UpdateGroup(r.Context(), r.PathValue("id"), domain.GroupPatch{
		Name:        req.Name,
		Color:       req.Color,
		Description: req.Description,
		SortOrder:   req.SortOrder,
	})
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, group)
}

// DeleteGroup handles DELETE /api/server-groups/{id}.
func (h *Handler) DeleteGroup(w http.ResponseWriter, r *http.Request) {
	if err := h.svc.DeleteGroup(r.Context(), r.PathValue("id")); err != nil {
		writeDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ListServers handles GET /api/servers with optional ?group_id=&tag=&status=&q= filters.
func (h *Handler) ListServers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
	if statusFilter != "" && statusFilter != "online" && statusFilter != "offline" {
		httpkit.WriteError(w, r, httpkit.ValidationError("status must be online or offline", nil))
		return
	}
	servers, err := h.svc.ListServers(r.Context(), domain.ServerFilter{
		GroupID: q.Get("group_id"),
		Tag:     q.Get("tag"),
		Status:  statusFilter,
		Query:   q.Get("q"),
	})
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, servers)
}

// GetServer handles GET /api/servers/{id}.
func (h *Handler) GetServer(w http.ResponseWriter, r *http.Request) {
	srv, err := h.svc.GetServer(r.Context(), r.PathValue("id"))
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, srv)
}

// UpdateServer handles PATCH /api/servers/{id} supporting name, group_id, tags, note.
func (h *Handler) UpdateServer(w http.ResponseWriter, r *http.Request) {
	var raw map[string]json.RawMessage
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		httpkit.WriteError(w, r, httpkit.ValidationError("content-type must be application/json", nil))
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err := dec.Decode(&raw); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	allowed := map[string]bool{"name": true, "group_id": true, "tags": true, "note": true}
	for k := range raw {
		if !allowed[k] {
			httpkit.WriteError(w, r, httpkit.ValidationError("unknown field: "+k, nil))
			return
		}
	}

	var patch domain.ServerPatch
	if b, ok := raw["name"]; ok {
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			httpkit.WriteError(w, r, httpkit.ValidationError("invalid name", nil))
			return
		}
		patch.Name = &v
	}
	if b, ok := raw["group_id"]; ok {
		trimmed := strings.TrimSpace(string(b))
		if trimmed == "null" {
			empty := ""
			patch.GroupID = &empty
		} else {
			var v string
			if err := json.Unmarshal(b, &v); err != nil {
				httpkit.WriteError(w, r, httpkit.ValidationError("invalid group_id", nil))
				return
			}
			patch.GroupID = &v
		}
	}
	if b, ok := raw["tags"]; ok {
		var v []string
		if strings.TrimSpace(string(b)) == "null" {
			v = []string{}
		} else if err := json.Unmarshal(b, &v); err != nil {
			httpkit.WriteError(w, r, httpkit.ValidationError("invalid tags", nil))
			return
		}
		patch.Tags = &v
	}
	if b, ok := raw["note"]; ok {
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			httpkit.WriteError(w, r, httpkit.ValidationError("invalid note", nil))
			return
		}
		patch.Note = &v
	}

	if err := h.svc.UpdateServer(r.Context(), r.PathValue("id"), patch); err != nil {
		writeDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
