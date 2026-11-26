package http

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"opshub/internal/modules/container/app"
	"opshub/internal/modules/container/domain"
	"opshub/internal/platform/httpkit"
)

// ComposeHandler serves online Docker Compose creation, file read, and optimistic edit endpoints.
type ComposeHandler struct {
	svc *app.ComposeService
}

// NewComposeHandler returns a ComposeHandler backed by svc.
func NewComposeHandler(svc *app.ComposeService) *ComposeHandler {
	return &ComposeHandler{svc: svc}
}

// ListProjects handles GET /api/servers/{id}/docker/compose/projects.
func (h *ComposeHandler) ListProjects(w http.ResponseWriter, r *http.Request) {
	serverID := strings.TrimSpace(r.PathValue("id"))
	items, err := h.svc.ListProjectsByServer(r.Context(), "default", serverID)
	if err != nil {
		writeComposeError(w, r, err)
		return
	}
	if items == nil {
		items = []*domain.ComposeProject{}
	}
	httpkit.WriteJSON(w, http.StatusOK, items)
}

// DeleteProject handles DELETE /api/servers/{id}/docker/compose/projects/{project}.
func (h *ComposeHandler) DeleteProject(w http.ResponseWriter, r *http.Request) {
	serverID := strings.TrimSpace(r.PathValue("id"))
	project := strings.TrimSpace(r.PathValue("project"))
	if err := h.svc.DeleteProject(r.Context(), "default", serverID, project); err != nil {
		writeComposeError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// CreateProject handles POST /api/servers/{id}/docker/compose/projects.
func (h *ComposeHandler) CreateProject(w http.ResponseWriter, r *http.Request) {
	serverID := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Name        string `json:"name"`
		WorkDir     string `json:"work_dir"`
		ComposeFile string `json:"compose_file"`
		ComposeYAML string `json:"compose_yaml"`
		EnvContent  string `json:"env_content"`
		Deploy      bool   `json:"deploy"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, domain.MaxComposeYAMLSize+domain.MaxComposeEnvSize+64*1024)).Decode(&body); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid JSON body", nil))
		return
	}

	if !body.Deploy {
		proj, err := h.svc.CreateProject(r.Context(), app.ComposeCreateInput{
			OrgID:       "default",
			ServerID:    serverID,
			Name:        body.Name,
			WorkDir:     body.WorkDir,
			ComposeFile: body.ComposeFile,
			ComposeYAML: body.ComposeYAML,
			EnvContent:  body.EnvContent,
			Deploy:      false,
		}, nil)
		if err != nil {
			writeComposeError(w, r, err)
			return
		}
		httpkit.WriteJSON(w, http.StatusCreated, proj)
		return
	}

	// Stream NDJSON progress during `up -d` once files are created, or emit structured error if preflight fails.
	streamStarted := false
	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	startStream := func() {
		if streamStarted {
			return
		}
		streamStarted = true
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
	}

	proj, err := h.svc.CreateProject(r.Context(), app.ComposeCreateInput{
		OrgID:       "default",
		ServerID:    serverID,
		Name:        body.Name,
		WorkDir:     body.WorkDir,
		ComposeFile: body.ComposeFile,
		ComposeYAML: body.ComposeYAML,
		EnvContent:  body.EnvContent,
		Deploy:      true,
	}, func(chunk []byte) {
		startStream()
		_ = enc.Encode(map[string]any{"type": "log", "data": string(chunk)})
		if flusher != nil {
			flusher.Flush()
		}
	})

	if err != nil && proj == nil && !streamStarted {
		writeComposeError(w, r, err)
		return
	}
	startStream()
	if err != nil {
		_ = enc.Encode(map[string]any{"type": "done", "ok": false, "error": err.Error(), "project": proj})
	} else {
		_ = enc.Encode(map[string]any{"type": "done", "ok": true, "project": proj})
	}
	if flusher != nil {
		flusher.Flush()
	}
}

// GetProjectFiles handles GET /api/servers/{id}/docker/compose/{project}/files.
func (h *ComposeHandler) GetProjectFiles(w http.ResponseWriter, r *http.Request) {
	serverID := strings.TrimSpace(r.PathValue("id"))
	project := strings.TrimSpace(r.PathValue("project"))
	maskOnly, _ := strconv.ParseBool(r.URL.Query().Get("masked"))

	view, err := h.svc.GetProjectFiles(r.Context(), "default", serverID, project, maskOnly)
	if err != nil {
		writeComposeError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, view)
}

// UpdateProjectFiles handles PUT /api/servers/{id}/docker/compose/{project}/files.
func (h *ComposeHandler) UpdateProjectFiles(w http.ResponseWriter, r *http.Request) {
	serverID := strings.TrimSpace(r.PathValue("id"))
	project := strings.TrimSpace(r.PathValue("project"))
	var body struct {
		ComposeYAML string  `json:"compose_yaml"`
		EnvContent  *string `json:"env_content"`
		Revision    int     `json:"revision"`
		Redeploy    bool    `json:"redeploy"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, domain.MaxComposeYAMLSize+domain.MaxComposeEnvSize+64*1024)).Decode(&body); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid JSON body", nil))
		return
	}

	if !body.Redeploy {
		proj, err := h.svc.UpdateProjectFiles(r.Context(), app.ComposeUpdateInput{
			OrgID:            "default",
			ServerID:         serverID,
			Project:          project,
			ComposeYAML:      body.ComposeYAML,
			EnvContent:       body.EnvContent,
			ExpectedRevision: body.Revision,
			Redeploy:         false,
		}, nil)
		if err != nil {
			writeComposeError(w, r, err)
			return
		}
		httpkit.WriteJSON(w, http.StatusOK, proj)
		return
	}

	streamStarted := false
	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	startStream := func() {
		if streamStarted {
			return
		}
		streamStarted = true
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
	}

	proj, err := h.svc.UpdateProjectFiles(r.Context(), app.ComposeUpdateInput{
		OrgID:            "default",
		ServerID:         serverID,
		Project:          project,
		ComposeYAML:      body.ComposeYAML,
		EnvContent:       body.EnvContent,
		ExpectedRevision: body.Revision,
		Redeploy:         true,
	}, func(chunk []byte) {
		startStream()
		_ = enc.Encode(map[string]any{"type": "log", "data": string(chunk)})
		if flusher != nil {
			flusher.Flush()
		}
	})

	if err != nil && proj == nil && !streamStarted {
		writeComposeError(w, r, err)
		return
	}
	startStream()
	if err != nil {
		_ = enc.Encode(map[string]any{"type": "done", "ok": false, "error": err.Error(), "project": proj})
	} else {
		_ = enc.Encode(map[string]any{"type": "done", "ok": true, "project": proj})
	}
	if flusher != nil {
		flusher.Flush()
	}
}

func writeComposeError(w http.ResponseWriter, r *http.Request, err error) {
	var revErr *app.RevisionConflictError
	switch {
	case errors.As(err, &revErr):
		httpkit.WriteError(w, r, httpkit.Conflict(revErr.Error(), map[string]any{
			"expected_revision": revErr.Expected,
			"current_revision":  revErr.Current,
		}))
	case errors.Is(err, domain.ErrComposeRevisionConflict), errors.Is(err, domain.ErrComposeAlreadyExists):
		httpkit.WriteError(w, r, httpkit.Conflict(err.Error(), nil))
	case errors.Is(err, domain.ErrComposeInvalidInput):
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
	case errors.Is(err, domain.ErrComposeNotFound):
		httpkit.WriteError(w, r, httpkit.NotFound(err.Error()))
	default:
		httpkit.WriteError(w, r, httpkit.InternalError(err.Error()))
	}
}
