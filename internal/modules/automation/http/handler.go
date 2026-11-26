package http

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"opshub/internal/modules/automation/app"
	"opshub/internal/modules/automation/domain"
	"opshub/internal/platform/extension"
	"opshub/internal/platform/httpkit"
)

func cronActorOrgID(r *http.Request) string {
	if actor, ok := extension.ActorFromContext(r.Context()); ok && actor.OrgID != "" {
		return actor.OrgID
	}
	return "default"
}

// CronHandler exposes Host Scheduled Tasks (Cron) HTTP endpoints.
type CronHandler struct {
	svc *app.CronService
}

// NewCronHandler returns a CronHandler backed by svc.
func NewCronHandler(svc *app.CronService) *CronHandler {
	return &CronHandler{svc: svc}
}

// Preview handles POST /api/cron/preview.
func (h *CronHandler) Preview(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CronExpr string `json:"cron_expr"`
		Timezone string `json:"timezone"`
		Count    int    `json:"count"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&body); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid JSON body", nil))
		return
	}
	res, err := h.svc.PreviewCron(body.CronExpr, body.Timezone, body.Count)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), map[string]any{
			"cron_expr": body.CronExpr,
		}))
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

// ListJobs handles GET /api/cron/jobs?server_id=&task_type=&enabled=&q=.
func (h *CronHandler) ListJobs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := domain.CronJobFilter{
		OrgID:    cronActorOrgID(r),
		ServerID: strings.TrimSpace(q.Get("server_id")),
		TaskType: strings.TrimSpace(q.Get("task_type")),
		Query:    strings.TrimSpace(q.Get("q")),
	}
	if rawEnabled := strings.TrimSpace(q.Get("enabled")); rawEnabled != "" {
		b, err := strconv.ParseBool(rawEnabled)
		if err != nil {
			httpkit.WriteError(w, r, httpkit.ValidationError("invalid enabled filter", nil))
			return
		}
		filter.Enabled = &b
	}
	jobs, err := h.svc.ListJobs(r.Context(), filter)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError(err.Error()))
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": jobs})
}

// CreateJob handles POST /api/cron/jobs.
func (h *CronHandler) CreateJob(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ServerID       string          `json:"server_id"`
		Name           string          `json:"name"`
		TaskType       string          `json:"task_type"`
		CronExpr       string          `json:"cron_expr"`
		Timezone       string          `json:"timezone"`
		Payload        json.RawMessage `json:"payload"`
		PayloadJSON    json.RawMessage `json:"payload_json"`
		Enabled        *bool           `json:"enabled"`
		TimeoutSeconds int             `json:"timeout_seconds"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&body); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid JSON body", nil))
		return
	}
	payload := body.Payload
	if len(payload) == 0 {
		payload = body.PayloadJSON
	}
	job, err := h.svc.CreateJob(r.Context(), app.CronCreateInput{
		OrgID:          cronActorOrgID(r),
		ServerID:       body.ServerID,
		Name:           body.Name,
		TaskType:       body.TaskType,
		CronExpr:       body.CronExpr,
		Timezone:       body.Timezone,
		PayloadJSON:    payload,
		Enabled:        body.Enabled,
		TimeoutSeconds: body.TimeoutSeconds,
	})
	if err != nil {
		writeCronError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, job)
}

// UpdateJob handles PATCH /api/cron/jobs/{id}.
func (h *CronHandler) UpdateJob(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		httpkit.WriteError(w, r, httpkit.ValidationError("job id is required", nil))
		return
	}
	var body struct {
		ServerID       *string          `json:"server_id"`
		Name           *string          `json:"name"`
		TaskType       *string          `json:"task_type"`
		CronExpr       *string          `json:"cron_expr"`
		Timezone       *string          `json:"timezone"`
		Payload        *json.RawMessage `json:"payload"`
		PayloadJSON    *json.RawMessage `json:"payload_json"`
		Enabled        *bool            `json:"enabled"`
		TimeoutSeconds *int             `json:"timeout_seconds"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&body); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid JSON body", nil))
		return
	}
	payload := body.Payload
	if payload == nil {
		payload = body.PayloadJSON
	}
	job, err := h.svc.UpdateJob(r.Context(), cronActorOrgID(r), id, app.CronPatch{
		ServerID:       body.ServerID,
		Name:           body.Name,
		TaskType:       body.TaskType,
		CronExpr:       body.CronExpr,
		Timezone:       body.Timezone,
		PayloadJSON:    payload,
		Enabled:        body.Enabled,
		TimeoutSeconds: body.TimeoutSeconds,
	})
	if err != nil {
		writeCronError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, job)
}

// DeleteJob handles DELETE /api/cron/jobs/{id}.
func (h *CronHandler) DeleteJob(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		httpkit.WriteError(w, r, httpkit.ValidationError("job id is required", nil))
		return
	}
	if err := h.svc.DeleteJob(r.Context(), cronActorOrgID(r), id); err != nil {
		writeCronError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ToggleJob handles POST /api/cron/jobs/{id}/toggle.
func (h *CronHandler) ToggleJob(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		httpkit.WriteError(w, r, httpkit.ValidationError("job id is required", nil))
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if r.Body != nil {
		err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
		if err != nil && !errors.Is(err, io.EOF) {
			httpkit.WriteError(w, r, httpkit.ValidationError("invalid JSON body", nil))
			return
		}
	}
	job, err := h.svc.ToggleJob(r.Context(), cronActorOrgID(r), id, body.Enabled)
	if err != nil {
		writeCronError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, job)
}

// RunJob handles POST /api/cron/jobs/{id}/run.
func (h *CronHandler) RunJob(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		httpkit.WriteError(w, r, httpkit.ValidationError("job id is required", nil))
		return
	}
	execRec, err := h.svc.RunNow(r.Context(), cronActorOrgID(r), id)
	if err != nil {
		writeCronError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, execRec)
}

// ListExecutions handles GET /api/cron/jobs/{id}/executions.
func (h *CronHandler) ListExecutions(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		httpkit.WriteError(w, r, httpkit.ValidationError("job id is required", nil))
		return
	}
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	res, err := h.svc.ListExecutions(r.Context(), cronActorOrgID(r), id, page, pageSize)
	if err != nil {
		writeCronError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func writeCronError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalidCronExpr), errors.Is(err, domain.ErrCronInvalidInput):
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
	case errors.Is(err, domain.ErrCronNotFound):
		httpkit.WriteError(w, r, httpkit.NotFound(err.Error()))
	case errors.Is(err, domain.ErrCronJobRunning):
		httpkit.WriteError(w, r, httpkit.Conflict(err.Error(), nil))
	default:
		httpkit.WriteError(w, r, httpkit.InternalError(err.Error()))
	}
}
