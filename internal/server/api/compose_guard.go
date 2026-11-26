package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"opshub/internal/server/store"
)

var errComposeNeedsReview = errors.New("Compose 操作结果需核查；系统不会自动重试")

// executeGuardedCompose is called only after existing target validation and
// read-only preflight. The receipt lives in the legacy controller database and
// does not treat transport or response/audit completion as success.
func (a *API) executeGuardedCompose(w http.ResponseWriter, r *http.Request, run func(*ndjson) error) {
	id, project, action := r.PathValue("id"), r.PathValue("project"), r.PathValue("action")
	audit := auditEntryID(r.Context())
	if err := a.store.ReserveComposeOperation(r.Context(), id, project, action, audit); err != nil {
		if errors.Is(err, store.ErrComposeOperationUnresolved) {
			writeErr(w, http.StatusConflict, "此 Compose 项目已有未结清的操作；请核查，不要重试")
		} else {
			writeErr(w, http.StatusServiceUnavailable, "无法保存 Compose 操作记录；此请求未执行")
		}
		return
	}
	out := newNDJSON(w)
	err := r.Context().Err()
	if err == nil {
		err = run(out)
	}
	if err == nil {
		// An exact zero exit from every step is stronger evidence than whether
		// the caller could still receive the response. Do not commit success
		// on any runner error, even if earlier steps had succeeded.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		err = a.store.CompleteComposeOperation(ctx, id, project, audit)
		cancel()
	}
	if err != nil {
		err = errComposeNeedsReview
	}
	out.done(id, err)
	out.send(map[string]string{"type": "end"})
}

func (a *API) composeReceiptStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	session, err := r.Cookie(sessionCookie)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "会话不可用")
		return
	}
	projects, truncated, err := a.store.ReadComposeUnresolvedProjects(r.Context(), userFrom(r.Context()).ID, session.Value, id)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrComposeReceiptSession):
			writeErr(w, http.StatusUnauthorized, "会话不可用")
		case errors.Is(err, store.ErrNotFound):
			writeErr(w, http.StatusNotFound, "无法读取该服务器的 Compose 操作回执")
		default:
			writeErr(w, http.StatusServiceUnavailable, "暂时无法读取 Compose 操作回执")
		}
		return
	}
	writeJSON(w, http.StatusOK, struct {
		ServerID string   `json:"server_id"`
		Projects []string `json:"unresolved_projects"`
		More     bool     `json:"truncated"`
	}{id, projects, truncated})
}
