package api

import (
	"errors"
	"net/http"
	"strconv"

	"opshub/internal/server/store"
)

func (a *API) composeExactReceipt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	server, raw := r.PathValue("id"), r.PathValue("audit")
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != raw {
		writeErr(w, http.StatusNotFound, "无可核对的 Compose 操作回执")
		return
	}
	session, err := r.Cookie(sessionCookie)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "会话不可用")
		return
	}
	row, err := a.store.ReadComposeExactReceipt(r.Context(), userFrom(r.Context()).ID, session.Value, server, id)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrComposeReceiptSession):
			writeErr(w, http.StatusUnauthorized, "会话不可用")
		case errors.Is(err, store.ErrNotFound):
			writeErr(w, http.StatusNotFound, "无可核对的 Compose 操作回执")
		default:
			writeErr(w, http.StatusServiceUnavailable, "暂时无法核对 Compose 操作回执")
		}
		return
	}
	writeJSON(w, http.StatusOK, struct {
		ServerID string `json:"server_id"`
		AuditID  string `json:"audit_id"`
		Project  string `json:"project"`
		Action   string `json:"action"`
		Status   string `json:"status"`
	}{server, raw, row.Project, row.Action, row.Status})
}
