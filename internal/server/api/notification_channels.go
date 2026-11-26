package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"opshub/internal/server/notifications"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

type notificationChannelView struct {
	*store.NotificationChannel
	Configured bool `json:"configured"`
}

func notificationView(c *store.NotificationChannel) notificationChannelView {
	return notificationChannelView{c, c.EncryptedConfig != ""}
}
func notificationBinding(c *store.NotificationChannel) secret.Binding {
	return secret.Binding{Purpose: "opshub.notification." + c.Provider + ".v1", ServerID: c.ID, Revision: c.Revision}
}
func notificationJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.URL.RawQuery != "" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeErr(w, 400, "无效的通知草稿请求")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 24<<10))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		writeErr(w, 400, "无效的通知草稿请求")
		return false
	}
	var extra any
	if e := d.Decode(&extra); e != io.EOF {
		writeErr(w, 400, "仅允许一个通知草稿对象")
		return false
	}
	return true
}
func (a *API) notificationRead(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery != "" {
		writeErr(w, 400, "不支持查询参数")
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	return true
}
func (a *API) notificationError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, store.ErrNotFound):
		writeErr(w, 404, "通知草稿不存在")
	case errors.Is(e, store.ErrNotificationConflict):
		writeErr(w, 409, "通知草稿已变化或已达容量限制，请重新读取")
	case errors.Is(e, store.ErrNotificationForbidden):
		writeErr(w, 401, "会话已失效")
	case errors.Is(e, store.ErrInvalidNotificationChannel):
		writeErr(w, 400, "无效的通知草稿")
	default:
		writeErr(w, 500, "通知草稿不可用")
	}
}

// Only update/delete version conflicts are known to be before mutation
// (or inside a rolled-back transaction). Do not attach this acknowledgement
// to other failures, audit transport errors, or an uncertain commit.
func (a *API) notificationVersionWriteError(w http.ResponseWriter, r *http.Request, revision int64, err error) {
	if !errors.Is(err, store.ErrNotificationConflict) {
		a.notificationError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusConflict, map[string]any{
		"draft_outcome":     "not_applied_version_conflict_v1",
		"error":             "通知草稿已变化，请重新读取",
		"channel_id":        r.PathValue("id"),
		"expected_revision": revision,
		"method":            r.Method,
	})
}

func (a *API) notificationProviders(w http.ResponseWriter, r *http.Request) {
	if !a.notificationRead(w, r) {
		return
	}
	writeJSON(w, 200, map[string]any{"providers": notifications.Registry()})
}
func (a *API) listNotificationChannels(w http.ResponseWriter, r *http.Request) {
	if !a.notificationRead(w, r) {
		return
	}
	rows, e := a.store.ListNotificationChannelsByOrg(r.Context(), a.actorFromRequest(r).OrgID)
	if e != nil {
		a.notificationError(w, e)
		return
	}
	out := make([]notificationChannelView, 0, len(rows))
	for i := range rows {
		out = append(out, notificationView(&rows[i]))
	}
	writeJSON(w, 200, map[string]any{"channels": out})
}
func (a *API) getNotificationChannel(w http.ResponseWriter, r *http.Request) {
	if !a.notificationRead(w, r) {
		return
	}
	c, e := a.store.GetNotificationChannel(r.Context(), r.PathValue("id"))
	if e != nil {
		a.notificationError(w, e)
		return
	}
	actorOrg := a.actorFromRequest(r).OrgID
	chOrg := c.OrgID
	if chOrg == "" {
		chOrg = "default"
	}
	if actorOrg != "" && chOrg != actorOrg {
		writeErr(w, http.StatusForbidden, "permission denied")
		return
	}
	writeJSON(w, 200, map[string]any{"channel": notificationView(c)})
}
func (a *API) notificationSaved(w http.ResponseWriter, c *store.NotificationChannel) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"ok": true, "channel": notificationView(c)})
}
func (a *API) createNotificationChannel(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Name          string          `json:"name"`
		Provider      string          `json:"provider"`
		SchemaVersion int             `json:"schema_version"`
		Config        json.RawMessage `json:"config"`
		Ack           string          `json:"ack"`
	}
	if !notificationJSON(w, r, &q) {
		return
	}
	name, ok := sshName(q.Name)
	if !ok || q.SchemaVersion != 1 || q.Ack != "save-notification-draft-v1" {
		writeErr(w, 400, "请确认仅保存未启用的通知草稿")
		return
	}
	plain, e := notifications.ValidateConfig(q.Provider, q.Config)
	if e != nil {
		writeErr(w, 400, "通知草稿字段或格式无效")
		return
	}
	defer clear(plain)
	if a.box == nil {
		writeErr(w, 503, "配置加密不可用")
		return
	}
	c := store.NotificationChannel{ID: store.RandomToken(8), OrgID: normOrgID(a.actorFromRequest(r).OrgID), Name: name, Provider: q.Provider, SchemaVersion: 1, Revision: 1}
	c.EncryptedConfig, e = a.box.EncryptBound(notificationBinding(&c), plain)
	if e != nil {
		a.notificationError(w, e)
		return
	}
	c.Revision = 0
	cookie, _ := r.Cookie(sessionCookie)
	saved, e := a.store.CreateNotificationChannel(r.Context(), userFrom(r.Context()).ID, cookie.Value, c)
	if e != nil {
		a.notificationError(w, e)
		return
	}
	a.notificationSaved(w, saved)
}
func (a *API) updateNotificationChannel(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Name             string          `json:"name"`
		ExpectedRevision int64           `json:"expected_revision"`
		ConfigAction     string          `json:"config_action"`
		Config           json.RawMessage `json:"config,omitempty"`
		Ack              string          `json:"ack"`
	}
	if !notificationJSON(w, r, &q) {
		return
	}
	name, ok := sshName(q.Name)
	if !ok || q.ExpectedRevision < 1 || q.ExpectedRevision >= 9007199254740991 || q.Ack != "update-notification-draft-v1" {
		writeErr(w, 400, "请确认通知草稿修改")
		return
	}
	old, e := a.store.GetNotificationChannel(r.Context(), r.PathValue("id"))
	if e != nil {
		a.notificationError(w, e)
		return
	}
	if normOrgID(old.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
		writeErr(w, http.StatusForbidden, "permission denied")
		return
	}
	if old.Revision != q.ExpectedRevision {
		a.notificationVersionWriteError(w, r, q.ExpectedRevision, store.ErrNotificationConflict)
		return
	}
	if a.box == nil {
		writeErr(w, 503, "配置加密不可用")
		return
	}
	var plain []byte
	switch q.ConfigAction {
	case "keep":
		if len(q.Config) != 0 {
			writeErr(w, 400, "保留配置时不可同时提交新配置")
			return
		}
		plain, e = a.box.DecryptBound(notificationBinding(old), old.EncryptedConfig)
	case "replace":
		plain, e = notifications.ValidateConfig(old.Provider, q.Config)
	default:
		writeErr(w, 400, "必须选择保留或完整替换配置")
		return
	}
	if e != nil {
		writeErr(w, 400, "通知配置不可用或格式无效")
		return
	}
	defer clear(plain)
	// Revalidate decrypted drafts before re-sealing; future schemas must never
	// silently reinterpret old credentials or grant sending permission.
	checked, e := notifications.ValidateConfig(old.Provider, plain)
	if e != nil {
		writeErr(w, 400, "已保存草稿需完整替换")
		return
	}
	defer clear(checked)
	next := *old
	next.Revision++
	enc, e := a.box.EncryptBound(notificationBinding(&next), checked)
	if e != nil {
		a.notificationError(w, e)
		return
	}
	next.Name = name
	next.EncryptedConfig = enc
	next.Revision = 0
	next.CreatedAt = 0
	next.UpdatedAt = 0
	cookie, _ := r.Cookie(sessionCookie)
	saved, e := a.store.UpdateNotificationChannel(r.Context(), userFrom(r.Context()).ID, cookie.Value, q.ExpectedRevision, next)
	if e != nil {
		a.notificationVersionWriteError(w, r, q.ExpectedRevision, e)
		return
	}
	a.notificationSaved(w, saved)
}
func (a *API) deleteNotificationChannel(w http.ResponseWriter, r *http.Request) {
	var q struct {
		ExpectedRevision int64  `json:"expected_revision"`
		Ack              string `json:"ack"`
	}
	if !notificationJSON(w, r, &q) {
		return
	}
	if q.ExpectedRevision < 1 || q.Ack != "delete-notification-draft-v1" {
		writeErr(w, 400, "请确认删除通知草稿")
		return
	}
	if existing, err := a.store.GetNotificationChannel(r.Context(), r.PathValue("id")); err == nil && normOrgID(existing.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
		writeErr(w, http.StatusForbidden, "permission denied")
		return
	}
	cookie, _ := r.Cookie(sessionCookie)
	if e := a.store.DeleteNotificationChannel(r.Context(), r.PathValue("id"), q.ExpectedRevision, userFrom(r.Context()).ID, cookie.Value); e != nil {
		a.notificationVersionWriteError(w, r, q.ExpectedRevision, e)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
