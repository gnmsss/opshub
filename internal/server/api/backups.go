package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	auditdomain "opshub/internal/modules/audit/domain"
	"opshub/internal/platform/httpkit"
	"opshub/internal/server/backup"
	"opshub/internal/server/store"
)

// ---- storages ----

type storageView struct {
	*store.Storage
	SecretKeySet bool `json:"secret_key_set"`
}

func viewStorage(s *store.Storage) storageView {
	set := s.Config.SecretKey != ""
	cp := *s
	cp.Config.SecretKey = "" // never send secrets to the browser
	return storageView{Storage: &cp, SecretKeySet: set}
}

func (a *API) listStorages(w http.ResponseWriter, r *http.Request) {
	actorOrg := normOrgID(a.actorFromRequest(r).OrgID)
	list, err := a.store.ListStorages(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]storageView, 0, len(list))
	for _, s := range list {
		if normOrgID(s.OrgID) != actorOrg {
			continue
		}
		out = append(out, viewStorage(s))
	}
	writeJSON(w, http.StatusOK, out)
}

// storageFromRequest builds a storage from input; an empty secret keeps
// the existing one (when updating).
func (a *API) storageFromRequest(w http.ResponseWriter, r *http.Request, existing *store.Storage) (*store.Storage, bool) {
	var in struct {
		Name   string              `json:"name"`
		Type   string              `json:"type"`
		Config store.StorageConfig `json:"config"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	st := &store.Storage{Name: strings.TrimSpace(in.Name), Type: in.Type, Config: in.Config}
	if existing != nil {
		st.ID, st.CreatedAt = existing.ID, existing.CreatedAt
	}
	if st.Name == "" {
		writeErr(w, http.StatusBadRequest, "请填写名称")
		return nil, false
	}
	switch st.Type {
	case "server":
		st.Config = store.StorageConfig{Dir: strings.TrimRight(strings.TrimSpace(in.Config.Dir), "/")}
		if !strings.HasPrefix(st.Config.Dir, "/") || strings.Contains(st.Config.Dir, "..") {
			writeErr(w, http.StatusBadRequest, "目录必须是绝对路径")
			return nil, false
		}
	case "s3":
		if st.Config.SecretKey == "" && existing != nil {
			st.Config.SecretKey = existing.Config.SecretKey
		} else {
			st.Config.SecretKey = a.box.Encrypt(st.Config.SecretKey)
		}
		st.Config.Dir = ""
	default:
		writeErr(w, http.StatusBadRequest, "未知存储类型")
		return nil, false
	}
	return st, true
}

func (a *API) createStorage(w http.ResponseWriter, r *http.Request) {
	st, ok := a.storageFromRequest(w, r, nil)
	if !ok {
		return
	}
	st.OrgID = normOrgID(a.actorFromRequest(r).OrgID)
	if err := a.bk.TestStorage(r.Context(), st); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.store.SaveStorage(r.Context(), st); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, viewStorage(st))
}

func (a *API) updateStorage(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	existing, err := a.store.GetStorage(r.Context(), id)
	if err != nil || normOrgID(existing.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
		writeErr(w, http.StatusNotFound, "存储不存在")
		return
	}
	st, ok := a.storageFromRequest(w, r, existing)
	if !ok {
		return
	}
	st.OrgID = existing.OrgID
	if st.Type != existing.Type {
		writeErr(w, http.StatusBadRequest, "不能修改存储类型")
		return
	}
	if err := a.bk.TestStorage(r.Context(), st); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.store.SaveStorage(r.Context(), st); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, viewStorage(st))
}

func (a *API) deleteStorage(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	existing, err := a.store.GetStorage(r.Context(), id)
	if err != nil || normOrgID(existing.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
		writeErr(w, http.StatusNotFound, "存储不存在")
		return
	}
	used, err := a.store.StorageInUse(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if used {
		writeErr(w, http.StatusConflict, "有备份任务或备份文件使用该存储，不能删除")
		return
	}
	_ = a.store.DeleteStorage(r.Context(), id)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- jobs ----

type jobInput struct {
	Name      string             `json:"name"`
	ServerID  string             `json:"server_id"`
	Kind      string             `json:"kind"`
	Source    store.BackupSource `json:"source"`
	StorageID int64              `json:"storage_id"`
	Schedule  store.Schedule     `json:"schedule"`
	CronExpr  string             `json:"cron_expr,omitempty"`
	Keep      int                `json:"keep"`
	Enabled   bool               `json:"enabled"`
}

func (a *API) jobFromInput(w http.ResponseWriter, r *http.Request, j *store.BackupJob) bool {
	var in jobInput
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return false
	}
	if expr := strings.TrimSpace(in.CronExpr); expr != "" && strings.TrimSpace(in.Schedule.CronExpr) == "" {
		in.Schedule.CronExpr = expr
	}
	if strings.TrimSpace(in.Schedule.CronExpr) != "" && in.Schedule.Kind == "" {
		in.Schedule.Kind = "cron"
	}
	actorOrg := normOrgID(a.actorFromRequest(r).OrgID)
	if in.ServerID != "" && !a.serverBelongsToActor(r, in.ServerID) {
		writeErr(w, http.StatusForbidden, "permission denied")
		return false
	}
	if in.StorageID > 0 {
		st, serr := a.store.GetStorage(r.Context(), in.StorageID)
		if serr != nil || normOrgID(st.OrgID) != actorOrg {
			writeErr(w, http.StatusNotFound, "存储不存在")
			return false
		}
	}
	spec := backup.Spec{ServerID: in.ServerID, Kind: in.Kind, Source: in.Source, StorageID: in.StorageID}
	if err := a.bk.Validate(r.Context(), &spec); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return false
	}
	if err := backup.ValidateSchedule(in.Schedule); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return false
	}
	if in.Keep < 1 || in.Keep > 1000 {
		writeErr(w, http.StatusBadRequest, "保留份数需在 1-1000 之间")
		return false
	}
	j.OrgID = actorOrg
	j.Name = strings.TrimSpace(in.Name)
	if j.Name == "" {
		j.Name = a.bk.Label(r.Context(), spec.Kind, spec.Source)
	}
	j.ServerID, j.Kind, j.Source, j.StorageID = spec.ServerID, spec.Kind, spec.Source, spec.StorageID
	j.Schedule, j.CronExpr, j.Keep, j.Enabled = in.Schedule, strings.TrimSpace(in.Schedule.CronExpr), in.Keep, in.Enabled
	j.NextRunAt = backup.Next(j.Schedule, time.Now()).Unix()
	return true
}

type jobView struct {
	*store.BackupJob
	ServerName string              `json:"server_name"`
	Label      string              `json:"label"`
	LastRecord *store.BackupRecord `json:"last_record"`
}

func (a *API) listJobs(w http.ResponseWriter, r *http.Request) {
	actorOrg := normOrgID(a.actorFromRequest(r).OrgID)
	jobs, err := a.store.ListJobs(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	servers, _ := a.store.ListServers(r.Context())
	names := map[string]string{}
	for _, s := range servers {
		if normOrgID(s.OrgID) == actorOrg {
			names[s.ID] = s.Name
		}
	}
	out := make([]jobView, 0, len(jobs))
	for _, j := range jobs {
		if normOrgID(j.OrgID) != actorOrg {
			continue
		}
		v := jobView{BackupJob: j, ServerName: names[j.ServerID], Label: a.bk.Label(r.Context(), j.Kind, j.Source)}
		if recs, _ := a.store.ListRecords(r.Context(), j.ID, 1); len(recs) > 0 && normOrgID(recs[0].OrgID) == actorOrg {
			v.LastRecord = recs[0]
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) createJob(w http.ResponseWriter, r *http.Request) {
	j := &store.BackupJob{}
	if !a.jobFromInput(w, r, j) {
		return
	}
	if err := a.store.SaveJob(r.Context(), j); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.log.Info("backup job created", "job", j.Name, "user", userFrom(r.Context()).Username)
	writeJSON(w, http.StatusOK, j)
}

func (a *API) jobParam(w http.ResponseWriter, r *http.Request) (*store.BackupJob, bool) {
	id, _ := strconv.ParseInt(r.PathValue("jid"), 10, 64)
	j, err := a.store.GetJob(r.Context(), id)
	if err != nil || normOrgID(j.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return nil, false
	}
	return j, true
}

func (a *API) updateJob(w http.ResponseWriter, r *http.Request) {
	j, ok := a.jobParam(w, r)
	if !ok || !a.jobFromInput(w, r, j) {
		return
	}
	if err := a.store.SaveJob(r.Context(), j); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, j)
}

func (a *API) deleteJob(w http.ResponseWriter, r *http.Request) {
	j, ok := a.jobParam(w, r)
	if !ok {
		return
	}
	// Backup files are kept (records stay, unlinked from the job).
	_ = a.store.DeleteJob(r.Context(), j.ID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) runJob(w http.ResponseWriter, r *http.Request) {
	j, ok := a.jobParam(w, r)
	if !ok {
		return
	}
	rec, err := a.bk.RunJob(r.Context(), j)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// runOnce starts a one-off backup (not tied to a job).
func (a *API) runOnce(w http.ResponseWriter, r *http.Request) {
	var in jobInput
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	actorOrg := normOrgID(a.actorFromRequest(r).OrgID)
	if in.ServerID != "" && !a.serverBelongsToActor(r, in.ServerID) {
		writeErr(w, http.StatusForbidden, "permission denied")
		return
	}
	if in.StorageID > 0 {
		st, serr := a.store.GetStorage(r.Context(), in.StorageID)
		if serr != nil || normOrgID(st.OrgID) != actorOrg {
			writeErr(w, http.StatusNotFound, "存储不存在")
			return
		}
	}
	rec, err := a.bk.Start(r.Context(), backup.Spec{ServerID: in.ServerID, Kind: in.Kind, Source: in.Source, StorageID: in.StorageID}, nil)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// ---- records ----

type recordView struct {
	*store.BackupRecord
	ServerName  string `json:"server_name"`
	StorageName string `json:"storage_name"`
}

func (a *API) listRecords(w http.ResponseWriter, r *http.Request) {
	actorOrg := normOrgID(a.actorFromRequest(r).OrgID)
	jobID, _ := strconv.ParseInt(r.URL.Query().Get("job_id"), 10, 64)
	recs, err := a.store.ListRecords(r.Context(), jobID, 500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	servers, _ := a.store.ListServers(r.Context())
	names := map[string]string{}
	for _, s := range servers {
		if normOrgID(s.OrgID) == actorOrg {
			names[s.ID] = s.Name
		}
	}
	storages, _ := a.store.ListStorages(r.Context())
	snames := map[int64]string{}
	for _, s := range storages {
		if normOrgID(s.OrgID) == actorOrg {
			snames[s.ID] = s.Name
		}
	}
	out := make([]recordView, 0, len(recs))
	for _, rec := range recs {
		if normOrgID(rec.OrgID) != actorOrg {
			continue
		}
		out = append(out, recordView{BackupRecord: rec, ServerName: names[rec.ServerID], StorageName: snames[rec.StorageID]})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) recordParam(w http.ResponseWriter, r *http.Request) (*store.BackupRecord, bool) {
	id, _ := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	rec, err := a.store.GetRecord(r.Context(), id)
	if err != nil || normOrgID(rec.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
		writeErr(w, http.StatusNotFound, "备份不存在")
		return nil, false
	}
	return rec, true
}

func (a *API) downloadRecord(w http.ResponseWriter, r *http.Request) {
	rec, ok := a.recordParam(w, r)
	if !ok {
		return
	}
	d, err := a.bk.Open(r.Context(), rec)
	if err != nil {
		agentErr(w, err)
		return
	}
	defer d.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(d.Name))
	if d.Size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(d.Size, 10))
	}
	a.log.Info("backup download", "record", rec.ID, "user", userFrom(r.Context()).Username)
	_, _ = io.Copy(w, d)
}

func writeMySQLRestoreObservation(w http.ResponseWriter, id int64, outcome string) {
	status, message := http.StatusBadRequest, ""
	switch outcome {
	case backup.MySQLRestoreExitReported:
		status = http.StatusOK
	case backup.MySQLRestoreNotDispatched:
		message = "未发起数据库客户端恢复"
	case backup.MySQLRestoreNonzero:
		message = "旧恢复命令退出非零，可能已有部分变更"
	default:
		outcome = backup.MySQLRestoreUnknown
		status = http.StatusBadGateway
		message = "数据库恢复结果未确认，可能已有变更，请勿直接重试"
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, struct {
		OK             bool   `json:"ok"`
		RecordID       int64  `json:"record_id"`
		RestoreOutcome string `json:"restore_outcome"`
		Error          string `json:"error,omitempty"`
	}{status == http.StatusOK, id, outcome, message})
}

func matchesRestoreConfirmTarget(rec *store.BackupRecord, confirm string) bool {
	c := strings.TrimSpace(confirm)
	if c == "" {
		return false
	}
	candidates := []string{
		strings.TrimSpace(rec.Label),
		strings.TrimSpace(rec.Source.Path),
		strings.TrimSpace(rec.Source.Database),
		fmt.Sprintf("record:%d", rec.ID),
		strconv.FormatInt(rec.ID, 10),
	}
	for _, cand := range candidates {
		if cand != "" && c == cand {
			return true
		}
	}
	return false
}

func (a *API) restoreRecord(w http.ResponseWriter, r *http.Request) {
	rec, ok := a.recordParam(w, r)
	if !ok {
		return
	}
	// Optional L2 restore confirmation guard: when confirm_target / require_confirm
	// is submitted (body or header), validate exact target match before restoring.
	var body struct {
		ConfirmTarget  string `json:"confirm_target"`
		RequireConfirm bool   `json:"require_confirm"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			httpkit.WriteError(w, r, httpkit.ValidationError("无效的恢复确认请求体", nil))
			return
		}
	}
	confirm := strings.TrimSpace(body.ConfirmTarget)
	if confirm == "" {
		confirm = strings.TrimSpace(r.Header.Get("X-OpsHub-Confirm-Target"))
	}
	if body.RequireConfirm || confirm != "" {
		if !matchesRestoreConfirmTarget(rec, confirm) {
			httpkit.WriteError(w, r, httpkit.ValidationError("L2 恢复二次确认失败：confirm_target 与目标不匹配", map[string]any{
				"expected_label": rec.Label,
				"record_id":      rec.ID,
			}))
			return
		}
	}
	actionName := "backups.restore"
	if rec.Kind != "dir" {
		actionName = "databases.restore"
	}
	payload, _ := json.Marshal(map[string]any{"record_id": rec.ID, "server_id": rec.ServerID, "kind": rec.Kind, "label": rec.Label})
	if !a.EvaluateChangeGate(w, r, auditdomain.ChangeProposal{
		Action:       actionName,
		ResourceType: "backup_record",
		ResourceID:   strconv.FormatInt(rec.ID, 10),
		Summary:      "Restore backup record " + rec.Label,
		Payload:      payload,
	}) {
		return
	}
	a.log.Info("backup restore", "record", rec.ID, "label", rec.Label, "user", userFrom(r.Context()).Username)
	err := a.bk.Restore(r.Context(), rec)
	if rec.Kind == "mysql" {
		writeMySQLRestoreObservation(w, rec.ID, backup.MySQLRestoreObservation(err))
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "恢复失败："+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) deleteRecord(w http.ResponseWriter, r *http.Request) {
	rec, ok := a.recordParam(w, r)
	if !ok {
		return
	}
	if err := a.bk.DeleteRecord(r.Context(), rec); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
