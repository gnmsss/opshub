package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	auditdomain "opshub/internal/modules/audit/domain"
	"opshub/internal/server/backup"
	"opshub/internal/server/database"
	"opshub/internal/server/store"
)

type dbInstanceView struct {
	*store.DBInstance
	ServerName string `json:"server_name"`
	Online     bool   `json:"online"`
}

func (a *API) listDBInstances(w http.ResponseWriter, r *http.Request) {
	actorOrg := normOrgID(a.actorFromRequest(r).OrgID)
	insts, err := a.store.ListDBInstances(r.Context())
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
	out := make([]dbInstanceView, 0, len(insts))
	for _, d := range insts {
		if normOrgID(d.OrgID) != actorOrg {
			continue
		}
		out = append(out, dbInstanceView{DBInstance: d, ServerName: names[d.ServerID], Online: a.agentRouter().HostStatus(d.ServerID).Online})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) discoverDB(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("server_id")
	if !a.serverBelongsToActor(r, id) {
		writeErr(w, http.StatusForbidden, "permission denied")
		return
	}
	ctrl, err := a.agentRouter().DialControl(r.Context(), id)
	if err != nil {
		agentErr(w, err)
		return
	}
	actorOrg := normOrgID(a.actorFromRequest(r).OrgID)
	insts, _ := a.store.ListDBInstances(r.Context())
	registered := map[string]bool{}
	for _, d := range insts {
		if normOrgID(d.OrgID) == actorOrg && d.ServerID == id && d.Mode == "container" {
			registered[d.Container] = true
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	cands, err := database.Discover(ctx, ctrl, registered)
	if err != nil {
		dockerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cands)
}

type dbInstanceInput struct {
	ServerID      string `json:"server_id"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	Mode          string `json:"mode"`
	Container     string `json:"container"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	AuthSource    string `json:"auth_source,omitempty"`
	FromContainer bool   `json:"from_container"` // fill empty credentials from the container config
}

// connect validates an instance, verifies the credentials and stores the
// version.
func (a *API) connectDB(ctx context.Context, d *store.DBInstance, password string) error {
	if err := database.ValidateInstance(d); err != nil {
		return err
	}
	ctrl, err := a.agentRouter().DialControl(ctx, d.ServerID)
	if err != nil {
		return err
	}
	c := database.Client{Inst: d, Password: password, Ctrl: ctrl}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	v, err := c.Ping(ctx)
	if err != nil {
		return errors.New("连接失败：" + err.Error())
	}
	d.Version = v
	d.Password = a.box.Encrypt(password)
	return nil
}

func (a *API) createDBInstance(w http.ResponseWriter, r *http.Request) {
	var in dbInstanceInput
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	actorOrg := normOrgID(a.actorFromRequest(r).OrgID)
	if in.ServerID != "" && !a.serverBelongsToActor(r, in.ServerID) {
		writeErr(w, http.StatusForbidden, "permission denied")
		return
	}
	d := &store.DBInstance{OrgID: actorOrg, ServerID: in.ServerID, Name: strings.TrimSpace(in.Name), Type: in.Type, Mode: in.Mode,
		Container: in.Container, Host: in.Host, Port: in.Port, Username: in.Username, AuthSource: strings.TrimSpace(in.AuthSource)}
	if d.Type == "redis" {
		d.Username = ""
	}
	pw := in.Password
	if in.FromContainer && d.Mode == "container" && pw == "" {
		ctrl, err := a.agentRouter().DialControl(r.Context(), d.ServerID)
		if err != nil {
			agentErr(w, err)
			return
		}
		user, p, err := database.Credentials(r.Context(), ctrl, d.Container, d.Type)
		if err != nil {
			dockerErr(w, err)
			return
		}
		pw = p
		if d.Username == "" {
			d.Username = user
		}
	}
	if d.Name == "" {
		d.Name = d.Container
		if d.Mode == "host" {
			d.Name = d.Host + ":" + strconv.Itoa(d.Port)
		}
	}
	if err := a.connectDB(r.Context(), d, pw); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.store.SaveDBInstance(r.Context(), d); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.log.Info("db instance added", "id", d.ID, "type", d.Type, "server", d.ServerID, "user", userFrom(r.Context()).Username)
	writeJSON(w, http.StatusOK, d)
}

func (a *API) dbInstanceParam(w http.ResponseWriter, r *http.Request) (*store.DBInstance, bool) {
	id, _ := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	d, err := a.store.GetDBInstance(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "数据库实例不存在")
		return nil, false
	}
	if normOrgID(d.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
		writeErr(w, http.StatusNotFound, "数据库实例不存在")
		return nil, false
	}
	return d, true
}

func (a *API) updateDBInstance(w http.ResponseWriter, r *http.Request) {
	d, ok := a.dbInstanceParam(w, r)
	if !ok {
		return
	}
	var in dbInstanceInput
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pw := in.Password
	if pw == "" { // keep the current password
		var err error
		if pw, err = a.box.Decrypt(d.Password); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if n := strings.TrimSpace(in.Name); n != "" {
		d.Name = n
	}
	if d.Type != "redis" && in.Username != "" {
		d.Username = in.Username
	}
	if d.Type == "mongodb" && strings.TrimSpace(in.AuthSource) != "" {
		d.AuthSource = strings.TrimSpace(in.AuthSource)
	}
	if d.Mode == "host" {
		d.Host, d.Port = in.Host, in.Port
	}
	if err := a.connectDB(r.Context(), d, pw); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.store.SaveDBInstance(r.Context(), d); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (a *API) deleteDBInstance(w http.ResponseWriter, r *http.Request) {
	d, ok := a.dbInstanceParam(w, r)
	if !ok {
		return
	}
	payload, _ := json.Marshal(map[string]any{"instance_id": d.ID, "server_id": d.ServerID, "name": d.Name, "type": d.Type})
	if !a.EvaluateChangeGate(w, r, auditdomain.ChangeProposal{
		Action:       "databases.delete",
		ResourceType: "db",
		ResourceID:   strconv.FormatInt(d.ID, 10),
		Summary:      "Delete database instance " + d.Name,
		Payload:      payload,
	}) {
		return
	}
	jobs, _ := a.store.ListJobs(r.Context())
	for _, j := range jobs {
		if j.Source.InstanceID == d.ID && j.Kind != "dir" {
			writeErr(w, http.StatusConflict, "备份任务「"+j.Name+"」正在使用该实例，请先删除该任务")
			return
		}
	}
	if err := a.store.DeleteDBInstance(r.Context(), d.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) dbClient(w http.ResponseWriter, r *http.Request) (database.Client, bool) {
	d, ok := a.dbInstanceParam(w, r)
	if !ok {
		return database.Client{}, false
	}
	c, err := a.bk.DBClient(r.Context(), d.ID)
	if err != nil {
		agentErr(w, err)
		return database.Client{}, false
	}
	return c, true
}

func (a *API) auditDB(r *http.Request, c database.Client, op string, args ...any) {
	a.log.Info("db "+op, append([]any{"instance", c.Inst.ID, "user", userFrom(r.Context()).Username}, args...)...)
}

func (a *API) dbInfo(w http.ResponseWriter, r *http.Request) {
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	resp := map[string]any{}
	if c.Inst.Type == "redis" {
		info, err := c.RedisInfo(r.Context())
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		for _, k := range []string{"redis_version", "uptime_in_seconds", "connected_clients", "used_memory_human", "maxmemory_human", "role", "aof_enabled", "rdb_last_save_time"} {
			resp[k] = info[k]
		}
	} else {
		v, err := c.Ping(r.Context())
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		resp["version"] = v
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) listDatabases(w http.ResponseWriter, r *http.Request) {
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	dbs, err := c.Databases(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dbs)
}

func (a *API) createDatabase(w http.ResponseWriter, r *http.Request) {
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	var req struct {
		Name     string `json:"name"`
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := c.CreateDatabase(r.Context(), req.Name, req.User, req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.auditDB(r, c, "create database", "name", req.Name, "owner", req.User)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) dropDatabase(w http.ResponseWriter, r *http.Request) {
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	if err := c.DropDatabase(r.Context(), r.PathValue("name")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.auditDB(r, c, "drop database", "name", r.PathValue("name"))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) listDBUsers(w http.ResponseWriter, r *http.Request) {
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	users, err := c.Users(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (a *API) setDBPassword(w http.ResponseWriter, r *http.Request) {
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	var req struct {
		User     string `json:"user"`
		Host     string `json:"host"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := c.SetPassword(r.Context(), req.User, req.Host, req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Keep OpsHub working if its own admin password was changed.
	if req.User == c.Inst.Username && (c.Inst.Type == "postgres" || req.Host == "localhost" || req.Host == "%") {
		c.Inst.Password = a.box.Encrypt(req.Password)
		if _, err := (database.Client{Inst: c.Inst, Password: req.Password, Ctrl: c.Ctrl}).Ping(r.Context()); err == nil {
			_ = a.store.SaveDBInstance(r.Context(), c.Inst)
		}
	}
	a.auditDB(r, c, "set password", "db_user", req.User)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) dropDBUser(w http.ResponseWriter, r *http.Request) {
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	if err := c.DropUser(r.Context(), r.PathValue("user"), r.URL.Query().Get("host")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.auditDB(r, c, "drop user", "db_user", r.PathValue("user"))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// importDatabase loads an uploaded .sql / .sql.gz into a database. Like
// file uploads it requires the X-OpsHub-Upload header (CSRF protection).
func (a *API) importDatabase(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-OpsHub-Upload") != "1" {
		writeErr(w, http.StatusBadRequest, "missing X-OpsHub-Upload header")
		return
	}
	c, ok := a.dbClient(w, r)
	if !ok {
		return
	}
	name := r.URL.Query().Get("filename")
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Hour)
	defer cancel()
	if err := a.bk.Import(ctx, c, r.PathValue("name"), name, r.Body); err != nil {
		writeErr(w, http.StatusBadRequest, "导入失败："+err.Error())
		return
	}
	a.auditDB(r, c, "import", "database", r.PathValue("name"), "file", name)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// backupDatabase starts a one-off backup of a database (or all, if name is "").
func (a *API) backupDatabase(w http.ResponseWriter, r *http.Request) {
	d, ok := a.dbInstanceParam(w, r)
	if !ok {
		return
	}
	var req struct {
		Database  string `json:"database"`
		StorageID int64  `json:"storage_id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.StorageID > 0 {
		st, err := a.store.GetStorage(r.Context(), req.StorageID)
		if err != nil || normOrgID(st.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
			writeErr(w, http.StatusNotFound, "存储目标不存在")
			return
		}
	}
	rec, err := a.bk.Start(r.Context(), backup.Spec{ServerID: d.ServerID, Kind: d.Type,
		Source: store.BackupSource{InstanceID: d.ID, Database: req.Database}, StorageID: req.StorageID}, nil)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}
