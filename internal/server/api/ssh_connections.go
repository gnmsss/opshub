package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	entitlementhttp "opshub/internal/modules/entitlement/http"
	"opshub/internal/server/secret"
	"opshub/internal/server/sshconfig"
	"opshub/internal/server/store"
)

const sshCredentialPurpose = "opshub.ssh-connection.v1"

type sshConnectionView struct {
	*store.SSHConnection
	Mode                   string `json:"mode"`
	HostKeyFingerprint     string `json:"host_key_fingerprint"`
	CredentialConfigured   bool   `json:"credential_configured"`
	LoopbackCheckAvailable bool   `json:"loopback_check_available,omitempty"`
}

func sshView(c *store.SSHConnection) (sshConnectionView, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.HostPublicKey))
	if err != nil {
		return sshConnectionView{}, errors.New("invalid stored SSH key")
	}
	return sshConnectionView{c, "ssh", ssh.FingerprintSHA256(key), c.EncryptedCredential != "", false}, nil
}

type sshFields struct {
	Name          string `json:"name"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	AuthType      string `json:"auth_type"`
	HostPublicKey string `json:"host_public_key"`
}
type sshCreateRequest struct {
	sshFields
	Credential string `json:"credential"`
	Ack        string `json:"ack"`
}
type sshUpdateRequest struct {
	sshFields
	ExpectedRevision    int64   `json:"expected_revision"`
	CredentialAction    string  `json:"credential_action"`
	Credential          *string `json:"credential,omitempty"`
	HostKeyConfirmation string  `json:"host_key_confirmation,omitempty"`
	Ack                 string  `json:"ack"`
}

func sshReadJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.URL.RawQuery != "" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeErr(w, 400, "无效的 SSH 配置请求")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		writeErr(w, 400, "无效的 SSH 配置请求")
		return false
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		writeErr(w, 400, "仅允许一个配置对象")
		return false
	}
	return true
}
func sshName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) == 0 || len(s) > 64 || !utf8.ValidString(s) {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return s, true
}
func (a *API) sshError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, 404, "SSH 配置不存在")
	case errors.Is(err, store.ErrSSHConflict):
		writeErr(w, 409, "SSH 配置已变化，请重新读取确认")
	case errors.Is(err, store.ErrSSHForbidden):
		writeErr(w, 401, "会话已失效")
	case errors.Is(err, store.ErrInvalidSSHConnection):
		writeErr(w, 400, "无效的 SSH 配置")
	default:
		writeErr(w, 500, "SSH 配置不可用")
	}
}
func (a *API) sshReadAllowed(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery != "" {
		writeErr(w, 400, "不支持查询参数")
		return false
	}
	c, e := r.Cookie(sessionCookie)
	if e != nil {
		writeErr(w, 401, "会话已失效")
		return false
	}
	u, e := a.store.UserBySession(r.Context(), c.Value)
	if e != nil || u.ID != userFrom(r.Context()).ID {
		writeErr(w, 401, "会话已失效")
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	return true
}
func (a *API) listSSHServers(w http.ResponseWriter, r *http.Request) {
	if !a.sshReadAllowed(w, r) {
		return
	}
	actorOrg := normOrgID(a.actorFromRequest(r).OrgID)
	rows, e := a.store.ListSSHConnections(r.Context())
	if e != nil {
		a.sshError(w, e)
		return
	}
	out := make([]sshConnectionView, 0, len(rows))
	for i := range rows {
		if normOrgID(rows[i].OrgID) != actorOrg {
			continue
		}
		v, e := sshView(&rows[i])
		if e != nil {
			a.sshError(w, e)
			return
		}
		v.LoopbackCheckAvailable = a.sshCheckAvailable(r, &rows[i])
		out = append(out, v)
	}
	writeJSON(w, 200, map[string]any{"servers": out})
}
func (a *API) getSSHServer(w http.ResponseWriter, r *http.Request) {
	if !a.sshReadAllowed(w, r) {
		return
	}
	c, e := a.store.GetSSHConnection(r.Context(), r.PathValue("id"))
	if e != nil {
		a.sshError(w, e)
		return
	}
	if normOrgID(c.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
		writeErr(w, http.StatusNotFound, "SSH 主机不存在")
		return
	}
	v, e := sshView(c)
	if e != nil {
		a.sshError(w, e)
		return
	}
	v.LoopbackCheckAvailable = a.sshCheckAvailable(r, c)
	writeJSON(w, 200, map[string]any{"connection": v})
}
// normalizeSSHHostPublicKey parses an OpenSSH host public key (accepting standard
// `.pub` lines with optional trailing comment such as `ssh-ed25519 AAAA... root@host`)
// and returns the canonical `<type> <base64>` representation for strict pinning.
func normalizeSSHHostPublicKey(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > 1024 || strings.ContainsAny(trimmed, "\r\n\t\x00") {
		return "", sshconfig.ErrInvalid
	}
	k, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil || len(opts) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return "", sshconfig.ErrInvalid
	}
	if k.Type() != ssh.KeyAlgoED25519 {
		return "", sshconfig.ErrInvalid
	}
	if _, isCert := k.(*ssh.Certificate); isCert {
		return "", sshconfig.ErrInvalid
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), nil
}

func (a *API) createSSHServer(w http.ResponseWriter, r *http.Request) {
	var q sshCreateRequest
	if !sshReadJSON(w, r, &q) {
		return
	}
	name, ok := sshName(q.Name)
	if !ok || q.Ack != "save-ssh-connection-v1" {
		writeErr(w, 400, "请确认准确的 SSH 连接配置和已信任主机公钥")
		return
	}
	normKey, e := normalizeSSHHostPublicKey(q.HostPublicKey)
	if e != nil {
		writeErr(w, 400, "SSH 地址、身份、凭据或主机公钥无效")
		return
	}
	v, e := sshconfig.Validate(q.Host, q.Port, q.Username, q.AuthType, normKey, q.Credential)
	if e != nil {
		writeErr(w, 400, "SSH 地址、身份、凭据或主机公钥无效")
		return
	}
	if a.box == nil {
		writeErr(w, 503, "凭据加密不可用")
		return
	}
	id := store.RandomToken(8)
	plain := []byte(q.Credential)
	defer clear(plain)
	enc, e := a.box.EncryptBound(secret.Binding{Purpose: sshCredentialPurpose, ServerID: id, Revision: 1}, plain)
	if e != nil {
		a.sshError(w, e)
		return
	}
	c, _ := r.Cookie(sessionCookie)
	var prepareGuard func(context.Context) (func(used int) error, error)
	if svc, _ := a.ensureEntitlement(); svc != nil {
		prepareGuard = func(pctx context.Context) (func(used int) error, error) {
			return svc.PrepareAdmission(pctx, entitlementdomain.ResourceManagedHosts, 1)
		}
	}
	row, e := a.store.CreateSSHServerWithGuard(r.Context(), userFrom(r.Context()).ID, c.Value, store.SSHConnection{ServerID: id, OrgID: normOrgID(a.actorFromRequest(r).OrgID), Name: name, Host: v.Host, Port: v.Port, Username: v.User, AuthType: v.AuthType, HostPublicKey: v.HostPublicKey, EncryptedCredential: enc}, prepareGuard)
	if e != nil {
		if entitlementhttp.WriteQuotaError(w, r, e) {
			return
		}
		a.sshError(w, e)
		return
	}
	a.sshSaved(w, row)
}
func (a *API) sshSaved(w http.ResponseWriter, c *store.SSHConnection) {
	v, e := sshView(c)
	if e != nil {
		a.sshError(w, e)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"ok": true, "connection": v})
}
func (a *API) updateSSHServer(w http.ResponseWriter, r *http.Request) {
	var q sshUpdateRequest
	if !sshReadJSON(w, r, &q) {
		return
	}
	name, ok := sshName(q.Name)
	if !ok || q.ExpectedRevision < 1 || q.ExpectedRevision >= 9007199254740991 || q.Ack != "update-ssh-connection-v1" {
		writeErr(w, 400, "请确认 SSH 配置变更")
		return
	}
	old, e := a.store.GetSSHConnection(r.Context(), r.PathValue("id"))
	if e != nil {
		a.sshError(w, e)
		return
	}
	if normOrgID(old.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
		writeErr(w, http.StatusNotFound, "SSH 主机不存在")
		return
	}
	if old.Revision != q.ExpectedRevision {
		a.sshError(w, store.ErrSSHConflict)
		return
	}
	normKey, e := normalizeSSHHostPublicKey(q.HostPublicKey)
	if e != nil {
		writeErr(w, 400, "SSH 地址、身份、凭据或主机公钥无效")
		return
	}
	v, e := sshconfig.ValidateTarget(q.Host, q.Port, q.Username, q.AuthType, normKey)
	if e != nil {
		writeErr(w, 400, "SSH 地址、身份、凭据或主机公钥无效")
		return
	}
	// A pin belongs to the exact endpoint the operator confirmed, not to
	// every new address or port where they choose to reuse the same key.
	if (v.Host != old.Host || v.Port != old.Port || v.HostPublicKey != old.HostPublicKey) && q.HostKeyConfirmation != v.Fingerprint {
		writeErr(w, 400, "目标地址、端口或主机公钥变化，必须通过独立渠道重新确认指纹")
		return
	}
	if a.box == nil {
		writeErr(w, 503, "凭据加密不可用")
		return
	}
	var plain []byte
	switch q.CredentialAction {
	case "keep":
		if q.Credential != nil || v.Host != old.Host || v.Port != old.Port || v.User != old.Username || v.AuthType != old.AuthType {
			writeErr(w, 400, "连接身份变化必须重新提供凭据")
			return
		}
		plain, e = a.box.DecryptBound(secret.Binding{Purpose: sshCredentialPurpose, ServerID: old.ServerID, Revision: old.Revision}, old.EncryptedCredential)
		if e != nil {
			a.sshError(w, e)
			return
		}
	case "replace":
		if q.Credential == nil {
			writeErr(w, 400, "必须提供替换凭据")
			return
		}
		plain = []byte(*q.Credential)
	default:
		writeErr(w, 400, "必须选择保留或替换凭据")
		return
	}
	defer clear(plain)
	if sshconfig.ValidateCredential(v.AuthType, string(plain)) != nil {
		writeErr(w, 400, "SSH 地址、身份、凭据或主机公钥无效")
		return
	}
	enc, e := a.box.EncryptBound(secret.Binding{Purpose: sshCredentialPurpose, ServerID: old.ServerID, Revision: old.Revision + 1}, plain)
	if e != nil {
		a.sshError(w, e)
		return
	}
	c, _ := r.Cookie(sessionCookie)
	row, e := a.store.UpdateSSHServer(r.Context(), userFrom(r.Context()).ID, c.Value, q.ExpectedRevision, store.SSHConnection{ServerID: old.ServerID, Name: name, Host: v.Host, Port: v.Port, Username: v.User, AuthType: v.AuthType, HostPublicKey: v.HostPublicKey, EncryptedCredential: enc})
	if e != nil {
		a.sshError(w, e)
		return
	}
	a.sshSaved(w, row)
}
func (a *API) deleteSSHServer(w http.ResponseWriter, r *http.Request) {
	var q struct {
		ExpectedRevision int64  `json:"expected_revision"`
		Ack              string `json:"ack"`
	}
	if !sshReadJSON(w, r, &q) {
		return
	}
	if q.ExpectedRevision < 1 || q.Ack != "delete-ssh-connection-v1" {
		writeErr(w, 400, "请确认删除 SSH 配置")
		return
	}
	old, e := a.store.GetSSHConnection(r.Context(), r.PathValue("id"))
	if e != nil || normOrgID(old.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
		writeErr(w, http.StatusNotFound, "SSH 主机不存在")
		return
	}
	c, _ := r.Cookie(sessionCookie)
	if e := a.store.DeleteSSHServer(r.Context(), r.PathValue("id"), q.ExpectedRevision, userFrom(r.Context()).ID, c.Value); e != nil {
		a.sshError(w, e)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
