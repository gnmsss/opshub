package api

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"sync"
	"time"

	"opshub/internal/server/secret"
	"opshub/internal/server/sshconfig"
	"opshub/internal/server/store"
)

// SSHLoopbackCheckPolicy is deployment-owned and allows one exact saved
// connection revision. The zero value disables the preview.
type SSHLoopbackCheckPolicy struct {
	UserID, Revision int64
	ServerID, Pin    string
	Port             int
}

var sshCheckID = regexp.MustCompile(`^[0-9a-f]{16}$`)

func (p SSHLoopbackCheckPolicy) Enabled() bool {
	return p.UserID > 0 && p.Revision > 0 && p.Revision <= 9007199254740991 &&
		sshCheckID.MatchString(p.ServerID) && p.Port >= 1024 &&
		(sshconfig.LoopbackTarget{Port: p.Port, User: "fixture", HostKeySHA256: p.Pin}).Valid()
}

func (p SSHLoopbackCheckPolicy) matches(c *store.SSHConnection) bool {
	if c == nil || c.ServerID != p.ServerID || c.Revision != p.Revision || c.Host != "127.0.0.1" ||
		c.Port != p.Port || c.AuthType != "private_key" || c.EncryptedCredential == "" {
		return false
	}
	v, e := sshconfig.ValidateTarget(c.Host, c.Port, c.Username, c.AuthType, c.HostPublicKey)
	return e == nil && v.HostPublicKey == c.HostPublicKey && v.Fingerprint == p.Pin
}

type sshLoopbackState struct {
	mu     sync.Mutex
	active bool
	next   time.Time
}

func (s *sshLoopbackState) acquire(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active || now.Before(s.next) {
		return false
	}
	s.active = true
	s.next = now.Add(30 * time.Second)
	return true
}

func (s *sshLoopbackState) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active = false
}

// ValidSSHLoopbackCheckOrigin allows an exact HTTPS origin, not an app path
// or URL credentials, to be explicitly named by a local-only deployment.
func ValidSSHLoopbackCheckOrigin(publicURL string) bool {
	origin := notificationTestOrigin(publicURL)
	return origin != "" && publicURL == origin
}

func (a *API) sshCheckHTTPS(r *http.Request) bool {
	origin := notificationTestOrigin(a.cfg.PublicURL)
	return r.TLS != nil && ValidSSHLoopbackCheckOrigin(a.cfg.PublicURL) && notificationTestOrigin("https://"+r.Host) == origin
}

func (a *API) sshCheckAvailable(r *http.Request, c *store.SSHConnection) bool {
	p := a.cfg.SSHLoopbackCheck
	return p.Enabled() && a.box != nil && userFrom(r.Context()).ID == p.UserID && a.sshCheckHTTPS(r) && p.matches(c)
}

func sshCheckAcknowledged(w http.ResponseWriter, r *http.Request, version int64) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
	if first, e := d.Token(); e != nil || first != json.Delim('{') {
		return false
	}
	var ack string
	var revision int64
	seen := 0
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return false
		}
		switch key {
		case "ack":
			if seen&1 != 0 || d.Decode(&ack) != nil {
				return false
			}
			seen |= 1
		case "expected_revision":
			if seen&2 != 0 || d.Decode(&revision) != nil {
				return false
			}
			seen |= 2
		default:
			return false
		}
	}
	last, e := d.Token()
	return e == nil && last == json.Delim('}') && d.Decode(new(any)) == io.EOF &&
		seen == 3 && ack == "check-loopback-ssh-auth-v1" && revision == version
}

func (a *API) verifySSHLoopback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p := a.cfg.SSHLoopbackCheck
	if !p.Enabled() || a.box == nil || userFrom(r.Context()).ID != p.UserID || r.PathValue("id") != p.ServerID {
		writeErr(w, 404, "该配置未获 SSH 回环验证授权")
		return
	}
	origin := r.Header.Values("Origin")
	if !a.sshCheckHTTPS(r) || len(origin) != 1 || origin[0] != notificationTestOrigin(a.cfg.PublicURL) || auditEntryID(r.Context()) <= 0 {
		writeErr(w, 403, "回环验证需要同源 HTTPS 和操作审计")
		return
	}
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(time.Now().Add(2*time.Second)) != nil {
		writeErr(w, 503, "无法限制回环验证请求读入时间，未发起连接")
		return
	}
	if !sshCheckAcknowledged(w, r, p.Revision) {
		// The parser may have rejected before EOF. Do not clear the bound
		// while net/http can still drain an unread HTTP/1 request body.
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
		writeErr(w, 400, "请确认已授权的回环配置版本")
		return
	}
	if controller.SetReadDeadline(time.Time{}) != nil {
		writeErr(w, 503, "无法结束回环验证请求读入，未发起连接")
		return
	}
	ctx := r.Context()
	cookie, e := r.Cookie(sessionCookie)
	if e != nil {
		writeErr(w, 401, "会话已失效")
		return
	}
	load := func() (*store.SSHConnection, error) {
		return a.store.ReadSSHLoopbackCheck(ctx, p.UserID, cookie.Value, p.ServerID, p.Revision, auditEntryID(ctx))
	}
	refuseStale := func() { writeErr(w, 409, "会话或配置无法重新核对；没有可用验证结论") }
	saved, e := load()
	if e != nil || !p.matches(saved) {
		refuseStale()
		return
	}
	if !a.sshLoopback.acquire(time.Now()) {
		writeErr(w, 429, "回环验证正在进行或处于冷却期，不会自动重试")
		return
	}
	defer a.sshLoopback.release()
	raw, e := a.box.DecryptBound(secret.Binding{Purpose: sshCredentialPurpose, ServerID: saved.ServerID, Revision: saved.Revision}, saved.EncryptedCredential)
	if e != nil {
		refuseStale()
		return
	}
	defer clear(raw)
	current := func() bool {
		fresh, e := load()
		return e == nil && p.matches(fresh) && *fresh == *saved
	}
	if !current() {
		refuseStale()
		return
	}
	status := sshconfig.CheckLoopback(ctx, sshconfig.LoopbackTarget{Port: saved.Port, User: saved.Username, HostKeySHA256: p.Pin}, raw)
	if !current() {
		refuseStale()
		return
	}
	writeJSON(w, 200, map[string]any{"status": status, "server_id": saved.ServerID, "revision": saved.Revision})
}
