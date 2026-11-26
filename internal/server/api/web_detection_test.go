package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"golang.org/x/crypto/ssh"
	"net/http"
	"net/http/httptest"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
	"strings"
	"testing"
	"time"
)

func TestWebDetectionUnavailableControl(t *testing.T) {
	a, u := auditFixture(t)
	a.hub = hub.New(a.store, a.log)
	ctx := t.Context()
	token, e := a.store.CreateSession(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	enroll, _, e := a.store.CreateEnrollToken(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	agent, _, e := a.store.RegisterServer(ctx, enroll, store.HostInfo{})
	if e != nil {
		t.Fatal(e)
	}
	pub, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	key, e := ssh.NewPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	row, e := a.store.CreateSSHServer(ctx, u.ID, token, store.SSHConnection{ServerID: store.RandomToken(8), Name: "synthetic", Host: "192.0.2.10", Port: 22, Username: "synthetic", AuthType: "password", HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), EncryptedCredential: "synthetic-unused"})
	if e != nil {
		t.Fatal(e)
	}
	// a.web is nil: any accidental Detect dispatch would panic rather than pass.
	h := a.Handler()
	for _, c := range []struct{ id, want string }{{agent.ID, "not_ready"}, {row.ServerID, "ssh_pending"}, {"missing", "not_ready"}} {
		r := httptest.NewRequest("GET", "/api/servers/"+c.id+"/web/env", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		var got struct {
			Control string        `json:"control_status"`
			Detect  web.Detection `json:"detect"`
		}
		if json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Control != c.want || got.Detect.NativeStatus != "not_checked" || got.Detect.ConfigStatus != "not_checked" || got.Detect.DockerStatus != "not_checked" || got.Detect.NativeNginx || got.Detect.Docker || got.Detect.ConfDIncluded {
			t.Fatal("unexpected pending evidence", w.Body.String())
		}
		if _, e := a.store.GetWebEnv(ctx, c.id); e != store.ErrNotFound {
			t.Fatal("read saved env", e)
		}
	}
}
