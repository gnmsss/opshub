package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

func TestNativeSetupStatusReadOnlyTargetIsolation(t *testing.T) {
	a, session, first := nativeAttemptAPIFixture(t)
	ctx := t.Context()
	u, err := a.store.UserBySession(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	enroll, _, err := a.store.CreateEnrollToken(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := a.store.RegisterServer(ctx, enroll, store.HostInfo{})
	if err != nil {
		t.Fatal(err)
	}
	var rows []*store.NativeSetupAttempt
	var secrets []string
	for i, id := range []string{first, second.ID} {
		e := &store.WebEnv{ServerID: id, Mode: "native", BaseDir: "/opt/synthetic-not-public", HTTPPort: 80 + i, HTTPSPort: 443 + i}
		pa, err := a.store.StartAuditEntry(ctx, u, "POST /api/servers/{id}/web/native-setup/prepare", id)
		if err != nil {
			t.Fatal(err)
		}
		row, token, err := a.store.PrepareNativeSetup(ctx, u.ID, session, pa, id, web.NativeSetupConfigHash(e), e.HTTPPort, e.HTTPSPort, e.BaseDir)
		if err != nil {
			t.Fatal(err)
		}
		if err = a.store.FinishAuditEntry(ctx, pa, 200); err != nil {
			t.Fatal(err)
		}
		ea, err := a.store.StartAuditEntry(ctx, u, "POST /api/servers/{id}/web/env", id)
		if err != nil {
			t.Fatal(err)
		}
		row, err = a.store.ClaimNativeSetup(ctx, u.ID, session, ea, id, row.ConfigSHA256, row.ID, token)
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			if err = a.store.MarkNativeSetupDispatch(ctx, row.ID, u.ID, session, ea); err != nil {
				t.Fatal(err)
			}
		}
		row, err = a.store.GetLatestNativeSetup(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
		secrets = append(secrets, token, row.TokenHash, row.SessionHash, e.BaseDir)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	sshRow, err := a.store.CreateSSHServer(ctx, u.ID, session, store.SSHConnection{ServerID: store.RandomToken(8), Name: "synthetic", Host: "192.0.2.10", Port: 22, Username: "synthetic", AuthType: "password", HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), EncryptedCredential: "synthetic-unused"})
	if err != nil {
		t.Fatal(err)
	}
	auditBefore, err := a.store.ListAuditEntries(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	// A Hub or Web access would panic. This GET must be database-only, even for active rows.
	a.hub = nil
	a.web = nil
	for i, row := range rows {
		w := nativeAttemptRequest(a, session, "GET", "/api/servers/"+row.ServerID+"/web/native-setup", "")
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(w.Code, w.Header())
		}
		var got struct {
			ServerID   string                  `json:"server_id"`
			CanPrepare bool                    `json:"can_prepare"`
			Reason     string                  `json:"reason"`
			Latest     *nativeSetupAttemptView `json:"latest"`
		}
		if err = json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.ServerID != row.ServerID || got.CanPrepare || got.Reason != "active" || !reflect.DeepEqual(got.Latest, nativeAttemptView(row)) {
			t.Fatal("wrong target or evidence", got)
		}
		if strings.Contains(w.Body.String(), rows[1-i].ID) {
			t.Fatal("other target leaked")
		}
		for _, secret := range append(secrets, session, "token_hash", "session_hash", "base_dir", "execute_audit_id", "prepare_audit_id") {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatal("unsafe field/value projection")
			}
		}
		var top map[string]json.RawMessage
		if err = json.Unmarshal(w.Body.Bytes(), &top); err != nil || len(top) != 4 {
			t.Fatal("unexpected fields")
		}
		after, err := a.store.GetLatestNativeSetup(ctx, row.ServerID)
		if err != nil || !reflect.DeepEqual(row, after) {
			t.Fatal("GET changed persisted state", err)
		}
	}
	for _, id := range []string{"missing", sshRow.ServerID} {
		w := nativeAttemptRequest(a, session, "GET", "/api/servers/"+id+"/web/native-setup", "")
		var got struct {
			ServerID   string                  `json:"server_id"`
			CanPrepare bool                    `json:"can_prepare"`
			Reason     string                  `json:"reason"`
			Latest     *nativeSetupAttemptView `json:"latest"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.ServerID != id || got.CanPrepare || got.Reason != "unsupported" || got.Latest != nil {
			t.Fatal("unsupported target admitted")
		}
	}
	auditAfter, err := a.store.ListAuditEntries(ctx, 0, 100)
	if err != nil || !reflect.DeepEqual(auditBefore, auditAfter) {
		t.Fatal("GET changed audit history")
	}
	if err = a.store.DeleteSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	w := nativeAttemptRequest(a, session, "GET", "/api/servers/"+first+"/web/native-setup", "")
	if w.Code != 401 {
		t.Fatal("revoked session admitted", w.Code)
	}
	for _, row := range rows {
		after, err := a.store.GetLatestNativeSetup(ctx, row.ServerID)
		if err != nil || !reflect.DeepEqual(row, after) {
			t.Fatal("revoked GET changed state", err)
		}
	}
}
