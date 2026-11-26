package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"golang.org/x/crypto/ssh"
	"net/http"
	"net/http/httptest"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
	"strings"
	"testing"
	"time"
)

func TestSSHConfigurationLifecycle(t *testing.T) {
	a, u := auditFixture(t)
	a.box, _ = secret.New(bytes.Repeat([]byte{7}, 32))
	token, e := a.store.CreateSession(t.Context(), u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	h := a.Handler()
	request := func(method, path string, body any, want int) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d want%d %s", method, path, w.Code, want, w.Body)
		}
		return w
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(pub)
	pin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	q := map[string]any{"name": "配置一", "host": "example.test", "port": 22, "username": "app", "auth_type": "password", "host_public_key": pin, "credential": "synthetic-secret", "ack": "save-ssh-connection-v1"}
	a.audit = faultAudit{auditSink: a.store, startFail: true}
	request("POST", "/api/ssh-servers", q, 503)
	rows, e := a.store.ListSSHConnections(t.Context())
	if e != nil || len(rows) != 0 {
		t.Fatal("audit failure changed config")
	}
	a.audit = a.store
	w := request("POST", "/api/ssh-servers", q, 200)
	if strings.Contains(w.Body.String(), "synthetic-secret") || strings.Contains(w.Body.String(), "encrypted_credential") {
		t.Fatal("credential leaked")
	}
	var saved struct {
		Connection sshConnectionView `json:"connection"`
	}
	if e = json.Unmarshal(w.Body.Bytes(), &saved); e != nil {
		t.Fatal(e)
	}
	id := saved.Connection.ServerID
	if saved.Connection.Revision != 1 || saved.Connection.Mode != "ssh" || !saved.Connection.CredentialConfigured {
		t.Fatal("bad saved metadata")
	}
	old, e := a.store.GetSSHConnection(t.Context(), id)
	if e != nil {
		t.Fatal(e)
	}
	request("DELETE", "/api/servers/"+id, nil, 404) // Old generic deletion must not bypass SSH CAS.
	request("GET", "/api/ssh-servers/"+id, nil, 200)
	request("GET", "/api/ssh-servers", nil, 200)
	delete(q, "credential")
	q["expected_revision"] = 1
	q["credential_action"] = "keep"
	q["ack"] = "update-ssh-connection-v1"
	q["name"] = "配置二"
	q["host"] = "EXAMPLE.TEST"
	request("PUT", "/api/ssh-servers/"+id, q, 200)
	updated, e := a.store.GetSSHConnection(t.Context(), id)
	if e != nil {
		t.Fatal(e)
	}
	if updated.Revision != 2 || old.EncryptedCredential == updated.EncryptedCredential {
		t.Fatal("keep was not resealed")
	}
	if _, e = a.box.DecryptBound(secret.Binding{Purpose: sshCredentialPurpose, ServerID: id, Revision: 1}, updated.EncryptedCredential); e == nil {
		t.Fatal("old revision decrypted new value")
	}
	plain, e := a.box.DecryptBound(secret.Binding{Purpose: sshCredentialPurpose, ServerID: id, Revision: 2}, updated.EncryptedCredential)
	if e != nil || string(plain) != "synthetic-secret" {
		t.Fatal("new seal mismatch")
	}
	clear(plain)
	request("PUT", "/api/ssh-servers/"+id, q, 409)
	q["expected_revision"] = 2
	q["host"] = "other.test"
	request("PUT", "/api/ssh-servers/"+id, q, 400)
	q["host"] = "example.test"
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	key2, _ := ssh.NewPublicKey(pub2)
	q["host_public_key"] = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key2)))
	request("PUT", "/api/ssh-servers/"+id, q, 400)
	q["host_key_confirmation"] = ssh.FingerprintSHA256(key2)
	request("PUT", "/api/ssh-servers/"+id, q, 200)
	request("DELETE", "/api/ssh-servers/"+id, map[string]any{"expected_revision": 2, "ack": "delete-ssh-connection-v1"}, 409)
	request("DELETE", "/api/ssh-servers/"+id, map[string]any{"expected_revision": 3, "ack": "delete-ssh-connection-v1"}, 200)
	request("GET", "/api/ssh-servers/"+id, nil, 404)
	// Revoked sessions cannot use even the read-only configuration entry point.
	if e = a.store.DeleteSession(t.Context(), token); e != nil {
		t.Fatal(e)
	}
	request("GET", "/api/ssh-servers", nil, http.StatusUnauthorized)
}

func TestSSHEndpointChangeRequiresIndependentPinConfirmation(t *testing.T) {
	a, u := auditFixture(t)
	a.box, _ = secret.New(bytes.Repeat([]byte{9}, 32))
	token, err := a.store.CreateSession(t.Context(), u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h := a.Handler()
	request := func(method, path string, body map[string]any, want int) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || strings.Contains(w.Body.String(), "synthetic-endorsement-secret") {
			t.Fatalf("unexpected %s status %d; want %d and no credential leak", method, w.Code, want)
		}
		return w
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	independent := ssh.FingerprintSHA256(key)
	q := map[string]any{
		"name": "initial", "host": "example.invalid", "port": 22, "username": "fixture", "auth_type": "password",
		"host_public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		"credential":      "synthetic-endorsement-secret", "ack": "save-ssh-connection-v1",
	}
	var result struct {
		Connection sshConnectionView `json:"connection"`
	}
	if err = json.Unmarshal(request("POST", "/api/ssh-servers", q, 200).Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	id := result.Connection.ServerID
	path := "/api/ssh-servers/" + id
	q["ack"] = "update-ssh-connection-v1"
	q["credential_action"] = "replace"
	snapshot := func() store.SSHConnection {
		t.Helper()
		row, err := a.store.GetSSHConnection(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return *row
	}
	denyUntouched := func(status int) {
		t.Helper()
		before := snapshot()
		request("PUT", path, q, status)
		if after := snapshot(); before != after {
			t.Fatal("denied change mutated target, revision, or sealed credential")
		}
	}
	for _, which := range []struct {
		label string
		host  string
		port  int
	}{
		{"address", "other.invalid", 22},
		{"port", "other.invalid", 2222},
		{"IPv6", "2001:0DB8:0:0:0:0:0:1", 2222},
	} {
		t.Run(which.label, func(t *testing.T) {
			before := snapshot()
			q["expected_revision"] = before.Revision
			q["host"], q["port"] = which.host, which.port
			delete(q, "host_key_confirmation")
			denyUntouched(http.StatusBadRequest)
			q["host_key_confirmation"] = "SHA256:" + strings.Repeat("A", 43)
			denyUntouched(http.StatusBadRequest)
			q["host_key_confirmation"] = independent
			q["credential_action"] = "keep"
			denyUntouched(http.StatusBadRequest)
			q["credential_action"] = "replace"
			request("PUT", path, q, 200)
			after := snapshot()
			if after.Revision != before.Revision+1 || after.Port != which.port || after.HostPublicKey != before.HostPublicKey || after.EncryptedCredential == before.EncryptedCredential {
				t.Fatal("confirmed edit did not produce an exact new revision")
			}
			denyUntouched(http.StatusConflict) // Confirmation cannot replace CAS.
		})
	}
	// Different IPv6 spellings for the same literal are metadata-only edits,
	// just like writing a saved DNS name with different casing.
	before := snapshot()
	q["expected_revision"], q["name"], q["credential_action"] = before.Revision, "renamed", "keep"
	q["host"] = "2001:DB8::1"
	delete(q, "credential")
	delete(q, "host_key_confirmation")
	request("PUT", path, q, 200)
	after := snapshot()
	if after.Host != "2001:db8::1" || after.Port != before.Port || after.HostPublicKey != before.HostPublicKey || after.Name != "renamed" {
		t.Fatal("equivalent IPv6 spelling did not preserve endpoint")
	}
	// Even if the credential service is unavailable, a missing endpoint
	// fingerprint is rejected by the earlier public-data check.
	q["expected_revision"], q["host"], q["credential_action"] = after.Revision, "third.invalid", "replace"
	q["credential"] = "synthetic-endorsement-secret"
	realBox := a.box
	a.box = nil
	denyUntouched(http.StatusBadRequest)
	a.box = realBox
	if err = a.store.DeleteSession(t.Context(), token); err != nil {
		t.Fatal(err)
	}
	q["expected_revision"], q["name"] = after.Revision, "denied"
	denyUntouched(http.StatusUnauthorized)
}

func TestSSHServerAcceptsOpenSSHPublicKeyComment(t *testing.T) {
	a, u := auditFixture(t)
	a.box, _ = secret.New(bytes.Repeat([]byte{5}, 32))
	token, err := a.store.CreateSession(t.Context(), u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	canonicalPin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	body, _ := json.Marshal(map[string]any{
		"name":            "example-comment",
		"host":            "192.168.1.42",
		"port":            22,
		"username":        "root",
		"auth_type":       "password",
		"host_public_key": canonicalPin + " root@example-host",
		"credential":      "synthetic-secret",
		"ack":             "save-ssh-connection-v1",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/ssh-servers", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/ssh-servers with trailing comment expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var saved struct {
		Connection sshConnectionView `json:"connection"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Connection.HostPublicKey != canonicalPin {
		t.Fatalf("expected canonicalized host_public_key %q, got %q", canonicalPin, saved.Connection.HostPublicKey)
	}
}
