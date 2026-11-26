package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/hub"
	"opshub/internal/server/store"
)

func TestManagementAudit(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "opshub.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := New(Config{}, st, hub.New(st, log), nil, nil, nil, log).Handler()
	user, err := st.CreateUser(t.Context(), "operator", "hash")
	if err != nil {
		t.Fatal(err)
	}
	session, err := st.CreateSession(t.Context(), user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string, authenticated bool, expected int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if authenticated {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != expected {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, res.Code, expected, res.Body)
		}
		return res
	}

	request(http.MethodGet, "/api/audit-logs", "", false, http.StatusUnauthorized)
	request(http.MethodGet, "/api/auth/me", "", true, http.StatusOK)
	request(http.MethodPost, "/api/enroll-tokens", "", false, http.StatusUnauthorized)
	issued := request(http.MethodPost, "/api/enroll-tokens?token=private-query", "", true, http.StatusOK)
	var enrollment struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(issued.Body.Bytes(), &enrollment); err != nil || enrollment.Token == "" {
		t.Fatalf("enrollment token missing: %v", err)
	}
	request(http.MethodPatch, "/api/servers/missing", `{"name":"private-body"}`, true, http.StatusNotFound)
	stream := request(http.MethodPost, "/api/docker/images/pull", `{"image":"example:latest","server_ids":["offline"]}`, true, http.StatusOK)
	if !stream.Flushed || !strings.Contains(stream.Body.String(), `"type":"end"`) {
		t.Fatal("auditing interrupted the NDJSON response")
	}

	response := request(http.MethodGet, "/api/audit-logs", "", true, http.StatusOK)
	if body := response.Body.String(); strings.Contains(body, "private-") || strings.Contains(body, session) || strings.Contains(body, enrollment.Token) {
		t.Fatal("audit returned request or response secrets")
	}
	var page auditPage
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 3 || page.NextBefore != 0 {
		t.Fatalf("unexpected audit entries: %+v", page)
	}
	entry := page.Entries[1]
	if entry.ActorID != user.ID || entry.Username != user.Username || entry.CreatedAt == 0 ||
		entry.Action != "PATCH /api/servers/{id}" || entry.Target != "missing" || entry.HTTPStatus != http.StatusNotFound {
		t.Fatalf("unexpected mutation audit record: %+v", entry)
	}
	if page.Entries[0].HTTPStatus != http.StatusOK || page.Entries[2].HTTPStatus != http.StatusOK {
		t.Fatalf("successful request status was not recorded: %+v", page.Entries)
	}

	// Audit history must survive a store restart and paginate without repeats.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	st = reopened
	handler = New(Config{}, st, hub.New(st, log), nil, nil, nil, log).Handler()
	for i := 0; i < auditPageSize-2; i++ {
		if _, err := st.StartAuditEntry(t.Context(), user, "POST /api/enroll-tokens", ""); err != nil {
			t.Fatal(err)
		}
	}
	response = request(http.MethodGet, "/api/audit-logs", "", true, http.StatusOK)
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != auditPageSize || page.NextBefore != entry.ID || page.Entries[auditPageSize-1].ID != entry.ID {
		t.Fatalf("unexpected first audit page size=%d, cursor=%d", len(page.Entries), page.NextBefore)
	}
	var older auditPage
	response = request(http.MethodGet, "/api/audit-logs?before="+strconv.FormatInt(page.NextBefore, 10), "", true, http.StatusOK)
	if err := json.Unmarshal(response.Body.Bytes(), &older); err != nil {
		t.Fatal(err)
	}
	if len(older.Entries) != 1 || older.Entries[0].Action != "POST /api/enroll-tokens" || older.Entries[0].HTTPStatus != http.StatusOK || older.NextBefore != 0 {
		t.Fatalf("unexpected older audit page: %+v", older)
	}
}
