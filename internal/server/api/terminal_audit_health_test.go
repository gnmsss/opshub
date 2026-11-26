package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

type failingStartAuditSink struct{}

func (failingStartAuditSink) StartAuditEntry(context.Context, *store.User, string, string) (int64, error) {
	return 0, errors.New("injected audit start failure")
}

func (failingStartAuditSink) CompleteAuditEntry(context.Context, int64, int, string) error {
	return nil
}

func TestTerminalAuditStartFailureRecordsStartFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "term_audit.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	box, err := secret.Open(dir)
	if err != nil {
		t.Fatalf("secret.Open: %v", err)
	}
	u, err := st.CreateUser(ctx, "admin", "hash")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	tok, err := st.CreateSession(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, err := st.PlatformDB().ExecContext(ctx,
		`INSERT INTO servers (id, name, secret_hash, host_json, created_at, org_id) VALUES (?, ?, ?, '{}', ?, 'default')`,
		"srv-audit-1", "srv-audit-1", "hash", time.Now().Unix(),
	); err != nil {
		t.Fatalf("insert server: %v", err)
	}

	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()
	fStream := newFakeTerminalStream(streamCtx)
	a := New(Config{
		AgentRouter: fakeAgentRouter{ctrl: fakeControlClient{stream: fStream}},
	}, st, nil, nil, nil, box, slog.New(slog.NewTextHandler(io.Discard, nil)))
	a.audit = failingStartAuditSink{}

	srv := httptest.NewServer(a.Handler())
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/servers/srv-audit-1/terminal?cols=80&rows=24"
	hdr := http.Header{}
	hdr.Set("Cookie", sessionCookie+"="+tok)
	hdr.Set("Origin", srv.URL)
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: hdr})
	if err != nil {
		t.Fatalf("websocket.Dial: %v", err)
	}
	_ = conn.Close(websocket.StatusNormalClosure, "done")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := a.auditHealth.snapshot()
		if snap.StartFailures > 0 || snap.FinishFailures > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	snap := a.auditHealth.snapshot()
	if !snap.Degraded {
		t.Fatal("expected audit health to be marked degraded")
	}
	if snap.StartFailures != 1 {
		t.Fatalf("StartFailures = %d, want 1 (FinishFailures = %d)", snap.StartFailures, snap.FinishFailures)
	}
	if snap.FinishFailures != 0 {
		t.Fatalf("FinishFailures = %d, want 0", snap.FinishFailures)
	}
}
