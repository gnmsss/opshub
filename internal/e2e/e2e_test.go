// Package e2e runs a real opshub-server stack and agent in-process and
// exercises the full path: registration, connect, reverse tunnel, and the
// AgentControlService calls the web UI relies on.
package e2e

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/agent"
	"opshub/internal/server"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
)

type env struct {
	store  *store.Store
	hub    *hub.Hub
	url    string
	cancel context.CancelFunc
}

func startServer(t *testing.T) *env {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	h := hub.New(st, log)
	g := grpc.NewServer()
	agentv1.RegisterAgentServiceServer(g, h)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: server.Handler(g, http.NotFoundHandler()), Protocols: server.Protocols()}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); st.Close() })
	return &env{store: st, hub: h, url: "http://" + ln.Addr().String()}
}

// connectAgent registers a new agent and runs it until the test ends.
// Returns the server id and a control client once the tunnel is up.
func connectAgent(t *testing.T, e *env) (string, agentv1.AgentControlServiceClient) {
	t.Helper()
	ctx := context.Background()
	u, err := e.store.CreateUser(ctx, "admin-"+t.Name(), "x")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := e.store.CreateEnrollToken(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := agent.Register(ctx, e.url, token)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	// Tokens are single-use.
	if _, err := agent.Register(ctx, e.url, token); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("reusing token: want Unauthenticated, got %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = agent.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))).Run(runCtx)
	}()
	t.Cleanup(func() { cancel(); <-done })

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := e.hub.Control(cfg.AgentID); err == nil {
			if !e.hub.Status(cfg.AgentID).Online {
				t.Fatal("control available but server not online")
			}
			return cfg.AgentID, c
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("agent tunnel did not come up")
	return "", nil
}

func TestFiles(t *testing.T) {
	e := startServer(t)
	_, c := connectAgent(t, e)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := t.TempDir()

	// MakeDir
	if _, err := c.MakeDir(ctx, &agentv1.MakeDirRequest{Path: filepath.Join(dir, "sub")}); err != nil {
		t.Fatal(err)
	}

	// WriteFile (multi-chunk, larger than one tunnel frame)
	content := bytes.Repeat([]byte("opshub-"), 100_000) // ~700 KB
	target := filepath.Join(dir, "a.txt")
	ws, err := c.WriteFile(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Header{Header: &agentv1.WriteFileHeader{Path: target, Mode: 0o600}}}); err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(content); off += 50_000 {
		end := min(off+50_000, len(content))
		if err := ws.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Data{Data: content[off:end]}}); err != nil {
			t.Fatal(err)
		}
	}
	wr, err := ws.CloseAndRecv()
	if err != nil {
		t.Fatal(err)
	}
	if wr.GetInfo().GetSize() != int64(len(content)) || wr.GetInfo().GetMode() != 0o600 {
		t.Fatalf("unexpected info after write: %+v", wr.GetInfo())
	}

	// Writing again without overwrite must fail.
	ws, _ = c.WriteFile(ctx)
	_ = ws.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Header{Header: &agentv1.WriteFileHeader{Path: target}}})
	if _, err := ws.CloseAndRecv(); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("want AlreadyExists, got %v", err)
	}

	// ReadFile round-trips the content.
	rs, err := c.ReadFile(ctx, &agentv1.ReadFileRequest{Path: target})
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	for {
		m, err := rs.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got.Write(m.GetData())
	}
	if !bytes.Equal(got.Bytes(), content) {
		t.Fatalf("read %d bytes, want %d", got.Len(), len(content))
	}

	// max_size is enforced.
	rs, _ = c.ReadFile(ctx, &agentv1.ReadFileRequest{Path: target, MaxSize: 10})
	if _, err := rs.Recv(); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("want FailedPrecondition for oversize read, got %v", err)
	}

	// ListDir: directories first.
	ls, err := c.ListDir(ctx, &agentv1.ListDirRequest{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(ls.GetEntries()) != 2 || ls.GetEntries()[0].GetName() != "sub" || !ls.GetEntries()[0].GetIsDir() {
		t.Fatalf("unexpected listing: %+v", ls.GetEntries())
	}

	// Rename, Chmod, Remove
	moved := filepath.Join(dir, "sub", "b.txt")
	if _, err := c.Rename(ctx, &agentv1.RenameRequest{From: target, To: moved}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Chmod(ctx, &agentv1.ChmodRequest{Path: moved, Mode: 0o640}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(moved); fi.Mode().Perm() != 0o640 {
		t.Fatalf("chmod: got %v", fi.Mode().Perm())
	}
	if _, err := c.Remove(ctx, &agentv1.RemoveRequest{Paths: []string{filepath.Join(dir, "sub")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "sub")); !os.IsNotExist(err) {
		t.Fatal("sub should be removed")
	}

	// Safety rails.
	if _, err := c.Remove(ctx, &agentv1.RemoveRequest{Paths: []string{"/"}}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("removing / must be refused, got %v", err)
	}
	if _, err := c.ListDir(ctx, &agentv1.ListDirRequest{Path: "relative/path"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("relative path must be refused, got %v", err)
	}
	if _, err := c.ListDir(ctx, &agentv1.ListDirRequest{Path: filepath.Join(dir, "nope")}); status.Code(err) != codes.NotFound {
		t.Fatalf("want NotFound, got %v", err)
	}
}

func TestTerminal(t *testing.T) {
	e := startServer(t)
	_, c := connectAgent(t, e)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ts, err := c.Terminal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	send := func(r *agentv1.TerminalRequest) {
		if err := ts.Send(r); err != nil {
			t.Fatal(err)
		}
	}
	send(&agentv1.TerminalRequest{Payload: &agentv1.TerminalRequest_Start{Start: &agentv1.TerminalStart{Cols: 100, Rows: 30}}})
	send(&agentv1.TerminalRequest{Payload: &agentv1.TerminalRequest_Input{Input: []byte("stty size; echo marker-$((40+2)); exit 7\n")}})

	var out strings.Builder
	for {
		m, err := ts.Recv()
		if err != nil {
			t.Fatalf("recv: %v (output so far: %q)", err, out.String())
		}
		if code, ok := m.GetPayload().(*agentv1.TerminalResponse_ExitCode); ok {
			if code.ExitCode != 7 {
				t.Fatalf("exit code %d, want 7", code.ExitCode)
			}
			break
		}
		out.Write(m.GetOutput())
	}
	if !strings.Contains(out.String(), "marker-42") {
		t.Fatalf("output missing marker: %q", out.String())
	}
	if !strings.Contains(out.String(), "30 100") {
		t.Fatalf("terminal size not applied: %q", out.String())
	}
}

func TestOfflineAfterDelete(t *testing.T) {
	e := startServer(t)
	id, _ := connectAgent(t, e)
	if err := e.store.DeleteServer(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	e.hub.Disconnect(id)
	if _, err := e.hub.Control(id); !errors.Is(err, hub.ErrOffline) {
		t.Fatalf("want ErrOffline after delete, got %v", err)
	}
	time.Sleep(300 * time.Millisecond) // agent retries; must stay rejected
	if e.hub.Status(id).Online {
		t.Fatal("deleted server came back online")
	}
}
