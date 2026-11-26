package node_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/agent"
	nodeapp "opshub/internal/modules/node/app"
	nodedomain "opshub/internal/modules/node/domain"
	nodeinfra "opshub/internal/modules/node/infra"
	"opshub/internal/server"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
)

func TestNodeExecutorAndAgentRouter(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(filepath.Join(t.TempDir(), "node.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	h := hub.New(st, log)
	g := grpc.NewServer()
	agentv1.RegisterAgentServiceServer(g, h)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: server.Handler(g, http.NotFoundHandler()), Protocols: server.Protocols()}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); g.Stop() })

	u, err := st.CreateUser(ctx, "admin", "hash")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateEnrollToken(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := agent.Register(ctx, "http://"+ln.Addr().String(), tok)
	if err != nil {
		t.Fatalf("agent.Register: %v", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = agent.New(cfg, log).Run(runCtx)
	}()
	t.Cleanup(func() { cancel(); <-done })

	router := nodeinfra.NewHubRouter(h)
	exec := nodeinfra.NewHubExecutor(router)

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := router.DialControl(ctx, cfg.AgentID); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !router.HostStatus(cfg.AgentID).Online {
		t.Fatalf("expected host online through AgentRouter")
	}

	// Invalid server ID rejected by AgentRouter.
	if _, err := router.DialControl(ctx, "bad id!"); !errors.Is(err, nodedomain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid server ID, got %v", err)
	}

	// Exec
	res, err := exec.Exec(ctx, cfg.AgentID, nodedomain.ExecRequest{Command: "echo", Args: []string{"wave1b-ok"}})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "wave1b-ok") {
		t.Fatalf("unexpected exec result: %+v", res)
	}

	// MakeDir / WriteFile / ReadFile / ListDir / Rename / Chmod / Remove
	workDir := filepath.Join(t.TempDir(), "exec-files")
	if err := exec.MakeDir(ctx, cfg.AgentID, workDir); err != nil {
		t.Fatalf("MakeDir: %v", err)
	}
	fileA := filepath.Join(workDir, "hello.txt")
	payload := []byte("opshub-node-executor-content")
	meta, err := exec.WriteFile(ctx, cfg.AgentID, fileA, payload, 0o600, true)
	if err != nil || meta.Size != int64(len(payload)) {
		t.Fatalf("WriteFile: meta=%+v err=%v", meta, err)
	}
	gotData, gotMeta, err := exec.ReadFile(ctx, cfg.AgentID, fileA, 1024)
	if err != nil || !bytes.Equal(gotData, payload) || gotMeta.Name != "hello.txt" {
		t.Fatalf("ReadFile: data=%q meta=%+v err=%v", gotData, gotMeta, err)
	}
	entries, err := exec.ListDir(ctx, cfg.AgentID, workDir)
	if err != nil || len(entries) != 1 || entries[0].Name != "hello.txt" {
		t.Fatalf("ListDir: entries=%+v err=%v", entries, err)
	}
	fileB := filepath.Join(workDir, "renamed.txt")
	if err := exec.Rename(ctx, cfg.AgentID, fileA, fileB); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if err := exec.Chmod(ctx, cfg.AgentID, fileB, 0o640); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if err := exec.Remove(ctx, cfg.AgentID, []string{fileB}); err != nil {
		t.Fatalf("Remove: %v", err)
	}
}

func TestNodeServiceGroupDeletionUnassignsHosts(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "groups.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	u, _ := st.CreateUser(ctx, "admin", "hash")
	tok, _, _ := st.CreateEnrollToken(ctx, u.ID, time.Hour)
	srv, _, err := st.RegisterServer(ctx, tok, store.HostInfo{Hostname: "prod-web-1"})
	if err != nil {
		t.Fatal(err)
	}

	adapter := nodeinfra.NewStoreAdapter(st, nil)
	svc := nodeapp.NewService(adapter, adapter, nil)

	grp, err := svc.CreateGroup(ctx, nodedomain.GroupCreateInput{Name: "Production", Description: "Prod hosts", SortOrder: 1})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if _, err := svc.CreateGroup(ctx, nodedomain.GroupCreateInput{Name: "Production"}); !errors.Is(err, nodedomain.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate group name, got %v", err)
	}

	tags := []string{"web", "us-east", "web"}
	note := "primary node"
	if err := svc.UpdateServer(ctx, srv.ID, nodedomain.ServerPatch{
		GroupID: &grp.ID,
		Tags:    &tags,
		Note:    &note,
	}); err != nil {
		t.Fatalf("UpdateServer: %v", err)
	}

	if err := svc.DeleteGroup(ctx, grp.ID); err != nil {
		t.Fatalf("DeleteGroup: %v", err)
	}
	reloaded, err := st.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatalf("host must not be deleted when group is deleted: %v", err)
	}
	if reloaded.GroupID != "" {
		t.Fatalf("expected host group_id cleared after group delete, got %q", reloaded.GroupID)
	}
}
