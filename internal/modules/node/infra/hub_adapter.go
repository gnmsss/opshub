// Package infra implements Node bounded context infrastructure adapters
// wrapping hub.Hub and store.Store.
package infra

import (
	"bytes"
	"context"
	"errors"
	"io"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/modules/node/domain"
	"opshub/internal/server/hub"
)

const writeFileChunkBytes = 64 << 10

// HubRouter implements domain.AgentRouter over *hub.Hub.
type HubRouter struct {
	hub *hub.Hub
}

// NewHubRouter wraps h in a domain.AgentRouter.
func NewHubRouter(h *hub.Hub) *HubRouter {
	return &HubRouter{hub: h}
}

func (r *HubRouter) DialControl(ctx context.Context, hostID string) (agentv1.AgentControlServiceClient, error) {
	if r == nil || r.hub == nil {
		return nil, hub.ErrOffline
	}
	if !domain.ValidServerID(hostID) {
		return nil, domain.ErrInvalidInput
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return r.hub.Control(hostID)
}

func (r *HubRouter) DialVerifiedControl(ctx context.Context, hostID string) (agentv1.AgentControlServiceClient, context.Context, error) {
	if r == nil || r.hub == nil {
		return nil, nil, hub.ErrOffline
	}
	if !domain.ValidServerID(hostID) {
		return nil, nil, domain.ErrInvalidInput
	}
	return r.hub.VerifiedDirectControl(ctx, hostID)
}

func (r *HubRouter) HostStatus(hostID string) hub.Status {
	if r == nil || r.hub == nil {
		return hub.Status{}
	}
	return r.hub.Status(hostID)
}

func (r *HubRouter) Disconnect(hostID string) {
	if r == nil || r.hub == nil {
		return
	}
	r.hub.Disconnect(hostID)
}

// HubExecutor implements domain.NodeExecutor over domain.AgentRouter.
type HubExecutor struct {
	router domain.AgentRouter
}

// NewHubExecutor builds a NodeExecutor backed by router.
func NewHubExecutor(router domain.AgentRouter) *HubExecutor {
	return &HubExecutor{router: router}
}

func toFileMeta(f *agentv1.FileInfo) *domain.FileMeta {
	if f == nil {
		return nil
	}
	return &domain.FileMeta{
		Name:       f.GetName(),
		Path:       f.GetPath(),
		Size:       f.GetSize(),
		Mode:       f.GetMode(),
		ModeString: f.GetModeString(),
		ModTime:    f.GetModTime(),
		IsDir:      f.GetIsDir(),
		IsSymlink:  f.GetIsSymlink(),
		LinkTarget: f.GetLinkTarget(),
		Owner:      f.GetOwner(),
		Group:      f.GetGroup(),
	}
}

func (e *HubExecutor) Exec(ctx context.Context, hostID string, req domain.ExecRequest) (*domain.ExecResult, error) {
	ctrl, err := e.router.DialControl(ctx, hostID)
	if err != nil {
		return nil, err
	}
	argv := make([]string, 0, 1+len(req.Args))
	if req.Command != "" {
		argv = append(argv, req.Command)
	}
	argv = append(argv, req.Args...)
	envPairs := make([]string, 0, len(req.Env))
	for k, v := range req.Env {
		envPairs = append(envPairs, k+"="+v)
	}
	stream, err := ctrl.Exec(ctx, &agentv1.ExecRequest{
		Argv: argv,
		Dir:  req.WorkDir,
		Env:  envPairs,
	})
	if err != nil {
		return nil, err
	}
	res := &domain.ExecResult{}
	var stdout, stderr bytes.Buffer
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch p := msg.GetPayload().(type) {
		case *agentv1.ExecResponse_Stdout:
			stdout.Write(p.Stdout)
		case *agentv1.ExecResponse_Stderr:
			stderr.Write(p.Stderr)
		case *agentv1.ExecResponse_ExitCode:
			res.ExitCode = p.ExitCode
		}
	}
	res.Stdout = stdout.Bytes()
	res.Stderr = stderr.Bytes()
	return res, nil
}

func (e *HubExecutor) ReadFile(ctx context.Context, hostID, path string, maxSize int64) ([]byte, *domain.FileMeta, error) {
	ctrl, err := e.router.DialControl(ctx, hostID)
	if err != nil {
		return nil, nil, err
	}
	stream, err := ctrl.ReadFile(ctx, &agentv1.ReadFileRequest{Path: path, MaxSize: maxSize})
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	var meta *domain.FileMeta
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		if info := msg.GetInfo(); info != nil {
			meta = toFileMeta(info)
		}
		if data := msg.GetData(); len(data) > 0 {
			buf.Write(data)
		}
	}
	return buf.Bytes(), meta, nil
}

func (e *HubExecutor) WriteFile(ctx context.Context, hostID, path string, data []byte, mode uint32, overwrite bool) (*domain.FileMeta, error) {
	ctrl, err := e.router.DialControl(ctx, hostID)
	if err != nil {
		return nil, err
	}
	stream, err := ctrl.WriteFile(ctx)
	if err != nil {
		return nil, err
	}
	if err := stream.Send(&agentv1.WriteFileRequest{
		Payload: &agentv1.WriteFileRequest_Header{
			Header: &agentv1.WriteFileHeader{Path: path, Mode: mode, Overwrite: overwrite},
		},
	}); err != nil {
		return nil, err
	}
	for off := 0; off < len(data); off += writeFileChunkBytes {
		end := min(off+writeFileChunkBytes, len(data))
		if err := stream.Send(&agentv1.WriteFileRequest{
			Payload: &agentv1.WriteFileRequest_Data{Data: data[off:end]},
		}); err != nil {
			return nil, err
		}
	}
	resp, err := stream.CloseAndRecv()
	if err != nil {
		return nil, err
	}
	return toFileMeta(resp.GetInfo()), nil
}

func (e *HubExecutor) ListDir(ctx context.Context, hostID, path string) ([]domain.FileMeta, error) {
	ctrl, err := e.router.DialControl(ctx, hostID)
	if err != nil {
		return nil, err
	}
	resp, err := ctrl.ListDir(ctx, &agentv1.ListDirRequest{Path: path})
	if err != nil {
		return nil, err
	}
	out := make([]domain.FileMeta, 0, len(resp.GetEntries()))
	for _, entry := range resp.GetEntries() {
		if m := toFileMeta(entry); m != nil {
			out = append(out, *m)
		}
	}
	return out, nil
}

func (e *HubExecutor) MakeDir(ctx context.Context, hostID, path string) error {
	ctrl, err := e.router.DialControl(ctx, hostID)
	if err != nil {
		return err
	}
	_, err = ctrl.MakeDir(ctx, &agentv1.MakeDirRequest{Path: path})
	return err
}

func (e *HubExecutor) Rename(ctx context.Context, hostID, from, to string) error {
	ctrl, err := e.router.DialControl(ctx, hostID)
	if err != nil {
		return err
	}
	_, err = ctrl.Rename(ctx, &agentv1.RenameRequest{From: from, To: to})
	return err
}

func (e *HubExecutor) Remove(ctx context.Context, hostID string, paths []string) error {
	ctrl, err := e.router.DialControl(ctx, hostID)
	if err != nil {
		return err
	}
	_, err = ctrl.Remove(ctx, &agentv1.RemoveRequest{Paths: paths})
	return err
}

func (e *HubExecutor) Chmod(ctx context.Context, hostID, path string, mode uint32) error {
	ctrl, err := e.router.DialControl(ctx, hostID)
	if err != nil {
		return err
	}
	_, err = ctrl.Chmod(ctx, &agentv1.ChmodRequest{Path: path, Mode: mode})
	return err
}
