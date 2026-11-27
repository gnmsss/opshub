package infra

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/modules/node/domain"
	"opshub/internal/server/hub"
	"opshub/internal/server/sshconfig"
	"opshub/internal/server/store"
)

// ServerModeLookup resolves whether a server is managed in "agent" or "ssh" mode.
type ServerModeLookup interface {
	GetServer(ctx context.Context, id string) (*store.Server, error)
}

// DispatchingNodeExecutor transparently routes domain.NodeExecutor calls to
// SSHNodeExecutor for servers with mode == "ssh", and to HubExecutor otherwise.
type DispatchingNodeExecutor struct {
	lookup ServerModeLookup
	hub    domain.NodeExecutor
	ssh    *SSHNodeExecutor
}

// NewDispatchingNodeExecutor creates a mode-aware NodeExecutor.
func NewDispatchingNodeExecutor(lookup ServerModeLookup, hubExec domain.NodeExecutor, sshExec *SSHNodeExecutor) *DispatchingNodeExecutor {
	return &DispatchingNodeExecutor{lookup: lookup, hub: hubExec, ssh: sshExec}
}

func (d *DispatchingNodeExecutor) isSSH(ctx context.Context, hostID string) bool {
	if d == nil || d.lookup == nil || d.ssh == nil {
		return false
	}
	srv, err := d.lookup.GetServer(ctx, hostID)
	return err == nil && srv != nil && srv.Mode == "ssh"
}

func (d *DispatchingNodeExecutor) Exec(ctx context.Context, hostID string, req domain.ExecRequest) (*domain.ExecResult, error) {
	if d.isSSH(ctx, hostID) {
		return d.ssh.Exec(ctx, hostID, req)
	}
	return d.hub.Exec(ctx, hostID, req)
}

func (d *DispatchingNodeExecutor) ReadFile(ctx context.Context, hostID, path string, maxSize int64) ([]byte, *domain.FileMeta, error) {
	if d.isSSH(ctx, hostID) {
		return d.ssh.ReadFile(ctx, hostID, path, maxSize)
	}
	return d.hub.ReadFile(ctx, hostID, path, maxSize)
}

func (d *DispatchingNodeExecutor) WriteFile(ctx context.Context, hostID, path string, data []byte, mode uint32, overwrite bool) (*domain.FileMeta, error) {
	if d.isSSH(ctx, hostID) {
		return d.ssh.WriteFile(ctx, hostID, path, data, mode, overwrite)
	}
	return d.hub.WriteFile(ctx, hostID, path, data, mode, overwrite)
}

func (d *DispatchingNodeExecutor) ListDir(ctx context.Context, hostID, path string) ([]domain.FileMeta, error) {
	if d.isSSH(ctx, hostID) {
		return d.ssh.ListDir(ctx, hostID, path)
	}
	return d.hub.ListDir(ctx, hostID, path)
}

func (d *DispatchingNodeExecutor) MakeDir(ctx context.Context, hostID, path string) error {
	if d.isSSH(ctx, hostID) {
		return d.ssh.MakeDir(ctx, hostID, path)
	}
	return d.hub.MakeDir(ctx, hostID, path)
}

func (d *DispatchingNodeExecutor) Rename(ctx context.Context, hostID, from, to string) error {
	if d.isSSH(ctx, hostID) {
		return d.ssh.Rename(ctx, hostID, from, to)
	}
	return d.hub.Rename(ctx, hostID, from, to)
}

func (d *DispatchingNodeExecutor) Remove(ctx context.Context, hostID string, paths []string) error {
	if d.isSSH(ctx, hostID) {
		return d.ssh.Remove(ctx, hostID, paths)
	}
	return d.hub.Remove(ctx, hostID, paths)
}

func (d *DispatchingNodeExecutor) Chmod(ctx context.Context, hostID, path string, mode uint32) error {
	if d.isSSH(ctx, hostID) {
		return d.ssh.Chmod(ctx, hostID, path, mode)
	}
	return d.hub.Chmod(ctx, hostID, path, mode)
}

// ModeAwareAgentRouter wraps a base domain.AgentRouter and transparently serves
// AgentControlServiceClient calls via SSHNodeExecutor for servers with mode == "ssh".
type ModeAwareAgentRouter struct {
	base   domain.AgentRouter
	lookup ServerModeLookup
	ssh    *SSHNodeExecutor
}

// NewModeAwareAgentRouter wraps base so mode == "ssh" hosts seamlessly support
// terminal, files, exec, packages, SSH hardening, and fail2ban through AgentRouter.
func NewModeAwareAgentRouter(base domain.AgentRouter, lookup ServerModeLookup, sshExec *SSHNodeExecutor) *ModeAwareAgentRouter {
	return &ModeAwareAgentRouter{base: base, lookup: lookup, ssh: sshExec}
}

func (r *ModeAwareAgentRouter) isSSH(ctx context.Context, hostID string) bool {
	if r == nil || r.lookup == nil || r.ssh == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	srv, err := r.lookup.GetServer(ctx, hostID)
	return err == nil && srv != nil && srv.Mode == "ssh"
}

func (r *ModeAwareAgentRouter) DialControl(ctx context.Context, hostID string) (agentv1.AgentControlServiceClient, error) {
	if r.isSSH(ctx, hostID) {
		return &SSHControlClient{hostID: hostID, exec: r.ssh}, nil
	}
	if r.base == nil {
		return nil, hub.ErrOffline
	}
	return r.base.DialControl(ctx, hostID)
}

func (r *ModeAwareAgentRouter) DialVerifiedControl(ctx context.Context, hostID string) (agentv1.AgentControlServiceClient, context.Context, error) {
	if r.isSSH(ctx, hostID) {
		return &SSHControlClient{hostID: hostID, exec: r.ssh}, ctx, nil
	}
	if r.base == nil {
		return nil, nil, hub.ErrOffline
	}
	return r.base.DialVerifiedControl(ctx, hostID)
}

func (r *ModeAwareAgentRouter) HostStatus(hostID string) hub.Status {
	if r.isSSH(context.Background(), hostID) {
		return r.ssh.LastStatus(hostID)
	}
	if r.base == nil {
		return hub.Status{}
	}
	return r.base.HostStatus(hostID)
}

func (r *ModeAwareAgentRouter) Disconnect(hostID string) {
	if r.base != nil {
		r.base.Disconnect(hostID)
	}
}

// SSHControlClient adapts SSHNodeExecutor to agentv1.AgentControlServiceClient so
// existing terminal, file manager, and HostOps paths work transparently on mode=="ssh" hosts.
type SSHControlClient struct {
	hostID string
	exec   *SSHNodeExecutor
}

func sshErrToGRPC(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrProtectedSSHPath):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, domain.ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, domain.ErrConflict):
		return status.Error(codes.AlreadyExists, err.Error())
	case errors.Is(err, domain.ErrInvalidInput):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, sshconfig.ErrHostKey):
		return status.Error(codes.PermissionDenied, err.Error())
	default:
		return status.Error(codes.Unavailable, err.Error())
	}
}

func fromFileMeta(m *domain.FileMeta) *agentv1.FileInfo {
	if m == nil {
		return nil
	}
	return &agentv1.FileInfo{
		Name:       m.Name,
		Path:       m.Path,
		Size:       m.Size,
		Mode:       m.Mode,
		ModeString: m.ModeString,
		ModTime:    m.ModTime,
		IsDir:      m.IsDir,
		IsSymlink:  m.IsSymlink,
		LinkTarget: m.LinkTarget,
		Owner:      m.Owner,
		Group:      m.Group,
	}
}

func (c *SSHControlClient) ListDir(ctx context.Context, in *agentv1.ListDirRequest, _ ...grpc.CallOption) (*agentv1.ListDirResponse, error) {
	entries, err := c.exec.ListDir(ctx, c.hostID, in.GetPath())
	if err != nil {
		return nil, sshErrToGRPC(err)
	}
	out := make([]*agentv1.FileInfo, 0, len(entries))
	for i := range entries {
		out = append(out, fromFileMeta(&entries[i]))
	}
	p := in.GetPath()
	if p == "" {
		p = "/"
	}
	return &agentv1.ListDirResponse{Path: p, Entries: out}, nil
}

func (c *SSHControlClient) MakeDir(ctx context.Context, in *agentv1.MakeDirRequest, _ ...grpc.CallOption) (*agentv1.MakeDirResponse, error) {
	if err := c.exec.MakeDir(ctx, c.hostID, in.GetPath()); err != nil {
		return nil, sshErrToGRPC(err)
	}
	return &agentv1.MakeDirResponse{}, nil
}

func (c *SSHControlClient) Rename(ctx context.Context, in *agentv1.RenameRequest, _ ...grpc.CallOption) (*agentv1.RenameResponse, error) {
	if err := c.exec.Rename(ctx, c.hostID, in.GetFrom(), in.GetTo()); err != nil {
		return nil, sshErrToGRPC(err)
	}
	return &agentv1.RenameResponse{}, nil
}

func (c *SSHControlClient) Remove(ctx context.Context, in *agentv1.RemoveRequest, _ ...grpc.CallOption) (*agentv1.RemoveResponse, error) {
	if err := c.exec.Remove(ctx, c.hostID, in.GetPaths()); err != nil {
		return nil, sshErrToGRPC(err)
	}
	return &agentv1.RemoveResponse{}, nil
}

func (c *SSHControlClient) Chmod(ctx context.Context, in *agentv1.ChmodRequest, _ ...grpc.CallOption) (*agentv1.ChmodResponse, error) {
	if err := c.exec.Chmod(ctx, c.hostID, in.GetPath(), in.GetMode()); err != nil {
		return nil, sshErrToGRPC(err)
	}
	return &agentv1.ChmodResponse{}, nil
}

func (c *SSHControlClient) DiscoverNginxSites(context.Context, *agentv1.DiscoverNginxSitesRequest, ...grpc.CallOption) (*agentv1.DiscoverNginxSitesResponse, error) {
	return nil, status.Error(codes.Unimplemented, "Nginx inventory requires an Agent")
}

func (c *SSHControlClient) Docker(_ context.Context, _ *agentv1.DockerRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.DockerResponse], error) {
	return nil, status.Error(codes.Unimplemented, "docker API proxy requires opshub-agent mode")
}

// ---- Stream adapters for ReadFile, WriteFile, Exec, Terminal ----

type noopClientStream struct {
	ctx context.Context
}

func (n noopClientStream) Header() (metadata.MD, error) { return nil, nil }
func (n noopClientStream) Trailer() metadata.MD         { return nil }
func (n noopClientStream) CloseSend() error             { return nil }
func (n noopClientStream) Context() context.Context     { return n.ctx }
func (n noopClientStream) SendMsg(any) error            { return nil }
func (n noopClientStream) RecvMsg(any) error            { return io.EOF }

type sliceServerStream[Res any] struct {
	noopClientStream
	msgs []*Res
	idx  int
}

func (s *sliceServerStream[Res]) Recv() (*Res, error) {
	if s.idx >= len(s.msgs) {
		return nil, io.EOF
	}
	m := s.msgs[s.idx]
	s.idx++
	return m, nil
}

func (c *SSHControlClient) ReadFile(ctx context.Context, in *agentv1.ReadFileRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ReadFileResponse], error) {
	data, meta, err := c.exec.ReadFile(ctx, c.hostID, in.GetPath(), in.GetMaxSize())
	if err != nil {
		return nil, sshErrToGRPC(err)
	}
	return &sliceServerStream[agentv1.ReadFileResponse]{
		noopClientStream: noopClientStream{ctx: ctx},
		msgs: []*agentv1.ReadFileResponse{
			{Info: fromFileMeta(meta), Data: data},
		},
	}, nil
}

type sshWriteFileStream struct {
	noopClientStream
	client *SSHControlClient
	header *agentv1.WriteFileHeader
	buf    bytes.Buffer
}

func (s *sshWriteFileStream) Send(req *agentv1.WriteFileRequest) error {
	if h := req.GetHeader(); h != nil {
		s.header = h
	}
	if d := req.GetData(); len(d) > 0 {
		_, _ = s.buf.Write(d)
	}
	return nil
}

func (s *sshWriteFileStream) CloseAndRecv() (*agentv1.WriteFileResponse, error) {
	if s.header == nil {
		return nil, status.Error(codes.InvalidArgument, "missing write file header")
	}
	meta, err := s.client.exec.WriteFile(s.ctx, s.client.hostID, s.header.GetPath(), s.buf.Bytes(), s.header.GetMode(), s.header.GetOverwrite())
	if err != nil {
		return nil, sshErrToGRPC(err)
	}
	return &agentv1.WriteFileResponse{Info: fromFileMeta(meta)}, nil
}

func (c *SSHControlClient) WriteFile(ctx context.Context, _ ...grpc.CallOption) (grpc.ClientStreamingClient[agentv1.WriteFileRequest, agentv1.WriteFileResponse], error) {
	return &sshWriteFileStream{
		noopClientStream: noopClientStream{ctx: ctx},
		client:           c,
	}, nil
}

func (c *SSHControlClient) Exec(ctx context.Context, in *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	argv := in.GetArgv()
	if len(argv) == 0 {
		return nil, status.Error(codes.InvalidArgument, "argv required")
	}
	envMap := make(map[string]string, len(in.GetEnv()))
	for _, kv := range in.GetEnv() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	res, err := c.exec.ExecWithStdin(ctx, c.hostID, domain.ExecRequest{
		Command: argv[0],
		Args:    argv[1:],
		WorkDir: in.GetDir(),
		Env:     envMap,
	}, in.GetStdin())
	if err != nil {
		return nil, sshErrToGRPC(err)
	}
	msgs := make([]*agentv1.ExecResponse, 0, 3)
	if len(res.Stdout) > 0 {
		msgs = append(msgs, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stdout{Stdout: res.Stdout}})
	}
	if len(res.Stderr) > 0 {
		msgs = append(msgs, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stderr{Stderr: res.Stderr}})
	}
	msgs = append(msgs, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: res.ExitCode}})
	return &sliceServerStream[agentv1.ExecResponse]{
		noopClientStream: noopClientStream{ctx: ctx},
		msgs:             msgs,
	}, nil
}

type sshTerminalStream struct {
	noopClientStream
	client *SSHControlClient
	mu     sync.Mutex
	pty    *SSHPTYSession
	outCh  chan *agentv1.TerminalResponse
	done   chan struct{}
	once   sync.Once
}

func (s *sshTerminalStream) Send(req *agentv1.TerminalRequest) error {
	switch p := req.GetPayload().(type) {
	case *agentv1.TerminalRequest_Start:
		pty, err := s.client.exec.OpenPTY(s.ctx, s.client.hostID, int(p.Start.GetCols()), int(p.Start.GetRows()))
		if err != nil {
			return sshErrToGRPC(err)
		}
		s.mu.Lock()
		s.pty = pty
		s.mu.Unlock()
		go func() {
			defer s.finish()
			buf := make([]byte, 4096)
			for {
				n, rerr := pty.Read(buf)
				if n > 0 {
					chunk := append([]byte(nil), buf[:n]...)
					select {
					case s.outCh <- &agentv1.TerminalResponse{Payload: &agentv1.TerminalResponse_Output{Output: chunk}}:
					case <-s.ctx.Done():
						return
					}
				}
				if rerr != nil {
					select {
					case s.outCh <- &agentv1.TerminalResponse{Payload: &agentv1.TerminalResponse_ExitCode{ExitCode: 0}}:
					case <-s.ctx.Done():
					}
					return
				}
			}
		}()
		return nil
	case *agentv1.TerminalRequest_Input:
		s.mu.Lock()
		pty := s.pty
		s.mu.Unlock()
		if pty == nil {
			return status.Error(codes.FailedPrecondition, "terminal not started")
		}
		_, err := pty.Write(p.Input)
		return err
	case *agentv1.TerminalRequest_Resize:
		s.mu.Lock()
		pty := s.pty
		s.mu.Unlock()
		if pty != nil {
			_ = pty.Resize(int(p.Resize.GetCols()), int(p.Resize.GetRows()))
		}
		return nil
	default:
		return nil
	}
}

func (s *sshTerminalStream) Recv() (*agentv1.TerminalResponse, error) {
	select {
	case msg, ok := <-s.outCh:
		if !ok {
			return nil, io.EOF
		}
		return msg, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func (s *sshTerminalStream) CloseSend() error {
	s.mu.Lock()
	pty := s.pty
	s.mu.Unlock()
	if pty != nil {
		_ = pty.Close()
	}
	return nil
}

func (s *sshTerminalStream) finish() {
	s.once.Do(func() {
		close(s.outCh)
		close(s.done)
	})
}

func (c *SSHControlClient) Terminal(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[agentv1.TerminalRequest, agentv1.TerminalResponse], error) {
	return &sshTerminalStream{
		noopClientStream: noopClientStream{ctx: ctx},
		client:           c,
		outCh:            make(chan *agentv1.TerminalResponse, 64),
		done:             make(chan struct{}),
	}, nil
}
