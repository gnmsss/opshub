// Package remote has small helpers for file and command operations on a
// managed server through its agent.
package remote

import (
	"bytes"
	"context"
	"io"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/docker"
)

// ReadFile returns a file's content; ok=false if it doesn't exist.
func ReadFile(ctx context.Context, c agentv1.AgentControlServiceClient, p string) (data []byte, ok bool, err error) {
	s, err := c.ReadFile(ctx, &agentv1.ReadFileRequest{Path: p, MaxSize: 16 << 20})
	if err != nil {
		return nil, false, err
	}
	var buf bytes.Buffer
	for {
		m, err := s.Recv()
		if err == io.EOF {
			return buf.Bytes(), true, nil
		}
		if status.Code(err) == codes.NotFound {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		buf.Write(m.GetData())
	}
}

// WriteFile writes (overwriting) a file atomically. mode applies to new files.
func WriteFile(ctx context.Context, c agentv1.AgentControlServiceClient, p string, data []byte, mode uint32) error {
	return writeFile(ctx, c, p, data, mode, true)
}

// WriteNewFile creates a file without replacing a concurrent writer's path.
func WriteNewFile(ctx context.Context, c agentv1.AgentControlServiceClient, p string, data []byte, mode uint32) error {
	return writeFile(ctx, c, p, data, mode, false)
}

func writeFile(ctx context.Context, c agentv1.AgentControlServiceClient, p string, data []byte, mode uint32, overwrite bool) error {
	s, err := c.WriteFile(ctx)
	if err != nil {
		return err
	}
	if err := s.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Header{
		Header: &agentv1.WriteFileHeader{Path: p, Mode: mode, Overwrite: overwrite},
	}}); err != nil {
		return err
	}
	if len(data) > 0 {
		if err := s.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Data{Data: data}}); err != nil {
			return err
		}
	}
	_, err = s.CloseAndRecv()
	return err
}

// Exists reports whether a path exists.
func Exists(ctx context.Context, c agentv1.AgentControlServiceClient, p string) (bool, error) {
	_, err := c.ListDir(ctx, &agentv1.ListDirRequest{Path: p})
	switch status.Code(err) {
	case codes.OK:
		return true, nil
	case codes.NotFound:
		return false, nil
	}
	// ListDir on a regular file fails with another code; fall back to a read.
	_, ok, rerr := ReadFile(ctx, c, p)
	return ok, rerr
}

// Remove deletes paths (recursively). Missing paths are not an error.
func Remove(ctx context.Context, c agentv1.AgentControlServiceClient, paths ...string) error {
	_, err := c.Remove(ctx, &agentv1.RemoveRequest{Paths: paths})
	return err
}

// Output runs argv and returns its combined output, also on failure.
func Output(ctx context.Context, c agentv1.AgentControlServiceClient, argv []string, timeout time.Duration) (string, error) {
	var out strings.Builder
	err := docker.Run(ctx, c, "/", argv, timeout, func(b []byte) { out.Write(b) })
	return strings.TrimSpace(out.String()), err
}

// MkdirAll creates directories (mkdir -p).
func MkdirAll(ctx context.Context, c agentv1.AgentControlServiceClient, dirs ...string) error {
	_, err := Output(ctx, c, append([]string{"mkdir", "-p"}, dirs...), time.Minute)
	return err
}

// ExecResult is the outcome of Exec.
type ExecResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Exec runs argv with extra environment and stdin, collecting stdout and
// stderr separately. A non-zero exit is not an error here; check ExitCode.
func Exec(ctx context.Context, c agentv1.AgentControlServiceClient, argv, env []string, stdin []byte, timeout time.Duration) (*ExecResult, error) {
	s, err := c.Exec(ctx, &agentv1.ExecRequest{Argv: argv, Env: env, Stdin: stdin, Dir: "/", TimeoutSeconds: uint32(timeout / time.Second)})
	if err != nil {
		return nil, err
	}
	res := &ExecResult{}
	for {
		m, err := s.Recv()
		if err != nil {
			return nil, err
		}
		switch p := m.GetPayload().(type) {
		case *agentv1.ExecResponse_Stdout:
			res.Stdout = append(res.Stdout, p.Stdout...)
		case *agentv1.ExecResponse_Stderr:
			res.Stderr = append(res.Stderr, p.Stderr...)
		case *agentv1.ExecResponse_ExitCode:
			res.ExitCode = int(p.ExitCode)
			return res, nil
		}
	}
}

// fileReader streams a remote file without buffering it in memory.
type fileReader struct {
	s      agentv1.AgentControlService_ReadFileClient
	cancel context.CancelFunc
	buf    []byte
}

func (r *fileReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		m, err := r.s.Recv()
		if err != nil {
			return 0, err // io.EOF at the end
		}
		r.buf = m.GetData()
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *fileReader) Close() error { r.cancel(); return nil }

// OpenFile opens a remote file for streaming reads and returns its size.
func OpenFile(ctx context.Context, c agentv1.AgentControlServiceClient, p string) (io.ReadCloser, int64, error) {
	ctx, cancel := context.WithCancel(ctx)
	s, err := c.ReadFile(ctx, &agentv1.ReadFileRequest{Path: p})
	if err != nil {
		cancel()
		return nil, 0, err
	}
	first, err := s.Recv()
	if err != nil && err != io.EOF {
		cancel()
		return nil, 0, err
	}
	r := &fileReader{s: s, cancel: cancel}
	var size int64
	if first != nil {
		r.buf = first.GetData()
		size = first.GetInfo().GetSize()
	}
	return r, size, nil
}

// CreateFile streams src into a remote file (overwriting).
func CreateFile(ctx context.Context, c agentv1.AgentControlServiceClient, p string, src io.Reader, mode uint32) error {
	s, err := c.WriteFile(ctx)
	if err != nil {
		return err
	}
	if err := s.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Header{
		Header: &agentv1.WriteFileHeader{Path: p, Mode: mode, Overwrite: true},
	}}); err != nil {
		return err
	}
	buf := make([]byte, 256*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if err := s.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Data{Data: buf[:n]}}); err != nil {
				break // CloseAndRecv reports the agent's error
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = s.CloseSend()
			return rerr
		}
	}
	_, err = s.CloseAndRecv()
	return err
}
