package control

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/common/dockerpolicy"
)

// streamWriter forwards process output to the gRPC stream as it arrives.
type streamWriter struct {
	mu     *sync.Mutex
	stream agentv1.AgentControlService_ExecServer
	stderr bool
}

func (w streamWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	data := append([]byte(nil), p...)
	var r *agentv1.ExecResponse
	if w.stderr {
		r = &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stderr{Stderr: data}}
	} else {
		r = &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stdout{Stdout: data}}
	}
	if err := w.stream.Send(r); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *Service) Exec(req *agentv1.ExecRequest, stream agentv1.AgentControlService_ExecServer) error {
	argv := req.GetArgv()
	if len(argv) == 0 {
		return status.Error(codes.InvalidArgument, "argv required")
	}
	if len(argv) >= 2 && argv[0] == BuiltinFileOpsCmd {
		return s.execBuiltinFileOp(stream, argv[1], req.GetStdin(), req.GetTimeoutSeconds())
	}
	if _, explicit := os.LookupEnv(pinnedDockerSocketEnv); explicit && isComposeCLI(argv) {
		return status.Error(codes.FailedPrecondition, dockerpolicy.ReadPinOnly)
	}
	ctx := stream.Context()
	if t := req.GetTimeoutSeconds(); t > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(t)*time.Second)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	configureProcessGroup(cmd)
	cmd.Dir = req.GetDir()
	cmd.Env = append(terminalEnv(), req.GetEnv()...)
	cmd.Env = append(cmd.Env, "TERM=dumb", "NO_COLOR=1")
	cmd.WaitDelay = 5 * time.Second
	if len(req.GetStdin()) > 0 {
		cmd.Stdin = bytes.NewReader(req.GetStdin())
	}
	var mu sync.Mutex
	cmd.Stdout = streamWriter{mu: &mu, stream: stream}
	cmd.Stderr = streamWriter{mu: &mu, stream: stream, stderr: true}

	s.log.Info("exec", "argv", argv, "dir", cmd.Dir)
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		code = ee.ExitCode()
		if ctx.Err() == context.DeadlineExceeded {
			return status.Error(codes.DeadlineExceeded, "command timed out")
		}
	case errors.Is(err, exec.ErrNotFound):
		return status.Errorf(codes.NotFound, "%v", err)
	default:
		if ctx.Err() != nil {
			return status.FromContextError(ctx.Err()).Err()
		}
		return status.Errorf(codes.FailedPrecondition, "%v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	return stream.Send(&agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: int32(code)}})
}
