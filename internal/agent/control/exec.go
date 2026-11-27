package control

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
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
	env := completeExecEnv(append(terminalEnv(), req.GetEnv()...))
	bin, err := resolveExecutable(argv[0], req.GetDir(), env)
	if err != nil {
		return execStartStatus(err)
	}
	cmd := exec.CommandContext(ctx, bin, argv[1:]...)
	configureProcessGroup(cmd)
	cmd.Dir = req.GetDir()
	cmd.Env = env
	cmd.Env = append(cmd.Env, "TERM=dumb", "NO_COLOR=1")
	cmd.WaitDelay = 5 * time.Second
	if len(req.GetStdin()) > 0 {
		cmd.Stdin = bytes.NewReader(req.GetStdin())
	}
	var mu sync.Mutex
	cmd.Stdout = streamWriter{mu: &mu, stream: stream}
	cmd.Stderr = streamWriter{mu: &mu, stream: stream, stderr: true}

	s.log.Info("exec", "argv", argv, "dir", cmd.Dir)
	err = cmd.Run()
	code := 0
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		code = ee.ExitCode()
		if ctx.Err() == context.DeadlineExceeded {
			return status.Error(codes.DeadlineExceeded, "command timed out")
		}
	default:
		if ctx.Err() != nil {
			return status.FromContextError(ctx.Err()).Err()
		}
		return execStartStatus(err)
	}
	mu.Lock()
	defer mu.Unlock()
	return stream.Send(&agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: int32(code)}})
}

func execStartStatus(err error) error {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return status.Errorf(codes.PermissionDenied, "%v", err)
	case errors.Is(err, exec.ErrNotFound), errors.Is(err, fs.ErrNotExist):
		return status.Errorf(codes.NotFound, "%v", err)
	default:
		return status.Errorf(codes.FailedPrecondition, "%v", err)
	}
}
