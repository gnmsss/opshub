package infra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/agent/control"
	"opshub/internal/modules/hostops/domain"
	nodedomain "opshub/internal/modules/node/domain"
	"opshub/internal/server/hub"
)

// HubHostExecutor implements domain.HostExecutor over node/domain.AgentRouter.
type HubHostExecutor struct {
	router nodedomain.AgentRouter
}

// NewHubHostExecutor creates a HostExecutor backed by router.
func NewHubHostExecutor(router nodedomain.AgentRouter) *HubHostExecutor {
	return &HubHostExecutor{router: router}
}

func translateGRPCError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, hub.ErrOffline) || errors.Is(err, hub.ErrNoControl) {
		return fmt.Errorf("%w: %s", domain.ErrAgentUnavailable, err.Error())
	}
	if errors.Is(err, nodedomain.ErrInvalidInput) {
		return &domain.ValidationError{Message: err.Error()}
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch st.Code() {
	case codes.InvalidArgument:
		return &domain.ValidationError{Message: st.Message()}
	case codes.PermissionDenied:
		return fmt.Errorf("%w: %s", domain.ErrForbidden, st.Message())
	case codes.NotFound:
		return fmt.Errorf("%w: %s", domain.ErrNotFound, st.Message())
	case codes.AlreadyExists, codes.Aborted:
		return &domain.ConflictError{Message: st.Message()}
	case codes.ResourceExhausted:
		return fmt.Errorf("%w: %s", domain.ErrResourceExhausted, st.Message())
	case codes.FailedPrecondition:
		return fmt.Errorf("%w: %s", domain.ErrPreconditionFailed, st.Message())
	case codes.DeadlineExceeded:
		return fmt.Errorf("%w: %s", domain.ErrTimeout, st.Message())
	case codes.Unavailable:
		return fmt.Errorf("%w: %s", domain.ErrAgentUnavailable, st.Message())
	default:
		return err
	}
}

func (e *HubHostExecutor) Exec(ctx context.Context, serverID string, argv []string, stdin []byte, timeoutSeconds uint32) (*domain.ExecOutput, error) {
	if e == nil || e.router == nil {
		return nil, domain.ErrAgentUnavailable
	}
	ctrl, err := e.router.DialControl(ctx, serverID)
	if err != nil {
		return nil, translateGRPCError(err)
	}
	stream, err := ctrl.Exec(ctx, &agentv1.ExecRequest{
		Argv:           argv,
		Stdin:          stdin,
		TimeoutSeconds: timeoutSeconds,
	})
	if err != nil {
		return nil, translateGRPCError(err)
	}
	var stdout, stderr bytes.Buffer
	var exitCode int32
	for {
		msg, rerr := stream.Recv()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, translateGRPCError(rerr)
		}
		switch p := msg.GetPayload().(type) {
		case *agentv1.ExecResponse_Stdout:
			stdout.Write(p.Stdout)
		case *agentv1.ExecResponse_Stderr:
			stderr.Write(p.Stderr)
		case *agentv1.ExecResponse_ExitCode:
			exitCode = p.ExitCode
		}
	}
	return &domain.ExecOutput{
		Stdout:   stdout.Bytes(),
		Stderr:   stderr.Bytes(),
		ExitCode: exitCode,
	}, nil
}

func (e *HubHostExecutor) ReadFile(ctx context.Context, serverID, path string, maxSize int64) ([]byte, error) {
	if e == nil || e.router == nil {
		return nil, domain.ErrAgentUnavailable
	}
	ctrl, err := e.router.DialControl(ctx, serverID)
	if err != nil {
		return nil, translateGRPCError(err)
	}
	stream, err := ctrl.ReadFile(ctx, &agentv1.ReadFileRequest{
		Path:    path,
		MaxSize: maxSize,
	})
	if err != nil {
		return nil, translateGRPCError(err)
	}
	var buf bytes.Buffer
	for {
		msg, rerr := stream.Recv()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, translateGRPCError(rerr)
		}
		if d := msg.GetData(); len(d) > 0 {
			buf.Write(d)
		}
	}
	return buf.Bytes(), nil
}

func (e *HubHostExecutor) FileOp(ctx context.Context, serverID, op string, req any, resp any, timeoutSeconds uint32) error {
	payload, err := json.Marshal(req)
	if err != nil {
		return &domain.ValidationError{Message: fmt.Sprintf("marshal %s request: %v", op, err)}
	}
	out, err := e.Exec(ctx, serverID, []string{control.BuiltinFileOpsCmd, op}, payload, timeoutSeconds)
	if err != nil {
		return err
	}
	if out.ExitCode != 0 {
		msg := string(bytes.TrimSpace(out.Stderr))
		if msg == "" {
			msg = fmt.Sprintf("agent file op %s failed (exit %d)", op, out.ExitCode)
		}
		return fmt.Errorf("%w: %s", domain.ErrPreconditionFailed, msg)
	}
	if resp != nil && len(out.Stdout) > 0 {
		if err := json.Unmarshal(out.Stdout, resp); err != nil {
			return fmt.Errorf("decode %s response: %w", op, err)
		}
	}
	return nil
}
