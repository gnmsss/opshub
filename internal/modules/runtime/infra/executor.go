package infra

import (
	"context"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/modules/runtime/domain"
	"opshub/internal/platform/extension"
	"opshub/internal/server/hub"
	"opshub/internal/server/remote"
)

// HubExecutor implements domain.HostExecutor over OpsHub's AgentRouter / Agent control tunnel.
type HubExecutor struct {
	hub    *hub.Hub
	dialer extension.AgentControlDialer
}

// NewHubExecutor wraps *hub.Hub for runtime execution on managed hosts.
func NewHubExecutor(h *hub.Hub) *HubExecutor {
	return &HubExecutor{hub: h}
}

// NewRouterExecutor wraps an extension.AgentControlDialer (AgentRouter) for HA-aware execution.
func NewRouterExecutor(d extension.AgentControlDialer) *HubExecutor {
	return &HubExecutor{dialer: d}
}

func (e *HubExecutor) dial(ctx context.Context, serverID string) (agentv1.AgentControlServiceClient, error) {
	if e == nil {
		return nil, domain.ErrAgentOffline
	}
	if e.dialer != nil {
		c, err := e.dialer.DialControl(ctx, serverID)
		if err != nil {
			return nil, domain.ErrAgentOffline
		}
		return c, nil
	}
	if e.hub == nil {
		return nil, domain.ErrAgentOffline
	}
	c, err := e.hub.Control(serverID)
	if err != nil {
		return nil, domain.ErrAgentOffline
	}
	return c, nil
}

func (e *HubExecutor) IsOnline(serverID string) bool {
	_, err := e.dial(context.Background(), serverID)
	return err == nil
}

func (e *HubExecutor) Exec(ctx context.Context, serverID string, argv []string, timeout time.Duration) (*domain.ExecOutput, error) {
	c, err := e.dial(ctx, serverID)
	if err != nil {
		return nil, err
	}
	res, err := remote.Exec(ctx, c, argv, nil, nil, timeout)
	if err != nil {
		return nil, err
	}
	return &domain.ExecOutput{
		Stdout:   string(res.Stdout),
		Stderr:   string(res.Stderr),
		ExitCode: res.ExitCode,
	}, nil
}

func (e *HubExecutor) ReadFile(ctx context.Context, serverID, filePath string) ([]byte, bool, error) {
	c, err := e.dial(ctx, serverID)
	if err != nil {
		return nil, false, err
	}
	return remote.ReadFile(ctx, c, filePath)
}

func (e *HubExecutor) WriteFile(ctx context.Context, serverID, filePath string, data []byte, mode uint32) error {
	c, err := e.dial(ctx, serverID)
	if err != nil {
		return err
	}
	return remote.WriteFile(ctx, c, filePath, data, mode)
}

func (e *HubExecutor) MkdirAll(ctx context.Context, serverID string, dirs ...string) error {
	c, err := e.dial(ctx, serverID)
	if err != nil {
		return err
	}
	return remote.MkdirAll(ctx, c, dirs...)
}

func (e *HubExecutor) Remove(ctx context.Context, serverID string, paths ...string) error {
	c, err := e.dial(ctx, serverID)
	if err != nil {
		return err
	}
	return remote.Remove(ctx, c, paths...)
}
