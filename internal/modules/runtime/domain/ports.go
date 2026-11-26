package domain

import (
	"context"
	"time"
)

// InstanceFilter constrains AppInstance listing queries.
type InstanceFilter struct {
	ServerID string
	Language Language
}

// Repository persists runtime installations and encrypted app instances.
type Repository interface {
	ListInstallations(ctx context.Context, orgID, serverID string) ([]*RuntimeInstallation, error)
	GetInstallation(ctx context.Context, orgID, id string) (*RuntimeInstallation, error)
	UpsertInstallation(ctx context.Context, inst *RuntimeInstallation) error
	DeleteInstallation(ctx context.Context, orgID, serverID, id string) error

	ListInstances(ctx context.Context, orgID string, filter InstanceFilter) ([]*AppInstance, error)
	GetInstance(ctx context.Context, orgID, id string) (*AppInstance, error)
	CreateInstance(ctx context.Context, inst *AppInstance) error
	UpdateInstance(ctx context.Context, inst *AppInstance) error
	UpdateInstanceRuntimeState(ctx context.Context, orgID, id string, status InstanceStatus, pidOrContainerID string) error
	DeleteInstance(ctx context.Context, orgID, id string) error
}

// ExecOutput captures the result of executing an argv command on a managed host.
type ExecOutput struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// HostExecutor abstracts remote host operations via OpsHub's Agent control channel.
type HostExecutor interface {
	IsOnline(serverID string) bool
	Exec(ctx context.Context, serverID string, argv []string, timeout time.Duration) (*ExecOutput, error)
	ReadFile(ctx context.Context, serverID, filePath string) ([]byte, bool, error)
	WriteFile(ctx context.Context, serverID, filePath string, data []byte, mode uint32) error
	MkdirAll(ctx context.Context, serverID string, dirs ...string) error
	Remove(ctx context.Context, serverID string, paths ...string) error
}
