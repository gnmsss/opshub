package domain

import "context"

// Actor identifies the authenticated operator invoking a HostOps action.
type Actor struct {
	OrgID     string
	ActorID   string
	Username  string
	ClientIP  string
	RequestID string
}

// ExecOutput captures stdout, stderr, and exit code from HostExecutor.Exec.
type ExecOutput struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int32
}

// HostExecutor abstracts bounded, argv-only execution and built-in file tools
// against a managed host (agent tunnel or test double).
type HostExecutor interface {
	Exec(ctx context.Context, serverID string, argv []string, stdin []byte, timeoutSeconds uint32) (*ExecOutput, error)
	ReadFile(ctx context.Context, serverID, path string, maxSize int64) ([]byte, error)
	FileOp(ctx context.Context, serverID, op string, req any, resp any, timeoutSeconds uint32) error
}

// FirewallNoteRepository persists operator comments keyed by canonical rule tuple.
type FirewallNoteRepository interface {
	ListFirewallNotes(ctx context.Context, serverID, backend string) (map[string]string, error)
	UpsertFirewallNote(ctx context.Context, orgID, serverID, backend, ruleKey, comment string, updatedAt int64) error
	DeleteFirewallNote(ctx context.Context, serverID, backend, ruleKey string) error
}

// FileTrashRepository persists recycle-bin records in `file_trash_records`.
type FileTrashRepository interface {
	CreateTrashRecord(ctx context.Context, rec FileTrashRecord) error
	ListTrashRecords(ctx context.Context, serverID string) ([]FileTrashRecord, error)
	GetTrashRecord(ctx context.Context, serverID, id string) (*FileTrashRecord, error)
	MarkTrashRestored(ctx context.Context, serverID, id string, restoredAt int64) error
	DeleteTrashRecord(ctx context.Context, serverID, id string) error
	ListExpiredTrashRecords(ctx context.Context, serverID string, nowUnix int64) ([]FileTrashRecord, error)
}
