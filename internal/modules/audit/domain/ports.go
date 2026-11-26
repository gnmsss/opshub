// Package domain defines the core ports and value objects for OpsHub's audit
// and change-governance bounded context.
package domain

import (
	"context"
	"errors"
	"strings"
	"time"
)

// ErrMaintenanceWindowPending indicates an approved execution ticket cannot be
// consumed yet because its proposal is queued for a future maintenance window.
var ErrMaintenanceWindowPending = errors.New("proposal is queued for next maintenance window")

type approvalTicketCtxKey struct{}

// WithApprovalTicket attaches an X-Approval-Ticket value to ctx for downstream ChangeGate verification.
func WithApprovalTicket(ctx context.Context, ticket string) context.Context {
	ticket = strings.TrimSpace(ticket)
	if ticket == "" {
		return ctx
	}
	return context.WithValue(ctx, approvalTicketCtxKey{}, ticket)
}

// ApprovalTicketFromContext retrieves the X-Approval-Ticket value from ctx, if any.
func ApprovalTicketFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(approvalTicketCtxKey{}).(string)
	return strings.TrimSpace(v)
}

// GateAction is the outcome of a ChangeGate evaluation.
type GateAction string

const (
	GateAllow           GateAction = "allow"
	GateRequireApproval GateAction = "require_approval"
	GateDeny            GateAction = "deny"
)

// ChangeProposal describes a high-risk operational mutation submitted to ChangeGate
// before execution (e.g. Nginx reload, firewall mutation, database restore).
type ChangeProposal struct {
	OrgID            string
	ActorID          string
	ActorName        string
	Action           string
	ResourceType     string
	ResourceID       string
	Summary          string
	ExpectedRevision int64
	Payload          []byte
	PayloadSHA256    string
	Metadata         map[string]any
}

// GateDecision is returned by ChangeGate.Evaluate.
type GateDecision struct {
	Action            GateAction
	ProposalID        string
	Reason            string
	ApproversRequired int
}

// ChangeGate is the frozen governance port interface. CE Core ships only
// NoopChangeGate; private EE extensions may inject an approval workflow gate.
type ChangeGate interface {
	Evaluate(ctx context.Context, proposal ChangeProposal) (GateDecision, error)
}

// NoopChangeGate is the default CE pass-through implementation.
type NoopChangeGate struct{}

func (NoopChangeGate) Evaluate(_ context.Context, _ ChangeProposal) (GateDecision, error) {
	return GateDecision{Action: GateAllow}, nil
}

// AuditEvent represents a normalized audit trail record.
type AuditEvent struct {
	ID         string         `json:"id"`
	OrgID      string         `json:"org_id"`
	ActorID    string         `json:"actor_id"`
	Username   string         `json:"username"`
	Module     string         `json:"module"`
	Action     string         `json:"action"`
	Target     string         `json:"target"`
	ClientIP   string         `json:"client_ip"`
	RequestID  string         `json:"request_id"`
	HTTPStatus int            `json:"http_status"`
	Outcome    string         `json:"outcome"`
	Metadata   map[string]any `json:"metadata,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
	FinishedAt time.Time      `json:"finished_at,omitempty"`
}

// AuditFilter constrains audit log queries and exports.
type AuditFilter struct {
	OrgID    string
	ActorID  string
	Actor    string
	Module   string
	Action   string
	Target   string
	Outcome  string
	Status   string // "success" | "failed"
	Query    string // free-text search across actor/module/action/target/ip/request_id
	FromTime *time.Time
	ToTime   *time.Time
	Cursor   string
	Limit    int
}

// AuditPage is a cursor-paginated slice of audit trail records.
type AuditPage struct {
	Entries    []AuditEvent `json:"entries"`
	NextCursor string       `json:"next_cursor,omitempty"`
}

// AuditSink is the frozen port interface for recording operational audit events.
type AuditSink interface {
	Start(ctx context.Context, ev AuditEvent) (string, error)
	Complete(ctx context.Context, id string, httpStatus int, outcome string) error
	Record(ctx context.Context, ev AuditEvent) error
}

// AuditQueryRepository reads and exports filtered audit trail entries.
type AuditQueryRepository interface {
	Query(ctx context.Context, filter AuditFilter) (*AuditPage, error)
	Export(ctx context.Context, filter AuditFilter, maxRows int) ([]AuditEvent, error)
}
