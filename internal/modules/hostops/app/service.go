// Package app implements HostOps application services: systemd management,
// process/port inspection, firewall management with L2 anti-lockout confirmation,
// and safe file power-tools / recycle bin orchestration.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	auditdomain "opshub/internal/modules/audit/domain"
	"opshub/internal/modules/hostops/domain"
)

const DefaultTrashTTLDays = 30

// Config configures the HostOps application service.
type Config struct {
	LockoutTokenSecret []byte
	LockoutTokenTTL    time.Duration
	LockoutJTIStore    domain.LockoutJTIStore
	PanelPorts         []uint32
	TrashTTLDays       int
	ChangeGate         auditdomain.ChangeGate
	AuditSink          auditdomain.AuditSink
}

// Service coordinates HostOps operations across HostExecutor, repositories,
// L2 confirmation tokens, ChangeGate, and AuditSink.
type Service struct {
	exec         domain.HostExecutor
	notes        domain.FirewallNoteRepository
	trash        domain.FileTrashRepository
	tokens       *domain.LockoutTokenManager
	changeGate   auditdomain.ChangeGate
	auditSink    auditdomain.AuditSink
	panelPorts   []uint32
	trashTTLDays int
	nowFn        func() time.Time
}

// NewService constructs a HostOps Service.
func NewService(cfg Config, exec domain.HostExecutor, notes domain.FirewallNoteRepository, trash domain.FileTrashRepository) *Service {
	gate := cfg.ChangeGate
	if gate == nil {
		gate = auditdomain.NoopChangeGate{}
	}
	ttlDays := cfg.TrashTTLDays
	if ttlDays <= 0 {
		ttlDays = DefaultTrashTTLDays
	}
	return &Service{
		exec:         exec,
		notes:        notes,
		trash:        trash,
		tokens:       domain.NewLockoutTokenManagerWithStore(cfg.LockoutTokenSecret, cfg.LockoutTokenTTL, cfg.LockoutJTIStore),
		changeGate:   gate,
		auditSink:    cfg.AuditSink,
		panelPorts:   append([]uint32(nil), cfg.PanelPorts...),
		trashTTLDays: ttlDays,
		nowFn:        func() time.Time { return time.Now().UTC() },
	}
}

// TokenManager exposes the L2 lockout token manager (for clock control in tests).
func (s *Service) TokenManager() *domain.LockoutTokenManager {
	return s.tokens
}

// SetNowFunc overrides the service clock (used in tests).
func (s *Service) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		s.nowFn = fn
		s.tokens.SetNowFunc(fn)
	}
}

func (s *Service) evaluateChangeGate(ctx context.Context, actor domain.Actor, action, resourceType, resourceID, summary, payloadHash string, meta map[string]any) error {
	if s.changeGate == nil {
		return nil
	}
	orgID := actor.OrgID
	if orgID == "" {
		orgID = "default"
	}
	if ticket := auditdomain.ApprovalTicketFromContext(ctx); ticket != "" {
		if meta == nil {
			meta = map[string]any{}
		}
		if _, exists := meta["approval_ticket"]; !exists {
			meta["approval_ticket"] = ticket
		}
	}
	dec, err := s.changeGate.Evaluate(ctx, auditdomain.ChangeProposal{
		OrgID:         orgID,
		ActorID:       actor.ActorID,
		ActorName:     actor.Username,
		Action:        action,
		ResourceType:  resourceType,
		ResourceID:    resourceID,
		Summary:       summary,
		PayloadSHA256: payloadHash,
		Metadata:      meta,
	})
	if err != nil {
		return err
	}
	switch dec.Action {
	case auditdomain.GateAllow, "":
		return nil
	case auditdomain.GateRequireApproval:
		return &domain.ApprovalRequiredError{
			ProposalID: dec.ProposalID,
			Message:    dec.Reason,
			Details: map[string]any{
				"approvers_required": dec.ApproversRequired,
				"action":             action,
				"resource_id":        resourceID,
			},
		}
	case auditdomain.GateDeny:
		msg := dec.Reason
		if msg == "" {
			msg = "operation denied by change governance policy"
		}
		return fmt.Errorf("%w: %s", domain.ErrForbidden, msg)
	default:
		return fmt.Errorf("%w: unknown change gate decision %q", domain.ErrForbidden, dec.Action)
	}
}

func (s *Service) recordAudit(ctx context.Context, actor domain.Actor, module, action, target string, status int, meta map[string]any) {
	if s.auditSink == nil {
		return
	}
	now := s.nowFn()
	orgID := actor.OrgID
	if orgID == "" {
		orgID = "default"
	}
	_ = s.auditSink.Record(ctx, auditdomain.AuditEvent{
		OrgID:      orgID,
		ActorID:    actor.ActorID,
		Username:   actor.Username,
		Module:     module,
		Action:     action,
		Target:     target,
		ClientIP:   actor.ClientIP,
		RequestID:  actor.RequestID,
		HTTPStatus: status,
		Outcome:    "response_recorded",
		Metadata:   meta,
		CreatedAt:  now,
		FinishedAt: now,
	})
}

func randomID(prefix string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}
