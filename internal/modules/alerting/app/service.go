// Package app implements the Alerting application service and automated rule
// evaluation engine (debounce, silence deduplication, auto-recovery, and eventbus).
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"

	"opshub/internal/modules/alerting/domain"
)

// RulePatch captures partial updates accepted by PATCH /api/alerts/rules/{id}.
type RulePatch struct {
	Name             *string           `json:"name,omitempty"`
	MetricType       *string           `json:"metric_type,omitempty"`
	Operator         *string           `json:"operator,omitempty"`
	Threshold        *float64          `json:"threshold,omitempty"`
	DurationSeconds  *int              `json:"duration_seconds,omitempty"`
	SilenceSeconds   *int              `json:"silence_seconds,omitempty"`
	Severity         *string           `json:"severity,omitempty"`
	NotifyOnRecovery *bool             `json:"notify_on_recovery,omitempty"`
	ChannelIDs       *[]string         `json:"channel_ids,omitempty"`
	Scope            *domain.RuleScope `json:"scope,omitempty"`
	Enabled          *bool             `json:"enabled,omitempty"`
}

// Service manages alert rules, alert events, and active alert summaries.
type Service struct {
	rules  domain.RuleRepository
	events domain.EventRepository
	now    func() time.Time
}

// NewService creates an Alerting application service.
func NewService(rules domain.RuleRepository, events domain.EventRepository) *Service {
	return &Service{
		rules:  rules,
		events: events,
		now:    func() time.Time { return time.Now().UTC() },
	}
}

// SetNow overrides the clock for deterministic unit tests.
func (s *Service) SetNow(fn func() time.Time) {
	if fn != nil {
		s.now = fn
	}
}

func randomID(prefix string) string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// EnsureBuiltinRules idempotently seeds the built-in recommended rules for orgID.
func (s *Service) EnsureBuiltinRules(ctx context.Context, orgID string) error {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	return s.rules.SeedBuiltinRules(ctx, orgID, domain.BuiltinRules())
}

// ListRules returns all alert rules for orgID, seeding built-ins if needed.
func (s *Service) ListRules(ctx context.Context, orgID string) ([]domain.AlertRule, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	return s.rules.ListRules(ctx, orgID)
}

// GetRule returns a single alert rule by ID.
func (s *Service) GetRule(ctx context.Context, orgID, id string) (*domain.AlertRule, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	return s.rules.GetRule(ctx, orgID, id)
}

// CreateRule validates and persists a custom alert rule.
func (s *Service) CreateRule(ctx context.Context, orgID string, input domain.AlertRule) (*domain.AlertRule, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	input.OrgID = orgID
	input.ID = randomID("ar_")
	input.Builtin = false
	if err := domain.ValidateRule(&input); err != nil {
		return nil, err
	}
	now := s.now().Unix()
	input.CreatedAt = now
	input.UpdatedAt = now
	return s.rules.CreateRule(ctx, &input)
}

// UpdateRule applies partial updates to an existing built-in or custom alert rule.
func (s *Service) UpdateRule(ctx context.Context, orgID, id string, patch RulePatch) (*domain.AlertRule, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	cur, err := s.rules.GetRule(ctx, orgID, id)
	if err != nil {
		return nil, err
	}
	next := *cur
	if patch.Name != nil {
		next.Name = *patch.Name
	}
	if patch.MetricType != nil {
		next.MetricType = *patch.MetricType
	}
	if patch.Operator != nil {
		next.Operator = *patch.Operator
	}
	if patch.Threshold != nil {
		next.Threshold = *patch.Threshold
	}
	if patch.DurationSeconds != nil {
		next.DurationSeconds = *patch.DurationSeconds
	}
	if patch.SilenceSeconds != nil {
		next.SilenceSeconds = *patch.SilenceSeconds
	}
	if patch.Severity != nil {
		next.Severity = *patch.Severity
	}
	if patch.NotifyOnRecovery != nil {
		next.NotifyOnRecovery = *patch.NotifyOnRecovery
	}
	if patch.ChannelIDs != nil {
		next.ChannelIDs = append([]string(nil), (*patch.ChannelIDs)...)
	}
	if patch.Scope != nil {
		next.Scope = *patch.Scope
	}
	if patch.Enabled != nil {
		next.Enabled = *patch.Enabled
	}
	if err := domain.ValidateRule(&next); err != nil {
		return nil, err
	}
	next.UpdatedAt = s.now().Unix()
	return s.rules.UpdateRule(ctx, &next)
}

// DeleteRule deletes a custom alert rule. Built-in rules are protected.
func (s *Service) DeleteRule(ctx context.Context, orgID, id string) error {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	cur, err := s.rules.GetRule(ctx, orgID, id)
	if err != nil {
		return err
	}
	if cur.Builtin {
		return domain.ErrBuiltinProtected
	}
	return s.rules.DeleteRule(ctx, orgID, id)
}

// ToggleRule flips or sets the enabled state of an alert rule.
func (s *Service) ToggleRule(ctx context.Context, orgID, id string, enabled *bool) (*domain.AlertRule, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	cur, err := s.rules.GetRule(ctx, orgID, id)
	if err != nil {
		return nil, err
	}
	target := !cur.Enabled
	if enabled != nil {
		target = *enabled
	}
	return s.rules.SetRuleEnabled(ctx, orgID, id, target, s.now().Unix())
}

// ListEvents returns alert events matching filter.
func (s *Service) ListEvents(ctx context.Context, filter domain.EventFilter) ([]domain.AlertEvent, error) {
	if filter.OrgID == "" {
		filter.OrgID = domain.DefaultOrgID
	}
	filter.State = strings.TrimSpace(filter.State)
	filter.Severity = strings.TrimSpace(filter.Severity)
	filter.ServerID = strings.TrimSpace(filter.ServerID)
	filter.Query = strings.TrimSpace(filter.Query)
	if filter.State != "" && !domain.ValidState(filter.State) {
		return nil, &domain.ValidationError{Field: "state", Message: "state must be firing or resolved"}
	}
	if filter.Severity != "" && !domain.ValidSeverity(filter.Severity) {
		return nil, &domain.ValidationError{Field: "severity", Message: "severity must be critical, warning, or info"}
	}
	if filter.Limit <= 0 {
		filter.Limit = 100
	}
	if filter.Limit > 500 {
		filter.Limit = 500
	}
	return s.events.ListEvents(ctx, filter)
}

// AckEvent acknowledges and resolves a firing alert event.
func (s *Service) AckEvent(ctx context.Context, orgID, id string) (*domain.AlertEvent, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	cur, err := s.events.GetEvent(ctx, orgID, id)
	if err != nil {
		return nil, err
	}
	if cur.State == domain.StateResolved {
		return cur, nil
	}
	return s.events.ResolveEvent(ctx, orgID, id, s.now().Unix(), cur.CurrentValue, cur.LastNotifiedAt, cur.DeliveryStatus, cur.DeliveryError)
}

// ActiveAlertCounts returns firing alert counts grouped by severity.
func (s *Service) ActiveAlertCounts(ctx context.Context, orgID string, serverIDs ...string) (domain.ActiveAlertCounts, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	return s.events.ActiveAlertCounts(ctx, orgID, serverIDs...)
}
