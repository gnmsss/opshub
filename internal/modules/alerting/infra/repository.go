// Package infra implements Alerting persistence, host/SSL snapshot collection,
// and 7-channel notification delivery adapters.
package infra

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"opshub/internal/modules/alerting/domain"
	platformdb "opshub/internal/platform/db"
)

// Repository implements domain.RuleRepository and domain.EventRepository using
// strictly portable SQL (SQLite + PostgreSQL).
type Repository struct {
	db *platformdb.DB
}

var (
	_ domain.RuleRepository  = (*Repository)(nil)
	_ domain.EventRepository = (*Repository)(nil)
)

// NewRepository creates an Alerting Repository backed by db.
func NewRepository(db *platformdb.DB) *Repository {
	return &Repository{db: db}
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

const ruleSelectCols = `id, org_id, name, metric_type, operator, threshold, duration_seconds, silence_seconds, severity, notify_on_recovery, channel_ids_json, scope_json, enabled, builtin, created_at, updated_at`

func scanRule(row interface{ Scan(...any) error }) (*domain.AlertRule, error) {
	var r domain.AlertRule
	var notifyRec, enabled, builtin int
	var channelJSON, scopeJSON string
	err := row.Scan(
		&r.ID, &r.OrgID, &r.Name, &r.MetricType, &r.Operator, &r.Threshold,
		&r.DurationSeconds, &r.SilenceSeconds, &r.Severity, &notifyRec,
		&channelJSON, &scopeJSON, &enabled, &builtin, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	r.NotifyOnRecovery = notifyRec == 1
	r.Enabled = enabled == 1
	r.Builtin = builtin == 1
	r.ChannelIDs = []string{}
	if channelJSON != "" {
		_ = json.Unmarshal([]byte(channelJSON), &r.ChannelIDs)
	}
	if r.ChannelIDs == nil {
		r.ChannelIDs = []string{}
	}
	if scopeJSON != "" {
		_ = json.Unmarshal([]byte(scopeJSON), &r.Scope)
	}
	return &r, nil
}

func marshalRuleJSON(r *domain.AlertRule) (string, string) {
	ch := r.ChannelIDs
	if ch == nil {
		ch = []string{}
	}
	chBytes, _ := json.Marshal(ch)
	scopeBytes, _ := json.Marshal(r.Scope)
	return string(chBytes), string(scopeBytes)
}

func (r *Repository) SeedBuiltinRules(ctx context.Context, orgID string, rules []domain.AlertRule) error {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	for _, rule := range rules {
		rule.OrgID = orgID
		chJSON, scopeJSON := marshalRuleJSON(&rule)
		_, err := r.db.ExecContext(ctx, `
			INSERT INTO alert_rules (
				id, org_id, name, metric_type, operator, threshold,
				duration_seconds, silence_seconds, severity, notify_on_recovery,
				channel_ids_json, scope_json, enabled, builtin, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (id) DO NOTHING`,
			rule.ID, rule.OrgID, rule.Name, rule.MetricType, rule.Operator, rule.Threshold,
			rule.DurationSeconds, rule.SilenceSeconds, rule.Severity, boolToInt(rule.NotifyOnRecovery),
			chJSON, scopeJSON, boolToInt(rule.Enabled), boolToInt(rule.Builtin), rule.CreatedAt, rule.UpdatedAt,
		)
		if err != nil {
			return err
		}
	}
	return nil
}

// ListAllRules returns alert rules across all organizations for multi-tenant evaluation.
func (r *Repository) ListAllRules(ctx context.Context) ([]domain.AlertRule, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+ruleSelectCols+` FROM alert_rules ORDER BY org_id ASC, builtin DESC, created_at ASC, id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.AlertRule, 0)
	for rows.Next() {
		item, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

func (r *Repository) ListRules(ctx context.Context, orgID string) ([]domain.AlertRule, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+ruleSelectCols+` FROM alert_rules WHERE org_id = ? ORDER BY builtin DESC, created_at ASC, id ASC`,
		orgID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.AlertRule, 0)
	for rows.Next() {
		item, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

func (r *Repository) GetRule(ctx context.Context, orgID, id string) (*domain.AlertRule, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	item, err := scanRule(r.db.QueryRowContext(ctx,
		`SELECT `+ruleSelectCols+` FROM alert_rules WHERE org_id = ? AND id = ?`,
		orgID, id,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return item, err
}

func (r *Repository) CreateRule(ctx context.Context, rule *domain.AlertRule) (*domain.AlertRule, error) {
	chJSON, scopeJSON := marshalRuleJSON(rule)
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO alert_rules (
			id, org_id, name, metric_type, operator, threshold,
			duration_seconds, silence_seconds, severity, notify_on_recovery,
			channel_ids_json, scope_json, enabled, builtin, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rule.ID, rule.OrgID, rule.Name, rule.MetricType, rule.Operator, rule.Threshold,
		rule.DurationSeconds, rule.SilenceSeconds, rule.Severity, boolToInt(rule.NotifyOnRecovery),
		chJSON, scopeJSON, boolToInt(rule.Enabled), boolToInt(rule.Builtin), rule.CreatedAt, rule.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	cp := *rule
	return &cp, nil
}

func (r *Repository) UpdateRule(ctx context.Context, rule *domain.AlertRule) (*domain.AlertRule, error) {
	chJSON, scopeJSON := marshalRuleJSON(rule)
	res, err := r.db.ExecContext(ctx, `
		UPDATE alert_rules
		SET name = ?, metric_type = ?, operator = ?, threshold = ?,
		    duration_seconds = ?, silence_seconds = ?, severity = ?,
		    notify_on_recovery = ?, channel_ids_json = ?, scope_json = ?,
		    enabled = ?, updated_at = ?
		WHERE org_id = ? AND id = ?`,
		rule.Name, rule.MetricType, rule.Operator, rule.Threshold,
		rule.DurationSeconds, rule.SilenceSeconds, rule.Severity,
		boolToInt(rule.NotifyOnRecovery), chJSON, scopeJSON,
		boolToInt(rule.Enabled), rule.UpdatedAt,
		rule.OrgID, rule.ID,
	)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, domain.ErrNotFound
	}
	cp := *rule
	return &cp, nil
}

func (r *Repository) DeleteRule(ctx context.Context, orgID, id string) error {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	res, err := r.db.ExecContext(ctx, `DELETE FROM alert_rules WHERE org_id = ? AND id = ?`, orgID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *Repository) SetRuleEnabled(ctx context.Context, orgID, id string, enabled bool, updatedAt int64) (*domain.AlertRule, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	res, err := r.db.ExecContext(ctx,
		`UPDATE alert_rules SET enabled = ?, updated_at = ? WHERE org_id = ? AND id = ?`,
		boolToInt(enabled), updatedAt, orgID, id,
	)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, domain.ErrNotFound
	}
	return r.GetRule(ctx, orgID, id)
}

// ---- alert_events ----

const eventSelectCols = `id, org_id, rule_id, rule_name, server_id, server_name, target_ref, severity, state, current_value, threshold_value, message, fired_at, resolved_at, last_notified_at, delivery_status, delivery_error`

func scanEvent(row interface{ Scan(...any) error }) (*domain.AlertEvent, error) {
	var e domain.AlertEvent
	err := row.Scan(
		&e.ID, &e.OrgID, &e.RuleID, &e.RuleName, &e.ServerID, &e.ServerName, &e.TargetRef,
		&e.Severity, &e.State, &e.CurrentValue, &e.ThresholdValue, &e.Message,
		&e.FiredAt, &e.ResolvedAt, &e.LastNotifiedAt, &e.DeliveryStatus, &e.DeliveryError,
	)
	if err != nil {
		return nil, err
	}
	return &e, nil
}

func (r *Repository) ListEvents(ctx context.Context, filter domain.EventFilter) ([]domain.AlertEvent, error) {
	orgID := filter.OrgID
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	conds := []string{"org_id = ?"}
	args := []any{orgID}
	if filter.State != "" {
		conds = append(conds, "state = ?")
		args = append(args, filter.State)
	}
	if filter.Severity != "" {
		conds = append(conds, "severity = ?")
		args = append(args, filter.Severity)
	}
	if filter.ServerID != "" {
		conds = append(conds, "server_id = ?")
		args = append(args, filter.ServerID)
	}
	if filter.Query != "" {
		like := "%" + strings.ToLower(filter.Query) + "%"
		conds = append(conds, "(LOWER(rule_name) LIKE ? OR LOWER(server_name) LIKE ? OR LOWER(target_ref) LIKE ? OR LOWER(message) LIKE ?)")
		args = append(args, like, like, like, like)
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}
	query := `SELECT ` + eventSelectCols + ` FROM alert_events WHERE ` + strings.Join(conds, " AND ") + ` ORDER BY fired_at DESC, id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.AlertEvent, 0)
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ev)
	}
	return out, rows.Err()
}

func (r *Repository) GetEvent(ctx context.Context, orgID, id string) (*domain.AlertEvent, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	ev, err := scanEvent(r.db.QueryRowContext(ctx,
		`SELECT `+eventSelectCols+` FROM alert_events WHERE org_id = ? AND id = ?`,
		orgID, id,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return ev, err
}

func (r *Repository) FindActiveEvent(ctx context.Context, orgID, ruleID, serverID, targetRef string) (*domain.AlertEvent, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	ev, err := scanEvent(r.db.QueryRowContext(ctx,
		`SELECT `+eventSelectCols+` FROM alert_events WHERE org_id = ? AND rule_id = ? AND server_id = ? AND target_ref = ? AND state = 'firing' ORDER BY fired_at DESC LIMIT 1`,
		orgID, ruleID, serverID, targetRef,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return ev, err
}

func (r *Repository) FindLatestEvent(ctx context.Context, orgID, ruleID, serverID, targetRef string) (*domain.AlertEvent, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	ev, err := scanEvent(r.db.QueryRowContext(ctx,
		`SELECT `+eventSelectCols+` FROM alert_events WHERE org_id = ? AND rule_id = ? AND server_id = ? AND target_ref = ? ORDER BY fired_at DESC LIMIT 1`,
		orgID, ruleID, serverID, targetRef,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return ev, err
}

func (r *Repository) CreateEvent(ctx context.Context, ev *domain.AlertEvent) (*domain.AlertEvent, error) {
	if ev.OrgID == "" {
		ev.OrgID = domain.DefaultOrgID
	}
	if ev.DeliveryStatus == "" {
		ev.DeliveryStatus = domain.DeliveryNoChannel
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO alert_events (
			id, org_id, rule_id, rule_name, server_id, server_name, target_ref,
			severity, state, current_value, threshold_value, message,
			fired_at, resolved_at, last_notified_at, delivery_status, delivery_error
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.OrgID, ev.RuleID, ev.RuleName, ev.ServerID, ev.ServerName, ev.TargetRef,
		ev.Severity, ev.State, ev.CurrentValue, ev.ThresholdValue, ev.Message,
		ev.FiredAt, ev.ResolvedAt, ev.LastNotifiedAt, ev.DeliveryStatus, ev.DeliveryError,
	)
	if err != nil {
		return nil, err
	}
	cp := *ev
	return &cp, nil
}

func (r *Repository) UpdateEvent(ctx context.Context, ev *domain.AlertEvent) (*domain.AlertEvent, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE alert_events
		SET rule_name = ?, server_name = ?, severity = ?, state = ?,
		    current_value = ?, threshold_value = ?, message = ?,
		    resolved_at = ?, last_notified_at = ?, delivery_status = ?, delivery_error = ?
		WHERE org_id = ? AND id = ?`,
		ev.RuleName, ev.ServerName, ev.Severity, ev.State,
		ev.CurrentValue, ev.ThresholdValue, ev.Message,
		ev.ResolvedAt, ev.LastNotifiedAt, ev.DeliveryStatus, ev.DeliveryError,
		ev.OrgID, ev.ID,
	)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, domain.ErrNotFound
	}
	cp := *ev
	return &cp, nil
}

func (r *Repository) ResolveEvent(ctx context.Context, orgID, id string, resolvedAt int64, currentValue float64, lastNotifiedAt int64, deliveryStatus, deliveryError string) (*domain.AlertEvent, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	if deliveryStatus == "" {
		deliveryStatus = domain.DeliveryNoChannel
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE alert_events
		SET state = 'resolved', resolved_at = ?, current_value = ?,
		    last_notified_at = ?, delivery_status = ?, delivery_error = ?
		WHERE org_id = ? AND id = ?`,
		resolvedAt, currentValue, lastNotifiedAt, deliveryStatus, deliveryError,
		orgID, id,
	)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, domain.ErrNotFound
	}
	return r.GetEvent(ctx, orgID, id)
}

func (r *Repository) ActiveAlertCounts(ctx context.Context, orgID string, serverIDs ...string) (domain.ActiveAlertCounts, error) {
	if orgID == "" {
		orgID = domain.DefaultOrgID
	}
	serverID := ""
	if len(serverIDs) > 0 {
		serverID = strings.TrimSpace(serverIDs[0])
	}
	var out domain.ActiveAlertCounts
	err := r.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN severity = 'warning' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN severity = 'info' THEN 1 ELSE 0 END), 0)
		FROM alert_events
		WHERE org_id = ? AND state = 'firing' AND (? = '' OR server_id = ?)`,
		orgID, serverID, serverID,
	).Scan(&out.ActiveTotal, &out.Critical, &out.Warning, &out.Info)
	return out, err
}
