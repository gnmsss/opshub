package domain

import "context"

// RuleRepository persists and queries alert rules.
type RuleRepository interface {
	SeedBuiltinRules(ctx context.Context, orgID string, rules []AlertRule) error
	ListRules(ctx context.Context, orgID string) ([]AlertRule, error)
	GetRule(ctx context.Context, orgID, id string) (*AlertRule, error)
	CreateRule(ctx context.Context, rule *AlertRule) (*AlertRule, error)
	UpdateRule(ctx context.Context, rule *AlertRule) (*AlertRule, error)
	DeleteRule(ctx context.Context, orgID, id string) error
	SetRuleEnabled(ctx context.Context, orgID, id string, enabled bool, updatedAt int64) (*AlertRule, error)
}

// EventRepository persists and queries alert events.
type EventRepository interface {
	ListEvents(ctx context.Context, filter EventFilter) ([]AlertEvent, error)
	GetEvent(ctx context.Context, orgID, id string) (*AlertEvent, error)
	FindActiveEvent(ctx context.Context, orgID, ruleID, serverID, targetRef string) (*AlertEvent, error)
	FindLatestEvent(ctx context.Context, orgID, ruleID, serverID, targetRef string) (*AlertEvent, error)
	CreateEvent(ctx context.Context, ev *AlertEvent) (*AlertEvent, error)
	UpdateEvent(ctx context.Context, ev *AlertEvent) (*AlertEvent, error)
	ResolveEvent(ctx context.Context, orgID, id string, resolvedAt int64, currentValue float64, lastNotifiedAt int64, deliveryStatus, deliveryError string) (*AlertEvent, error)
	ActiveAlertCounts(ctx context.Context, orgID string, serverIDs ...string) (ActiveAlertCounts, error)
}

// MultiOrgRuleLister is optionally implemented by RuleRepository backends
// so Evaluator can evaluate alert rules across all active organizations
// with strict per-org host/certificate isolation.
type MultiOrgRuleLister interface {
	ListAllRules(ctx context.Context) ([]AlertRule, error)
}

// HostSnapshot is a point-in-time read-only view of a host's health and resource usage.
type HostSnapshot struct {
	OrgID       string
	ServerID    string
	ServerName  string
	GroupID     string
	Mode        string // "agent" | "ssh"
	Online      bool
	CPUValid    bool
	CPUPercent  float64
	MemValid    bool
	MemPercent  float64
	DiskValid   bool
	DiskPercent float64
	LoadValid   bool
	Load1       float64
}

// SSLCertSnapshot is a point-in-time read-only view of a site's SSL certificate expiry.
type SSLCertSnapshot struct {
	OrgID      string
	TargetRef  string
	SiteName   string
	ServerID   string
	ServerName string
	GroupID    string
	Domains    []string
	NotAfter   int64
}

// EvaluationDataSource supplies live snapshots to the periodic alert evaluator.
type EvaluationDataSource interface {
	ListHostSnapshots(ctx context.Context) ([]HostSnapshot, error)
	ListSSLCertSnapshots(ctx context.Context) ([]SSLCertSnapshot, error)
}

// AlertNotification is the rendered payload sent to notification channels.
type AlertNotification struct {
	Rule       AlertRule
	Event      AlertEvent
	IsRecovery bool
	Subject    string
	Text       string
}

// DeliveryResult captures the aggregated delivery outcome across bound channels.
type DeliveryResult struct {
	Status string // sent | failed | no_channel
	Error  string
}

// Notifier dispatches alert or recovery notifications to the configured channels.
type Notifier interface {
	Dispatch(ctx context.Context, channelIDs []string, notification AlertNotification) DeliveryResult
}
