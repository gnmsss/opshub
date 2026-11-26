// Package domain defines the Alerting bounded context's core entities,
// rule validation, built-in recommended rules, and repository/notifier ports.
package domain

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

const DefaultOrgID = "default"

// Supported alert rule metric types.
const (
	MetricCPU           = "cpu"
	MetricMemory        = "memory"
	MetricDisk          = "disk"
	MetricLoad          = "load"
	MetricHostOffline   = "host_offline"
	MetricContainerExit = "container_exit"
	MetricBackupFailed  = "backup_failed"
	MetricSSLExpiring   = "ssl_expiring"
)

// Supported comparison operators.
const (
	OpGT  = "gt"
	OpGTE = "gte"
	OpLT  = "lt"
	OpLTE = "lte"
	OpEQ  = "eq"
)

// Supported alert severities.
const (
	SeverityCritical = "critical"
	SeverityWarning  = "warning"
	SeverityInfo     = "info"
)

// Supported alert event states.
const (
	StateFiring   = "firing"
	StateResolved = "resolved"
)

// Notification delivery outcomes stored on alert_events.
const (
	DeliverySent      = "sent"
	DeliveryFailed    = "failed"
	DeliveryNoChannel = "no_channel"
)

var (
	ErrNotFound         = errors.New("alerting: not found")
	ErrValidation       = errors.New("alerting: validation error")
	ErrBuiltinProtected = errors.New("alerting: built-in rules cannot be deleted")
)

// ValidationError wraps a field-specific validation failure.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("%s: %s", e.Field, e.Message)
	}
	return e.Message
}

func (e *ValidationError) Is(target error) bool {
	return target == ErrValidation
}

// RuleScope restricts a rule to specific server IDs and/or server group IDs.
// Empty slices match all hosts.
type RuleScope struct {
	ServerIDs []string `json:"server_ids,omitempty"`
	GroupIDs  []string `json:"group_ids,omitempty"`
}

// Matches reports whether a host with (serverID, groupID) falls within scope.
func (s RuleScope) Matches(serverID, groupID string) bool {
	if len(s.ServerIDs) > 0 {
		matched := false
		for _, id := range s.ServerIDs {
			if id == serverID {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(s.GroupIDs) > 0 {
		matched := false
		for _, gid := range s.GroupIDs {
			if gid != "" && gid == groupID {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// AlertRule defines an automated alerting rule with debounce, silence, and recovery controls.
type AlertRule struct {
	ID               string    `json:"id"`
	OrgID            string    `json:"org_id"`
	Name             string    `json:"name"`
	MetricType       string    `json:"metric_type"`
	Operator         string    `json:"operator"`
	Threshold        float64   `json:"threshold"`
	DurationSeconds  int       `json:"duration_seconds"`
	SilenceSeconds   int       `json:"silence_seconds"`
	Severity         string    `json:"severity"`
	NotifyOnRecovery bool      `json:"notify_on_recovery"`
	ChannelIDs       []string  `json:"channel_ids"`
	Scope            RuleScope `json:"scope"`
	Enabled          bool      `json:"enabled"`
	Builtin          bool      `json:"builtin"`
	CreatedAt        int64     `json:"created_at"`
	UpdatedAt        int64     `json:"updated_at"`
}

// AlertEvent represents a fired or resolved alert instance.
type AlertEvent struct {
	ID             string  `json:"id"`
	OrgID          string  `json:"org_id"`
	RuleID         string  `json:"rule_id"`
	RuleName       string  `json:"rule_name"`
	ServerID       string  `json:"server_id"`
	ServerName     string  `json:"server_name"`
	TargetRef      string  `json:"target_ref"`
	Severity       string  `json:"severity"`
	State          string  `json:"state"`
	CurrentValue   float64 `json:"current_value"`
	ThresholdValue float64 `json:"threshold_value"`
	Message        string  `json:"message"`
	FiredAt        int64   `json:"fired_at"`
	ResolvedAt     int64   `json:"resolved_at"`
	LastNotifiedAt int64   `json:"last_notified_at"`
	DeliveryStatus string  `json:"delivery_status"`
	DeliveryError  string  `json:"delivery_error"`
}

// ActiveAlertCounts summarizes currently firing alerts for dashboard overview KPIs.
type ActiveAlertCounts struct {
	ActiveTotal int `json:"active_total"`
	Critical    int `json:"critical"`
	Warning     int `json:"warning"`
	Info        int `json:"info"`
}

// EventFilter filters GET /api/alerts/events queries.
type EventFilter struct {
	OrgID    string
	State    string
	Severity string
	ServerID string
	Query    string
	Limit    int
}

// ValidMetricType reports whether mt is a supported alert metric type.
func ValidMetricType(mt string) bool {
	switch mt {
	case MetricCPU, MetricMemory, MetricDisk, MetricLoad,
		MetricHostOffline, MetricContainerExit, MetricBackupFailed, MetricSSLExpiring:
		return true
	default:
		return false
	}
}

// ValidOperator reports whether op is a supported comparison operator.
func ValidOperator(op string) bool {
	switch op {
	case OpGT, OpGTE, OpLT, OpLTE, OpEQ:
		return true
	default:
		return false
	}
}

// ValidSeverity reports whether sev is a supported severity level.
func ValidSeverity(sev string) bool {
	switch sev {
	case SeverityCritical, SeverityWarning, SeverityInfo:
		return true
	default:
		return false
	}
}

// ValidState reports whether st is a supported alert event state.
func ValidState(st string) bool {
	return st == StateFiring || st == StateResolved
}

// Compare evaluates value <op> threshold.
func Compare(value, threshold float64, op string) bool {
	if math.IsNaN(value) || math.IsInf(value, 0) || math.IsNaN(threshold) || math.IsInf(threshold, 0) {
		return false
	}
	switch op {
	case OpGT:
		return value > threshold
	case OpGTE:
		return value >= threshold
	case OpLT:
		return value < threshold
	case OpLTE:
		return value <= threshold
	case OpEQ:
		return math.Abs(value-threshold) < 1e-9
	default:
		return false
	}
}

// ValidateRule validates all fields on r and normalizes defaults.
func ValidateRule(r *AlertRule) error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || len(r.Name) > 128 {
		return &ValidationError{Field: "name", Message: "rule name must be 1-128 characters"}
	}
	if !ValidMetricType(r.MetricType) {
		return &ValidationError{Field: "metric_type", Message: "unsupported metric_type"}
	}
	if r.Operator == "" {
		if r.MetricType == MetricSSLExpiring {
			r.Operator = OpLTE
		} else {
			r.Operator = OpGTE
		}
	}
	if !ValidOperator(r.Operator) {
		return &ValidationError{Field: "operator", Message: "operator must be gt, gte, lt, lte, or eq"}
	}
	if math.IsNaN(r.Threshold) || math.IsInf(r.Threshold, 0) {
		return &ValidationError{Field: "threshold", Message: "threshold must be a finite number"}
	}
	if (r.MetricType == MetricCPU || r.MetricType == MetricMemory || r.MetricType == MetricDisk) && (r.Threshold < 0 || r.Threshold > 100) {
		return &ValidationError{Field: "threshold", Message: "percentage threshold must be between 0 and 100"}
	}
	if r.DurationSeconds < 0 || r.DurationSeconds > 86400 {
		return &ValidationError{Field: "duration_seconds", Message: "duration_seconds must be between 0 and 86400"}
	}
	if r.SilenceSeconds < 0 || r.SilenceSeconds > 604800 {
		return &ValidationError{Field: "silence_seconds", Message: "silence_seconds must be between 0 and 604800"}
	}
	if r.Severity == "" {
		r.Severity = SeverityWarning
	}
	if !ValidSeverity(r.Severity) {
		return &ValidationError{Field: "severity", Message: "severity must be critical, warning, or info"}
	}
	if r.OrgID == "" {
		r.OrgID = DefaultOrgID
	}
	if r.ChannelIDs == nil {
		r.ChannelIDs = []string{}
	}
	return nil
}

// BuiltinRules returns the out-of-the-box recommended alert rules seeded on startup.
func BuiltinRules() []AlertRule {
	return []AlertRule{
		{
			ID:               "builtin_cpu_high",
			OrgID:            DefaultOrgID,
			Name:             "CPU 持续高负载",
			MetricType:       MetricCPU,
			Operator:         OpGTE,
			Threshold:        85,
			DurationSeconds:  180,
			SilenceSeconds:   900,
			Severity:         SeverityWarning,
			NotifyOnRecovery: true,
			ChannelIDs:       []string{},
			Enabled:          true,
			Builtin:          true,
		},
		{
			ID:               "builtin_memory_high",
			OrgID:            DefaultOrgID,
			Name:             "内存使用率告警",
			MetricType:       MetricMemory,
			Operator:         OpGTE,
			Threshold:        85,
			DurationSeconds:  180,
			SilenceSeconds:   900,
			Severity:         SeverityWarning,
			NotifyOnRecovery: true,
			ChannelIDs:       []string{},
			Enabled:          true,
			Builtin:          true,
		},
		{
			ID:               "builtin_disk_high",
			OrgID:            DefaultOrgID,
			Name:             "根磁盘空间不足",
			MetricType:       MetricDisk,
			Operator:         OpGTE,
			Threshold:        85,
			DurationSeconds:  60,
			SilenceSeconds:   900,
			Severity:         SeverityCritical,
			NotifyOnRecovery: true,
			ChannelIDs:       []string{},
			Enabled:          true,
			Builtin:          true,
		},
		{
			ID:               "builtin_host_offline",
			OrgID:            DefaultOrgID,
			Name:             "主机离线告警",
			MetricType:       MetricHostOffline,
			Operator:         OpGTE,
			Threshold:        1,
			DurationSeconds:  60,
			SilenceSeconds:   900,
			Severity:         SeverityCritical,
			NotifyOnRecovery: true,
			ChannelIDs:       []string{},
			Enabled:          true,
			Builtin:          true,
		},
		{
			ID:               "builtin_ssl_expiring_14d",
			OrgID:            DefaultOrgID,
			Name:             "SSL 证书 14 天临期",
			MetricType:       MetricSSLExpiring,
			Operator:         OpLTE,
			Threshold:        14,
			DurationSeconds:  0,
			SilenceSeconds:   86400,
			Severity:         SeverityWarning,
			NotifyOnRecovery: true,
			ChannelIDs:       []string{},
			Enabled:          true,
			Builtin:          true,
		},
		{
			ID:               "builtin_ssl_expiring_7d",
			OrgID:            DefaultOrgID,
			Name:             "SSL 证书 7 天临期",
			MetricType:       MetricSSLExpiring,
			Operator:         OpLTE,
			Threshold:        7,
			DurationSeconds:  0,
			SilenceSeconds:   43200,
			Severity:         SeverityCritical,
			NotifyOnRecovery: true,
			ChannelIDs:       []string{},
			Enabled:          true,
			Builtin:          true,
		},
		{
			ID:               "builtin_backup_failed",
			OrgID:            DefaultOrgID,
			Name:             "备份任务失败",
			MetricType:       MetricBackupFailed,
			Operator:         OpGTE,
			Threshold:        1,
			DurationSeconds:  0,
			SilenceSeconds:   900,
			Severity:         SeverityCritical,
			NotifyOnRecovery: false,
			ChannelIDs:       []string{},
			Enabled:          true,
			Builtin:          true,
		},
		{
			ID:               "builtin_container_exit",
			OrgID:            DefaultOrgID,
			Name:             "容器异常退出",
			MetricType:       MetricContainerExit,
			Operator:         OpGTE,
			Threshold:        1,
			DurationSeconds:  0,
			SilenceSeconds:   900,
			Severity:         SeverityWarning,
			NotifyOnRecovery: false,
			ChannelIDs:       []string{},
			Enabled:          true,
			Builtin:          true,
		},
	}
}
