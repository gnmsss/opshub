// Package domain defines the core domain models, validation rules, parsers,
// firewall anti-lockout L2 confirmation tokens, and repository/executor ports
// for the HostOps bounded context (systemd, processes/ports, firewall, files).
package domain

import (
	"errors"
	"fmt"
)

var (
	ErrInvalidInput           = errors.New("hostops: invalid input")
	ErrNotFound               = errors.New("hostops: not found")
	ErrForbidden              = errors.New("hostops: forbidden")
	ErrConflict               = errors.New("hostops: conflict")
	ErrPreconditionFailed     = errors.New("hostops: precondition failed")
	ErrResourceExhausted      = errors.New("hostops: resource exhausted")
	ErrTimeout                = errors.New("hostops: operation timed out")
	ErrLockoutConfirmRequired = errors.New("hostops: lockout confirmation required")
	ErrApprovalRequired       = errors.New("hostops: approval required")
	ErrAgentUnavailable       = errors.New("hostops: agent unavailable")
)

// ValidationError carries a human-readable message and structured details.
type ValidationError struct {
	Message string
	Details map[string]any
}

func (e *ValidationError) Error() string {
	return e.Message
}

func (e *ValidationError) Unwrap() error { return ErrInvalidInput }

// ConflictError carries a message and structured conflict metadata (e.g., current ruleset_hash).
type ConflictError struct {
	Message string
	Details map[string]any
}

func (e *ConflictError) Error() string {
	return e.Message
}

func (e *ConflictError) Unwrap() error { return ErrConflict }

// LockoutConfirmRequiredError is returned in Step 1 of CTO Frozen Decision D5
// when a firewall operation threatens SSH or panel port reachability.
type LockoutConfirmRequiredError struct {
	ConfirmToken  string   `json:"confirm_token"`
	ExpiresAt     int64    `json:"expires_at"`
	AffectedPorts []uint32 `json:"affected_ports"`
	Warning       string   `json:"warning"`
	ActionSummary string   `json:"action_summary"`
	RulesetHash   string   `json:"ruleset_hash"`
}

func (e *LockoutConfirmRequiredError) Error() string {
	if e.Warning != "" {
		return e.Warning
	}
	return fmt.Sprintf("lockout confirmation required for ports %v", e.AffectedPorts)
}

func (e *LockoutConfirmRequiredError) Unwrap() error { return ErrLockoutConfirmRequired }

// ApprovalRequiredError is returned when ChangeGate requests an EE approval workflow.
type ApprovalRequiredError struct {
	ProposalID string
	Message    string
	Details    map[string]any
}

func (e *ApprovalRequiredError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return "change approval required"
}

func (e *ApprovalRequiredError) Unwrap() error { return ErrApprovalRequired }
