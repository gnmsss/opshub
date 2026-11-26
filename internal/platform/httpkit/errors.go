// Package httpkit implements OpsHub 1.0's unified JSON error envelope,
// standard error constructors, and request-id middleware helpers.
package httpkit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
)

const RequestIDHeader = "X-Request-Id"

var validRequestIDRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

// Standard machine-readable error codes frozen by the OpsHub 1.0 architecture.
const (
	CodeQuotaExceeded            = "QUOTA_EXCEEDED"
	CodeFeatureRequiresEE        = "FEATURE_REQUIRES_EE"
	CodeForbidden                = "FORBIDDEN"
	CodeSoDSelfApprovalForbidden = "SOD_SELF_APPROVAL_FORBIDDEN"
	CodeApprovalRequired         = "APPROVAL_REQUIRED"
	CodeAgentReconnecting        = "AGENT_RECONNECTING"
	CodeMFARequired              = "MFA_REQUIRED"
	CodeInvalidMFACode   = "INVALID_MFA_CODE"
	CodeConflict         = "CONFLICT"
	CodeValidationError  = "VALIDATION_ERROR"
	CodeUnauthorized          = "UNAUTHORIZED"
	CodeNotFound              = "NOT_FOUND"
	CodeInternalError         = "INTERNAL_ERROR"
	CodeSetupRequired         = "SETUP_REQUIRED"
	CodeSetupTokenInvalid     = "SETUP_TOKEN_INVALID"
	CodeSetupAlreadyCompleted = "SETUP_ALREADY_COMPLETED"
	CodeSetupDBNotEmpty       = "SETUP_DB_NOT_EMPTY"
	CodeSecretKeyMismatch     = "SECRET_KEY_MISMATCH"
	CodeRateLimited           = "RATE_LIMITED"
	CodeSystemUpgrading       = "SYSTEM_UPGRADING"
	CodeUpgradeSignatureInvalid = "UPGRADE_SIGNATURE_INVALID"
	CodeUpgradeEditionMismatch  = "UPGRADE_EDITION_MISMATCH"
	CodeUpgradePubkeyMismatch   = "UPGRADE_PUBKEY_MISMATCH"
	CodeUpgradePreflightFailed  = "UPGRADE_PREFLIGHT_FAILED"
	CodeUpgradeInProgress       = "UPGRADE_IN_PROGRESS"
)

// ErrorDetail is the structured body inside {"error": ...}.
type ErrorDetail struct {
	Code            string         `json:"code"`
	Message         string         `json:"message"`
	Resource        string         `json:"resource,omitempty"`
	Used            *int           `json:"used,omitempty"`
	Limit           *int           `json:"limit,omitempty"`
	Edition         string         `json:"edition,omitempty"`
	UpgradeRequired bool           `json:"upgrade_required,omitempty"`
	RequestID       string         `json:"request_id,omitempty"`
	Details         map[string]any `json:"details,omitempty"`
}

// ErrorEnvelope is the top-level error JSON payload.
type ErrorEnvelope struct {
	Error ErrorDetail `json:"error"`
}

// APIError wraps an HTTP status code and structured ErrorDetail.
type APIError struct {
	Status int
	Detail ErrorDetail
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	return e.Detail.Code + ": " + e.Detail.Message
}

func intPtr(v int) *int { return &v }

// QuotaExceeded returns a 403 Forbidden error for CE/EE quota enforcement.
func QuotaExceeded(resource string, used, limit int, edition, message string) *APIError {
	return &APIError{
		Status: http.StatusForbidden,
		Detail: ErrorDetail{
			Code:            CodeQuotaExceeded,
			Message:         message,
			Resource:        resource,
			Used:            intPtr(used),
			Limit:           intPtr(limit),
			Edition:         edition,
			UpgradeRequired: true,
		},
	}
}

// FeatureRequiresEE returns a 403 Forbidden error when a CE instance invokes an EE-only capability.
func FeatureRequiresEE(feature, edition, message string) *APIError {
	details := map[string]any{}
	if feature != "" {
		details["feature"] = feature
	}
	return &APIError{
		Status: http.StatusForbidden,
		Detail: ErrorDetail{
			Code:            CodeFeatureRequiresEE,
			Message:         message,
			Edition:         edition,
			UpgradeRequired: true,
			Details:         details,
		},
	}
}

// Forbidden returns a 403 Forbidden error.
func Forbidden(message string) *APIError {
	return &APIError{
		Status: http.StatusForbidden,
		Detail: ErrorDetail{Code: CodeForbidden, Message: message},
	}
}

// SoDSelfApprovalForbidden returns a 403 Forbidden error when a requester
// attempts to approve their own ChangeGate proposal (Separation of Duties).
func SoDSelfApprovalForbidden(message string) *APIError {
	if message == "" {
		message = "separation of duties forbids approving your own change proposal"
	}
	return &APIError{
		Status: http.StatusForbidden,
		Detail: ErrorDetail{Code: CodeSoDSelfApprovalForbidden, Message: message},
	}
}

// AgentReconnecting returns a 503 Service Unavailable error when a peer-forwarded
// request (X-OpsHub-Hop: 1) arrives on a replica where the target agent is no longer attached.
func AgentReconnecting(message string) *APIError {
	if message == "" {
		message = "agent is reconnecting to control plane; retry shortly"
	}
	return &APIError{
		Status: http.StatusServiceUnavailable,
		Detail: ErrorDetail{Code: CodeAgentReconnecting, Message: message},
	}
}

// ApprovalRequired returns a 202 Accepted response indicating an EE ChangeGate approval workflow was created.
func ApprovalRequired(proposalID, message string, details map[string]any) *APIError {
	d := map[string]any{
		"status": "pending_approval",
	}
	for k, v := range details {
		d[k] = v
	}
	if proposalID != "" {
		d["proposal_id"] = proposalID
	}
	return &APIError{
		Status: http.StatusAccepted,
		Detail: ErrorDetail{
			Code:    CodeApprovalRequired,
			Message: message,
			Details: d,
		},
	}
}

// MFARequired returns a 401 Unauthorized error when TOTP/2FA verification is required.
func MFARequired(message string) *APIError {
	return &APIError{
		Status: http.StatusUnauthorized,
		Detail: ErrorDetail{Code: CodeMFARequired, Message: message},
	}
}

// InvalidMFACode returns a 401 Unauthorized error when a submitted MFA code is invalid.
func InvalidMFACode(message string) *APIError {
	return &APIError{
		Status: http.StatusUnauthorized,
		Detail: ErrorDetail{Code: CodeInvalidMFACode, Message: message},
	}
}

// Conflict returns a 409 Conflict error.
func Conflict(message string, details map[string]any) *APIError {
	return &APIError{
		Status: http.StatusConflict,
		Detail: ErrorDetail{Code: CodeConflict, Message: message, Details: details},
	}
}

// ValidationError returns a 422 Unprocessable Entity error.
func ValidationError(message string, details map[string]any) *APIError {
	return &APIError{
		Status: http.StatusUnprocessableEntity,
		Detail: ErrorDetail{Code: CodeValidationError, Message: message, Details: details},
	}
}

// Unauthorized returns a 401 Unauthorized error.
func Unauthorized(message string) *APIError {
	return &APIError{
		Status: http.StatusUnauthorized,
		Detail: ErrorDetail{Code: CodeUnauthorized, Message: message},
	}
}

// NotFound returns a 404 Not Found error.
func NotFound(message string) *APIError {
	return &APIError{
		Status: http.StatusNotFound,
		Detail: ErrorDetail{Code: CodeNotFound, Message: message},
	}
}

// InternalError returns a 500 Internal Server Error.
func InternalError(message string) *APIError {
	return &APIError{
		Status: http.StatusInternalServerError,
		Detail: ErrorDetail{Code: CodeInternalError, Message: message},
	}
}

// SetupRequired returns a 503 Service Unavailable error when the server is in Setup Mode.
func SetupRequired(message string) *APIError {
	if message == "" {
		message = "server setup is required before using this endpoint"
	}
	return &APIError{
		Status: http.StatusServiceUnavailable,
		Detail: ErrorDetail{Code: CodeSetupRequired, Message: message},
	}
}

// SetupTokenInvalid returns a 403 Forbidden error for missing or invalid X-Setup-Token.
func SetupTokenInvalid(message string) *APIError {
	if message == "" {
		message = "invalid or missing setup token"
	}
	return &APIError{
		Status: http.StatusForbidden,
		Detail: ErrorDetail{Code: CodeSetupTokenInvalid, Message: message},
	}
}

// SetupAlreadyCompleted returns a 410 Gone error when setup endpoints are called after initialization.
func SetupAlreadyCompleted(message string) *APIError {
	if message == "" {
		message = "server setup has already been completed"
	}
	return &APIError{
		Status: http.StatusGone,
		Detail: ErrorDetail{Code: CodeSetupAlreadyCompleted, Message: message},
	}
}

// SetupDBNotEmpty returns a 409 Conflict error when the target database already contains OpsHub users.
func SetupDBNotEmpty(message string, existingUsers int) *APIError {
	if message == "" {
		message = "target database already contains existing OpsHub users"
	}
	return &APIError{
		Status: http.StatusConflict,
		Detail: ErrorDetail{
			Code:    CodeSetupDBNotEmpty,
			Message: message,
			Details: map[string]any{
				"existing_users_count": existingUsers,
			},
		},
	}
}

// SecretKeyMismatch returns a 422 Unprocessable Entity error when the active
// master key (secret.key / OPSHUB_SECRET_KEY) cannot decrypt existing database ciphertexts.
func SecretKeyMismatch(message string) *APIError {
	if message == "" {
		message = "current master key (secret.key / OPSHUB_SECRET_KEY) cannot decrypt existing encrypted records; sync the original master key before adopting this database"
	}
	return &APIError{
		Status: http.StatusUnprocessableEntity,
		Detail: ErrorDetail{Code: CodeSecretKeyMismatch, Message: message},
	}
}

// RateLimited returns a 429 Too Many Requests error.
func RateLimited(message string) *APIError {
	if message == "" {
		message = "too many failed attempts, please try again later"
	}
	return &APIError{
		Status: http.StatusTooManyRequests,
		Detail: ErrorDetail{Code: CodeRateLimited, Message: message},
	}
}

// SystemUpgrading returns a 503 Service Unavailable error when the control-plane
// maintenance write barrier is active during an upgrade.
func SystemUpgrading(message string) *APIError {
	if message == "" {
		message = "control plane is currently upgrading; write operations are temporarily paused"
	}
	return &APIError{
		Status: http.StatusServiceUnavailable,
		Detail: ErrorDetail{Code: CodeSystemUpgrading, Message: message},
	}
}

// UpgradePubkeyMismatch returns a 409 Conflict error when an EE target binary has
// a different built-in Ed25519 License public key fingerprint than the active server.
func UpgradePubkeyMismatch(message, currentFP, stagedFP string) *APIError {
	if message == "" {
		message = "target binary license public key fingerprint differs from the active server"
	}
	return &APIError{
		Status: http.StatusConflict,
		Detail: ErrorDetail{
			Code:    CodeUpgradePubkeyMismatch,
			Message: message,
			Details: map[string]any{
				"current_fingerprint": currentFP,
				"staged_fingerprint":  stagedFP,
			},
		},
	}
}

// UpgradeInProgress returns a 409 Conflict error when another control-plane upgrade is already running.
func UpgradeInProgress(message string) *APIError {
	if message == "" {
		message = "another control-plane upgrade is already in progress"
	}
	return &APIError{
		Status: http.StatusConflict,
		Detail: ErrorDetail{Code: CodeUpgradeInProgress, Message: message},
	}
}

// UpgradeValidationError returns a 422 Unprocessable Entity error with a specific upgrade error code.
func UpgradeValidationError(code, message string, details map[string]any) *APIError {
	if code == "" {
		code = CodeValidationError
	}
	return &APIError{
		Status: http.StatusUnprocessableEntity,
		Detail: ErrorDetail{Code: code, Message: message, Details: details},
	}
}

type requestIDCtxKey struct{}

// WithRequestID stores a request ID in ctx.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDCtxKey{}, id)
}

// RequestIDFromContext extracts a request ID from ctx if present.
func RequestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(requestIDCtxKey{}).(string)
	return id
}

// NewRequestID generates a random 16-byte hex request identifier.
func NewRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "req-fallback"
	}
	return hex.EncodeToString(b[:])
}

// IsValidRequestID reports whether id matches ^[a-zA-Z0-9._-]{1,64}$.
func IsValidRequestID(id string) bool {
	return validRequestIDRe.MatchString(id)
}

// RequestIDMiddleware ensures every HTTP request has a validated request ID in
// context and always echoes X-Request-Id in the response header.
func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(RequestIDHeader)
		if !IsValidRequestID(id) {
			id = NewRequestID()
		}
		w.Header().Set(RequestIDHeader, id)
		next.ServeHTTP(w, r.WithContext(WithRequestID(r.Context(), id)))
	})
}

// WriteJSON encodes v as UTF-8 JSON with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError writes an APIError (or generic error wrapped as INTERNAL_ERROR) using
// the unified error envelope, automatically populating request_id from context or header.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr == nil {
		apiErr = InternalError("internal error")
	}
	detail := apiErr.Detail
	if detail.RequestID == "" {
		if r != nil {
			if id := RequestIDFromContext(r.Context()); IsValidRequestID(id) {
				detail.RequestID = id
			} else if id := r.Header.Get(RequestIDHeader); IsValidRequestID(id) {
				detail.RequestID = id
			}
		}
		if detail.RequestID == "" {
			if id := w.Header().Get(RequestIDHeader); IsValidRequestID(id) {
				detail.RequestID = id
			} else {
				detail.RequestID = NewRequestID()
			}
		}
	}
	if w.Header().Get(RequestIDHeader) == "" {
		w.Header().Set(RequestIDHeader, detail.RequestID)
	}
	WriteJSON(w, apiErr.Status, ErrorEnvelope{Error: detail})
}
