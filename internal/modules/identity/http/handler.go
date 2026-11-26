// Package http exposes HTTP handlers and panel security middlewares for
// OpsHub's identity bounded context.
package http

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	auditdomain "opshub/internal/modules/audit/domain"
	entitlementhttp "opshub/internal/modules/entitlement/http"
	"opshub/internal/modules/identity/app"
	"opshub/internal/modules/identity/domain"
	"opshub/internal/platform/httpkit"
)

const EntryPathCookieName = "opshub_entry"

// Handler serves identity HTTP endpoints.
type Handler struct {
	svc      *app.Service
	clientIP func(*http.Request) string
}

// NewHandler creates an HTTP handler backed by svc.
func NewHandler(svc *app.Service) *Handler {
	return &Handler{svc: svc, clientIP: ClientIP}
}

// WithClientIP configures a custom request client IP extractor (e.g. trusted-proxy-aware).
func (h *Handler) WithClientIP(fn func(*http.Request) string) *Handler {
	if fn != nil {
		h.clientIP = fn
	}
	return h
}

func (h *Handler) requestClientIP(r *http.Request) string {
	if h != nil && h.clientIP != nil {
		return h.clientIP(r)
	}
	return ClientIP(r)
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		httpkit.WriteError(w, r, httpkit.ValidationError("content-type must be application/json", nil))
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid JSON request body", nil))
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		httpkit.WriteError(w, r, httpkit.ValidationError("unexpected trailing data in request body", nil))
		return false
	}
	return true
}

func writeDomainError(w http.ResponseWriter, r *http.Request, err error) {
	if entitlementhttp.WriteQuotaError(w, r, err) {
		return
	}
	var appErr *app.ApprovalRequiredError
	if errors.As(err, &appErr) {
		httpkit.WriteError(w, r, httpkit.ApprovalRequired(appErr.Decision.ProposalID, appErr.Error(), map[string]any{
			"approvers_required": appErr.Decision.ApproversRequired,
		}))
		return
	}
	var valErr *domain.ValidationError
	if errors.As(err, &valErr) {
		httpkit.WriteError(w, r, httpkit.ValidationError(valErr.Message, valErr.Details))
		return
	}
	switch {
	case errors.Is(err, domain.ErrForbidden):
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
	case errors.Is(err, domain.ErrUnauthorized):
		httpkit.WriteError(w, r, httpkit.Unauthorized("invalid credentials"))
	case errors.Is(err, domain.ErrMFARequired):
		httpkit.WriteError(w, r, httpkit.MFARequired("two-factor authentication code required"))
	case errors.Is(err, domain.ErrInvalidMFACode):
		httpkit.WriteError(w, r, httpkit.InvalidMFACode("invalid two-factor authentication code"))
	case errors.Is(err, domain.ErrNotFound):
		httpkit.WriteError(w, r, httpkit.NotFound("resource not found"))
	case errors.Is(err, auditdomain.ErrMaintenanceWindowPending):
		httpkit.WriteError(w, r, httpkit.Conflict(err.Error(), map[string]any{"reason": "maintenance_window_pending"}))
	case errors.Is(err, domain.ErrConflict):
		httpkit.WriteError(w, r, httpkit.Conflict("resource already exists or conflicts with current state", nil))
	case errors.Is(err, domain.ErrSelfAction):
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
	case errors.Is(err, domain.ErrLastOwner):
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
	default:
		httpkit.WriteError(w, r, httpkit.InternalError("internal error"))
	}
}

// ClientIP extracts the remote IP address without port.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// ---- Multi-user CRUD ----

func (h *Handler) ListUsers(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	users, err := h.svc.ListUsers(r.Context(), actor)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (h *Handler) CreateUser(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	var req struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
		Password    string `json:"password"`
		Role        string `json:"role"`
		Status      string `json:"status"`
	}
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	u, err := h.svc.CreateUser(r.Context(), actor, domain.CreateUserInput{
		OrgID:       actor.OrgID,
		Username:    req.Username,
		DisplayName: req.DisplayName,
		Email:       req.Email,
		Password:    req.Password,
		Role:        req.Role,
		Status:      req.Status,
	})
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusCreated, u)
}

func (h *Handler) UpdateUser(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid user id", map[string]any{"field": "id"}))
		return
	}
	var req struct {
		DisplayName *string `json:"display_name"`
		Email       *string `json:"email"`
		Role        *string `json:"role"`
		Status      *string `json:"status"`
		Password    *string `json:"password"`
	}
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	u, err := h.svc.UpdateUser(r.Context(), actor, id, domain.UpdateUserInput{
		DisplayName: req.DisplayName,
		Email:       req.Email,
		Role:        req.Role,
		Status:      req.Status,
		Password:    req.Password,
	})
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, u)
}

func (h *Handler) DeleteUser(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid user id", map[string]any{"field": "id"}))
		return
	}
	if err := h.svc.DeleteUser(r.Context(), actor, id); err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- TOTP 2FA ----

func (h *Handler) MFASetup(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	res, err := h.svc.BeginMFASetup(r.Context(), actor.UserID)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) MFAVerify(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	var req struct {
		Code     string `json:"code"`
		TOTPCode string `json:"totp_code"`
	}
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	code := strings.TrimSpace(req.Code)
	if code == "" {
		code = strings.TrimSpace(req.TOTPCode)
	}
	res, err := h.svc.VerifyMFASetup(r.Context(), actor.UserID, code)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) MFADisable(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	var req struct {
		Password     string `json:"password"`
		Code         string `json:"code"`
		TOTPCode     string `json:"totp_code"`
		RecoveryCode string `json:"recovery_code"`
	}
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	code := strings.TrimSpace(req.Code)
	if code == "" {
		code = strings.TrimSpace(req.TOTPCode)
	}
	if code == "" {
		code = strings.TrimSpace(req.RecoveryCode)
	}
	if err := h.svc.DisableMFA(r.Context(), actor.UserID, req.Password, code); err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true, "enabled": false})
}

// ---- Panel Security Settings ----

func (h *Handler) GetSecuritySettings(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	sec, err := h.svc.GetSecuritySettings(r.Context(), actor)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, sec)
}

func (h *Handler) UpdateSecuritySettings(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	var req domain.UpdateSecurityInput
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	sec, err := h.svc.UpdateSecuritySettings(r.Context(), actor, h.requestClientIP(r), req)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, sec)
}

// ---- Online Sessions ----

func (h *Handler) ListSessions(w http.ResponseWriter, r *http.Request, actor domain.Actor, currentTokenHash string) {
	sessions, err := h.svc.ListSessions(r.Context(), actor.UserID, currentTokenHash)
	if err != nil {
		writeDomainError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (h *Handler) RevokeSession(w http.ResponseWriter, r *http.Request, actor domain.Actor) {
	id := r.PathValue("id")
	if err := h.svc.RevokeSession(r.Context(), actor.UserID, id); err != nil {
		writeDomainError(w, r, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- Panel Security Middlewares ----

func isAgentInstallPath(p string) bool {
	return p == "/install.sh" || strings.HasPrefix(p, "/download/")
}

// EntryCookieToken derives the cookie value bound to entryPath.
func EntryCookieToken(entryPath string) string {
	sum := sha256.Sum256([]byte("opshub:entry-path:v1:" + entryPath))
	return hex.EncodeToString(sum[:16])
}

// SecurityMiddleware enforces both the configured CIDR IP allowlist on /api/*
// (and panel paths, exempting agent install downloads) and the custom security
// entry path for unauthenticated requests.
func SecurityMiddleware(svc *app.Service, hasValidSession func(*http.Request) bool) func(http.Handler) http.Handler {
	return SecurityMiddlewareWithClientIP(svc, hasValidSession, ClientIP)
}

// SecurityMiddlewareWithClientIP is like SecurityMiddleware but uses clientIPFn
// (for example, a TrustedProxies-aware extractor) to determine the caller IP.
func SecurityMiddlewareWithClientIP(svc *app.Service, hasValidSession func(*http.Request) bool, clientIPFn func(*http.Request) string) func(http.Handler) http.Handler {
	if clientIPFn == nil {
		clientIPFn = ClientIP
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if svc == nil || isAgentInstallPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			sec, err := svc.CurrentSecuritySettings(r.Context())
			if err != nil {
				httpkit.WriteError(w, r, httpkit.InternalError("security policy unavailable"))
				return
			}

			// 1. IP Allowlist enforcement on /api/* and panel endpoints.
			if len(sec.IPAllowlist) > 0 {
				if !domain.IPAllowed(clientIPFn(r), sec.IPAllowlist) {
					if strings.HasPrefix(r.URL.Path, "/api/") {
						httpkit.WriteError(w, r, httpkit.Forbidden("access denied by panel IP allowlist"))
					} else {
						http.Error(w, "forbidden", http.StatusForbidden)
					}
					return
				}
			}

			// 2. Custom security entry path enforcement.
			if sec.EntryPath != "" {
				p := r.URL.Path
				wantToken := EntryCookieToken(sec.EntryPath)
				if p == sec.EntryPath || p == sec.EntryPath+"/" {
					http.SetCookie(w, &http.Cookie{
						Name:     EntryPathCookieName,
						Value:    wantToken,
						Path:     "/",
						HttpOnly: true,
						Secure:   isHTTPS(r),
						SameSite: http.SameSiteLaxMode,
						MaxAge:   86400,
					})
					http.Redirect(w, r, "/login", http.StatusFound)
					return
				}

				entryOK := false
				if c, err := r.Cookie(EntryPathCookieName); err == nil {
					if subtle.ConstantTimeCompare([]byte(c.Value), []byte(wantToken)) == 1 {
						entryOK = true
					}
				}
				if !entryOK && (hasValidSession == nil || !hasValidSession(r)) {
					if strings.HasPrefix(p, "/api/") {
						httpkit.WriteError(w, r, httpkit.NotFound("not found"))
					} else {
						http.NotFound(w, r)
					}
					return
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}
