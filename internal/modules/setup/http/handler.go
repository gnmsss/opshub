package http

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"path"
	"strings"

	entitlementdomain "opshub/internal/modules/entitlement/domain"
	setupapp "opshub/internal/modules/setup/app"
	setupdomain "opshub/internal/modules/setup/domain"
	"opshub/internal/platform/httpkit"
)

const SetupTokenHeader = "X-Setup-Token"

// HandlerOptions configures the Setup Mode HTTP mux.
type HandlerOptions struct {
	WebFS    fs.FS
	ClientIP func(r *http.Request) string
}

// Handler serves OpsHub's Setup Mode HTTP endpoints.
type Handler struct {
	svc      *setupapp.Service
	webFS    fs.FS
	clientIP func(r *http.Request) string
}

// NewHandler constructs a Setup Mode HTTP Handler.
func NewHandler(svc *setupapp.Service, opts HandlerOptions) *Handler {
	ipFn := opts.ClientIP
	if ipFn == nil {
		ipFn = defaultClientIP
	}
	return &Handler{
		svc:      svc,
		webFS:    opts.WebFS,
		clientIP: ipFn,
	}
}

func defaultClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

// Routes returns the complete Setup Mode http.Handler with request ID and
// security headers applied. Only static SPA assets, GET /api/public/bootstrap,
// and /api/public/setup/* are permitted; all other /api/* (including /api/version)
// return 503 SETUP_REQUIRED.
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/public/bootstrap", h.handleBootstrap)
	mux.HandleFunc("POST /api/public/setup/test-db", h.handleTestDB)
	mux.HandleFunc("POST /api/public/setup/complete", h.handleComplete)
	mux.HandleFunc("/api/public/setup/", h.handleSetupFallback)
	mux.HandleFunc("/api/", h.handleAPIBlocked)
	mux.Handle("/", h.spa())
	return httpkit.RequestIDMiddleware(securityHeaders(mux))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := w.Header()
		hdr.Set("X-Content-Type-Options", "nosniff")
		hdr.Set("X-Frame-Options", "DENY")
		hdr.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	ed := entitlementdomain.EditionCE
	if strings.EqualFold(h.svc.Edition(), "ee") {
		ed = entitlementdomain.EditionEE
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, entitlementdomain.PublicBootstrap{
		BuildEdition:       ed,
		BrandName:          "OpsHub",
		Edition:            ed,
		DefaultTheme:       "dark",
		AuthProviders:      []string{"local"},
		SetupRequired:      !h.svc.IsCompleted(),
		SupportedDBDrivers: setupdomain.SupportedDBDrivers(),
	})
}

func (h *Handler) requireSetupToken(w http.ResponseWriter, r *http.Request) bool {
	if h.svc.IsCompleted() {
		httpkit.WriteError(w, r, httpkit.SetupAlreadyCompleted("server setup has already been completed"))
		return false
	}
	token := r.Header.Get(SetupTokenHeader)
	err := h.svc.VerifyToken(h.clientIP(r), token)
	if err == nil {
		return true
	}
	switch {
	case errors.Is(err, setupdomain.ErrSetupAlreadyCompleted):
		httpkit.WriteError(w, r, httpkit.SetupAlreadyCompleted("server setup has already been completed"))
	case errors.Is(err, setupdomain.ErrSetupRateLimited):
		httpkit.WriteError(w, r, httpkit.RateLimited("too many failed setup token attempts; try again in 10 minutes"))
	default:
		httpkit.WriteError(w, r, httpkit.SetupTokenInvalid("invalid or missing X-Setup-Token"))
	}
	return false
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return &setupdomain.ValidationError{Message: "content-type must be application/json"}
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return &setupdomain.ValidationError{Message: "invalid JSON request payload"}
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return &setupdomain.ValidationError{Message: "unexpected trailing data in JSON body"}
	}
	return nil
}

func (h *Handler) writeSetupError(w http.ResponseWriter, r *http.Request, err error) {
	var ve *setupdomain.ValidationError
	var ne *setupdomain.DBNotEmptyError
	switch {
	case errors.Is(err, setupdomain.ErrSetupAlreadyCompleted):
		httpkit.WriteError(w, r, httpkit.SetupAlreadyCompleted("server setup has already been completed"))
	case errors.Is(err, setupdomain.ErrSetupRateLimited):
		httpkit.WriteError(w, r, httpkit.RateLimited("too many failed setup token attempts; try again in 10 minutes"))
	case errors.Is(err, setupdomain.ErrSetupTokenInvalid):
		httpkit.WriteError(w, r, httpkit.SetupTokenInvalid("invalid or missing X-Setup-Token"))
	case errors.Is(err, setupdomain.ErrSecretKeyMismatch):
		httpkit.WriteError(w, r, httpkit.SecretKeyMismatch("current master key (secret.key / OPSHUB_SECRET_KEY) cannot decrypt existing encrypted records in target database; configure the original OPSHUB_SECRET_KEY or copy the original secret.key before adopting"))
	case errors.As(err, &ne):
		httpkit.WriteError(w, r, httpkit.SetupDBNotEmpty(ne.Error(), ne.ExistingUsersCount))
	case errors.As(err, &ve):
		var details map[string]any
		if ve.Field != "" {
			details = map[string]any{"field": ve.Field}
		}
		httpkit.WriteError(w, r, httpkit.ValidationError(ve.Message, details))
	default:
		httpkit.WriteError(w, r, httpkit.InternalError(err.Error()))
	}
}

func (h *Handler) handleTestDB(w http.ResponseWriter, r *http.Request) {
	if !h.requireSetupToken(w, r) {
		return
	}
	var req setupdomain.DBConfigInput
	if err := decodeStrictJSON(w, r, &req); err != nil {
		h.writeSetupError(w, r, err)
		return
	}
	res, err := h.svc.TestDB(r.Context(), req)
	if err != nil {
		h.writeSetupError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) handleComplete(w http.ResponseWriter, r *http.Request) {
	if !h.requireSetupToken(w, r) {
		return
	}
	var req setupdomain.CompleteRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		h.writeSetupError(w, r, err)
		return
	}
	res, err := h.svc.Complete(r.Context(), req)
	if err != nil {
		h.writeSetupError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) handleSetupFallback(w http.ResponseWriter, r *http.Request) {
	if h.svc.IsCompleted() {
		httpkit.WriteError(w, r, httpkit.SetupAlreadyCompleted("server setup has already been completed"))
		return
	}
	httpkit.WriteError(w, r, httpkit.NotFound("setup endpoint not found"))
}

func (h *Handler) handleAPIBlocked(w http.ResponseWriter, r *http.Request) {
	httpkit.WriteError(w, r, httpkit.SetupRequired("OpsHub is waiting for initial setup via /setup"))
}

func (h *Handler) spa() http.Handler {
	if h.webFS == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "web UI not built; run `make web`", http.StatusNotFound)
		})
	}
	files := http.FileServerFS(h.webFS)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(h.webFS, p); err != nil {
			r = r.Clone(r.Context())
			r.URL.Path = "/"
			p = "index.html"
		}
		if strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}
