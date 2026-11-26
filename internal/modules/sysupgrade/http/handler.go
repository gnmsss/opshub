// Package http exposes OpsHub's control-plane upgrade & rollback HTTP APIs.
package http

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	upgradeapp "opshub/internal/modules/sysupgrade/app"
	upgradedomain "opshub/internal/modules/sysupgrade/domain"
	"opshub/internal/modules/sysupgrade/infra"
	"opshub/internal/platform/httpkit"
)

// Handler serves the /api/system/upgrade/* endpoints.
type Handler struct {
	svc *upgradeapp.Service
}

// NewHandler constructs a sysupgrade HTTP Handler.
func NewHandler(svc *upgradeapp.Service) *Handler {
	return &Handler{svc: svc}
}

func writeUpgradeErr(w http.ResponseWriter, r *http.Request, err error) {
	var pkErr *upgradedomain.PubkeyMismatchError
	switch {
	case errors.As(err, &pkErr):
		httpkit.WriteError(w, r, httpkit.UpgradePubkeyMismatch(pkErr.Error(), pkErr.CurrentFingerprint, pkErr.StagedFingerprint))
	case errors.Is(err, upgradedomain.ErrUpgradeInProgress):
		httpkit.WriteError(w, r, httpkit.UpgradeInProgress(err.Error()))
	case errors.Is(err, upgradedomain.ErrHaltedStateBlocked):
		httpkit.WriteError(w, r, httpkit.Conflict(err.Error(), map[string]any{"state": upgradedomain.StateRollbackFailedHalted}))
	case errors.Is(err, upgradedomain.ErrSignatureInvalid):
		httpkit.WriteError(w, r, httpkit.UpgradeValidationError(httpkit.CodeUpgradeSignatureInvalid, err.Error(), nil))
	case errors.Is(err, upgradedomain.ErrEditionMismatch):
		httpkit.WriteError(w, r, httpkit.UpgradeValidationError(httpkit.CodeUpgradeEditionMismatch, err.Error(), nil))
	case errors.Is(err, upgradedomain.ErrPreflightFailed):
		httpkit.WriteError(w, r, httpkit.UpgradeValidationError(httpkit.CodeUpgradePreflightFailed, err.Error(), nil))
	case errors.Is(err, upgradedomain.ErrArchMismatch),
		errors.Is(err, upgradedomain.ErrChecksumMismatch),
		errors.Is(err, upgradedomain.ErrBinaryProbeMismatch),
		errors.Is(err, upgradedomain.ErrVersionNotNewer),
		errors.Is(err, upgradedomain.ErrMinVersionNotMet):
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
	default:
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
	}
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		return errors.New("content-type must be application/json")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

// Status handles GET /api/system/upgrade/status.
func (h *Handler) Status(w http.ResponseWriter, r *http.Request) {
	res, err := h.svc.Status(r.Context())
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to load upgrade status"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, res)
}

// History handles GET /api/system/upgrade/history.
func (h *Handler) History(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.History(r.Context())
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to load upgrade history"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"history": items})
}

// Check handles POST /api/system/upgrade/check.
func (h *Handler) Check(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ManifestURL string `json:"manifest_url,omitempty"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	res, err := h.svc.Check(r.Context(), true, req.ManifestURL)
	if err != nil {
		writeUpgradeErr(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func writePubkeyMismatchDetails(
	w http.ResponseWriter,
	r *http.Request,
	pkErr *upgradedomain.PubkeyMismatchError,
	stagedID string,
	manifest *upgradedomain.Manifest,
	verification upgradedomain.VerificationResult,
	preflight upgradedomain.PreflightResult,
) {
	apiErr := httpkit.UpgradePubkeyMismatch(pkErr.Error(), pkErr.CurrentFingerprint, pkErr.StagedFingerprint)
	details := apiErr.Detail.Details
	if details == nil {
		details = map[string]any{
			"current_fingerprint": pkErr.CurrentFingerprint,
			"staged_fingerprint":  pkErr.StagedFingerprint,
		}
	}
	if stagedID != "" {
		details["staged_id"] = stagedID
	}
	if manifest != nil {
		details["manifest"] = manifest
	}
	details["verification"] = verification
	details["preflight"] = preflight
	apiErr.Detail.Details = details
	httpkit.WriteError(w, r, apiErr)
}

// Preflight handles POST /api/system/upgrade/preflight.
func (h *Handler) Preflight(w http.ResponseWriter, r *http.Request) {
	var req upgradedomain.PreflightRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	res, err := h.svc.Preflight(r.Context(), req)
	if err != nil && res == nil {
		writeUpgradeErr(w, r, err)
		return
	}
	if err != nil {
		var pkErr *upgradedomain.PubkeyMismatchError
		if errors.As(err, &pkErr) {
			writePubkeyMismatchDetails(w, r, pkErr, res.StagedID, res.Manifest, res.Verification, res.Preflight)
			return
		}
		writeUpgradeErr(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, res)
}

// Upload handles POST /api/system/upgrade/upload (multipart archive + manifest + sig).
func (h *Handler) Upload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, infra.MaxArchiveBytes+4<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid multipart upload payload", nil))
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	archiveFile, _, err := r.FormFile("package")
	if err != nil {
		archiveFile, _, err = r.FormFile("file")
		if err != nil {
			httpkit.WriteError(w, r, httpkit.ValidationError("missing release package multipart field ('package' or 'file')", nil))
			return
		}
	}
	defer archiveFile.Close()

	var rawManifest, rawSig []byte
	if mf, _, merr := r.FormFile("manifest"); merr == nil {
		rawManifest, _ = io.ReadAll(io.LimitReader(mf, infra.MaxManifestBytes))
		_ = mf.Close()
	} else if mv := r.FormValue("manifest"); mv != "" {
		rawManifest = []byte(mv)
	}
	if sf, _, serr := r.FormFile("signature"); serr == nil {
		rawSig, _ = io.ReadAll(io.LimitReader(sf, infra.MaxSignatureBytes))
		_ = sf.Close()
	} else if sv := r.FormValue("signature"); sv != "" {
		rawSig = []byte(sv)
	}

	allowRot := strings.EqualFold(r.FormValue("allow_pubkey_rotation"), "true") || r.FormValue("allow_pubkey_rotation") == "1"
	confirmPhrase := r.FormValue("confirm_rotation_phrase")

	res, uerr := h.svc.UploadOffline(r.Context(), archiveFile, rawManifest, rawSig, allowRot, confirmPhrase)
	if uerr != nil {
		var pkErr *upgradedomain.PubkeyMismatchError
		if res != nil && errors.As(uerr, &pkErr) {
			writePubkeyMismatchDetails(w, r, pkErr, res.StagedID, res.Manifest, res.Verification, res.Preflight)
			return
		}
		writeUpgradeErr(w, r, uerr)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, res)
}

// Start handles POST /api/system/upgrade/start.
func (h *Handler) Start(w http.ResponseWriter, r *http.Request, actor string) {
	var req upgradedomain.StartRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	st, err := h.svc.Start(r.Context(), req, actor)
	if err != nil {
		writeUpgradeErr(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusAccepted, st)
}

// ResetHalted handles POST /api/system/upgrade/reset-halted.
func (h *Handler) ResetHalted(w http.ResponseWriter, r *http.Request, actor string) {
	var req upgradedomain.ResetHaltedRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	st, err := h.svc.ResetHalted(r.Context(), req, actor)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError(err.Error(), nil))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, st)
}
