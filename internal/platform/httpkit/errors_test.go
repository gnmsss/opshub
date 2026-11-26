package httpkit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestErrorConstructorsAndEnvelope(t *testing.T) {
	cases := []struct {
		name       string
		err        *APIError
		wantStatus int
		wantCode   string
		upgrade    bool
	}{
		{"quota", QuotaExceeded("managed_hosts", 3, 3, "ce", "limit reached"), http.StatusForbidden, CodeQuotaExceeded, true},
		{"ee", FeatureRequiresEE("approval_gate", "ce", "requires ee"), http.StatusForbidden, CodeFeatureRequiresEE, true},
		{"forbidden", Forbidden("denied"), http.StatusForbidden, CodeForbidden, false},
		{"approval", ApprovalRequired("prop-1", "pending approval", nil), http.StatusAccepted, CodeApprovalRequired, false},
		{"mfa_req", MFARequired("2fa required"), http.StatusUnauthorized, CodeMFARequired, false},
		{"mfa_bad", InvalidMFACode("bad totp"), http.StatusUnauthorized, CodeInvalidMFACode, false},
		{"conflict", Conflict("stale revision", map[string]any{"rev": 2}), http.StatusConflict, CodeConflict, false},
		{"validation", ValidationError("invalid payload", map[string]any{"field": "token"}), http.StatusUnprocessableEntity, CodeValidationError, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/test", nil)
			req = req.WithContext(WithRequestID(req.Context(), "req-test-123"))
			rec := httptest.NewRecorder()
			WriteError(rec, req, tc.err)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status=%d want %d", rec.Code, tc.wantStatus)
			}
			var env ErrorEnvelope
			if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
				t.Fatalf("unmarshal envelope: %v", err)
			}
			if env.Error.Code != tc.wantCode {
				t.Fatalf("code=%q want %q", env.Error.Code, tc.wantCode)
			}
			if env.Error.UpgradeRequired != tc.upgrade {
				t.Fatalf("upgrade_required=%v want %v", env.Error.UpgradeRequired, tc.upgrade)
			}
			if env.Error.RequestID != "req-test-123" {
				t.Fatalf("request_id=%q want req-test-123", env.Error.RequestID)
			}
		})
	}
}

func TestRequestIDMiddleware(t *testing.T) {
	var seen string
	h := RequestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = RequestIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	// Missing header generates a valid ID and echoes it.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if !IsValidRequestID(seen) || rec.Header().Get(RequestIDHeader) != seen {
		t.Fatalf("expected generated request id, got ctx=%q header=%q", seen, rec.Header().Get(RequestIDHeader))
	}

	// Valid incoming header is preserved and echoed.
	reqValid := httptest.NewRequest(http.MethodGet, "/", nil)
	reqValid.Header.Set(RequestIDHeader, "req_2026.11-abcXYZ")
	recValid := httptest.NewRecorder()
	h.ServeHTTP(recValid, reqValid)
	if seen != "req_2026.11-abcXYZ" || recValid.Header().Get(RequestIDHeader) != "req_2026.11-abcXYZ" {
		t.Fatalf("expected preserved request id, got ctx=%q header=%q", seen, recValid.Header().Get(RequestIDHeader))
	}

	// Invalid incoming headers are sanitized (regenerated) and echoed.
	badIDs := []string{
		"bad id with spaces",
		"<script>alert(1)</script>",
		"abc/def",
		"abc:def",
		string(make([]byte, 65)),
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	for _, bad := range badIDs {
		reqBad := httptest.NewRequest(http.MethodGet, "/", nil)
		reqBad.Header.Set(RequestIDHeader, bad)
		recBad := httptest.NewRecorder()
		h.ServeHTTP(recBad, reqBad)
		if seen == bad || !IsValidRequestID(seen) || recBad.Header().Get(RequestIDHeader) != seen {
			t.Fatalf("bad request id %q was not regenerated cleanly: ctx=%q header=%q", bad, seen, recBad.Header().Get(RequestIDHeader))
		}
	}
}
