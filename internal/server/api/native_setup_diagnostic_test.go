package api

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"opshub/internal/server/web"
	"strings"
	"testing"
)

func TestNativeSetupDoneSafeDiagnostic(t *testing.T) {
	d := &web.NativeSetupDiagnostic{SchemaVersion: 1, Stage: "validation", Outcome: "needs_review", Directories: "acknowledged", CommonConfig: "acknowledged", Validation: "unknown", EnvironmentSave: "not_attempted"}
	w := httptest.NewRecorder()
	setupEnvDone(newNDJSON(w), "synthetic", "native", d)
	var got struct {
		Type       string                     `json:"type"`
		OK         bool                       `json:"ok"`
		Diagnostic *web.NativeSetupDiagnostic `json:"setup_diagnostic"`
	}
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || got.OK || got.Type != "done" || got.Diagnostic == nil || *got.Diagnostic != *d {
		t.Fatal(w.Body.String())
	}
	if strings.Contains(w.Body.String(), "已恢复") {
		t.Fatal("false rollback")
	}
	for _, mode := range []string{"native", "docker"} {
		w = httptest.NewRecorder()
		setupEnvDone(newNDJSON(w), "synthetic", mode, errors.New("PRIVATE_PAYLOAD"))
		if mode == "native" && strings.Contains(w.Body.String(), "PRIVATE_PAYLOAD") {
			t.Fatal("native error leaked")
		}
		if strings.Contains(w.Body.String(), "setup_diagnostic") {
			t.Fatal("fabricated diagnostic")
		}
	}
	w = httptest.NewRecorder()
	setupEnvDone(newNDJSON(w), "synthetic", "native", nil)
	if !strings.Contains(w.Body.String(), `"ok":true`) || strings.Contains(w.Body.String(), "setup_diagnostic") {
		t.Fatal("changed success")
	}
}
