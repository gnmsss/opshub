package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"opshub/internal/server/backup"
)

func TestMySQLRestoreResultUsesRedactedObservation(t *testing.T) {
	for _, tc := range []struct {
		outcome string
		status  int
		ok      bool
	}{
		{backup.MySQLRestoreExitReported, 200, true},
		{backup.MySQLRestoreNotDispatched, 400, false},
		{backup.MySQLRestoreNonzero, 400, false},
		{backup.MySQLRestoreUnknown, 502, false},
	} {
		w := httptest.NewRecorder()
		writeMySQLRestoreObservation(w, 44, tc.outcome)
		var got struct {
			OK       bool   `json:"ok"`
			RecordID int64  `json:"record_id"`
			Outcome  string `json:"restore_outcome"`
			Error    string `json:"error"`
		}
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &got) != nil ||
			got.RecordID != 44 || got.Outcome != tc.outcome || got.OK != tc.ok || (got.Error == "") != tc.ok {
			t.Fatal("unexpected scoped restore response", tc.outcome)
		}
	}
	w := httptest.NewRecorder()
	writeMySQLRestoreObservation(w, 44, "private-substitute-not-an-outcome")
	if w.Code != 502 || w.Body.String() != "{\"ok\":false,\"record_id\":44,\"restore_outcome\":\"unknown\",\"error\":\"数据库恢复结果未确认，可能已有变更，请勿直接重试\"}\n" {
		t.Fatal("unrecognized result should be replaced with bounded unknown")
	}
}
