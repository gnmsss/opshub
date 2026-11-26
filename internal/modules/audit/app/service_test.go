package app

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"opshub/internal/modules/audit/domain"
)

type stubAuditRepo struct {
	events []domain.AuditEvent
}

func (s *stubAuditRepo) Query(_ context.Context, _ domain.AuditFilter) (*domain.AuditPage, error) {
	return &domain.AuditPage{Entries: s.events}, nil
}

func (s *stubAuditRepo) Export(_ context.Context, _ domain.AuditFilter, _ int) ([]domain.AuditEvent, error) {
	return s.events, nil
}

func TestSanitizeCSVCellPreventsFormulaInjection(t *testing.T) {
	cases := map[string]string{
		"=CMD|' /C calc'!A0": "'=CMD|' /C calc'!A0",
		"+1+1":               "'+1+1",
		"-2+3":               "'-2+3",
		"@SUM(A1:A2)":        "'@SUM(A1:A2)",
		"\t=1+1":             "'\t=1+1",
		"\r=1+1":             "'\r=1+1",
		"  =HYPERLINK()":     "'  =HYPERLINK()",
		"normal-value":       "normal-value",
		"POST /api/users":    "POST /api/users",
		"":                   "",
	}
	for in, want := range cases {
		if got := SanitizeCSVCell(in); got != want {
			t.Fatalf("SanitizeCSVCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExportCSVAndJSON(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	repo := &stubAuditRepo{
		events: []domain.AuditEvent{
			{
				ID:         "10",
				OrgID:      "default",
				ActorID:    "1",
				Username:   "=evil",
				Module:     "identity",
				Action:     "POST /api/users",
				Target:     "+target",
				ClientIP:   "127.0.0.1",
				RequestID:  "req-123",
				HTTPStatus: 201,
				Outcome:    "response_recorded",
				CreatedAt:  now,
				FinishedAt: now.Add(time.Second),
			},
		},
	}
	svc := NewService(repo, nil)

	var csvBuf bytes.Buffer
	if err := svc.ExportCSV(context.Background(), domain.AuditFilter{}, &csvBuf); err != nil {
		t.Fatalf("ExportCSV: %v", err)
	}
	rawCSV := csvBuf.Bytes()
	utf8BOM := []byte{0xEF, 0xBB, 0xBF}
	if !bytes.HasPrefix(rawCSV, utf8BOM) {
		t.Fatalf("ExportCSV must start with UTF-8 BOM (0xEF 0xBB 0xBF), got prefix %x", rawCSV[:min(len(rawCSV), 8)])
	}
	records, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(rawCSV, utf8BOM))).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 CSV rows (header+1), got %d", len(records))
	}
	if records[0][0] != "id" {
		t.Fatalf("expected first header column 'id', got %q", records[0][0])
	}
	// username column (index 5) and target column (index 8) must be formula-neutralized.
	if records[1][5] != "'=evil" || records[1][8] != "'+target" {
		t.Fatalf("CSV formula escaping failed: row=%v", records[1])
	}

	var jsonBuf bytes.Buffer
	if err := svc.ExportJSON(context.Background(), domain.AuditFilter{}, &jsonBuf); err != nil {
		t.Fatalf("ExportJSON: %v", err)
	}
	var payload struct {
		Count   int                 `json:"count"`
		Entries []domain.AuditEvent `json:"entries"`
	}
	if err := json.Unmarshal(jsonBuf.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal export JSON: %v", err)
	}
	if payload.Count != 1 || len(payload.Entries) != 1 || !strings.EqualFold(payload.Entries[0].RequestID, "req-123") {
		t.Fatalf("unexpected JSON export: %+v", payload)
	}
}
