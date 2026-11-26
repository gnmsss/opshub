// Package app implements OpsHub's audit query and export application service,
// including formula-injection-safe CSV export and structured JSON export.
package app

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"time"

	"opshub/internal/modules/audit/domain"
)

const DefaultMaxExportRows = 10000

// Service orchestrates audit log queries, exports, and recording.
type Service struct {
	repo domain.AuditQueryRepository
	sink domain.AuditSink
}

// NewService creates an audit application Service.
func NewService(repo domain.AuditQueryRepository, sink domain.AuditSink) *Service {
	return &Service{repo: repo, sink: sink}
}

// Query returns a filtered, cursor-paginated page of audit events.
func (s *Service) Query(ctx context.Context, filter domain.AuditFilter) (*domain.AuditPage, error) {
	return s.repo.Query(ctx, filter)
}

// Record stores an audit event via the configured AuditSink if available.
func (s *Service) Record(ctx context.Context, ev domain.AuditEvent) error {
	if s.sink == nil {
		return nil
	}
	if ev.Module == "" {
		ev.Module = DeriveModule(ev.Action)
	}
	return s.sink.Record(ctx, ev)
}

// DeriveModule maps an HTTP route pattern or action name to a canonical OpsHub module.
func DeriveModule(action string) string {
	switch {
	case strings.Contains(action, "/api/auth/"), strings.Contains(action, "/api/users"), strings.HasPrefix(action, "identity."):
		return "identity"
	case strings.Contains(action, "/api/system/"), strings.HasPrefix(action, "system."):
		return "system"
	case strings.Contains(action, "/api/audit"), strings.HasPrefix(action, "audit."):
		return "audit"
	case strings.Contains(action, "/api/servers"), strings.Contains(action, "/api/ssh-servers"), strings.Contains(action, "/api/enroll-tokens"), strings.HasPrefix(action, "node."):
		return "node"
	case strings.Contains(action, "/api/docker"), strings.Contains(action, "/api/apps"), strings.HasPrefix(action, "container."):
		return "container"
	case strings.Contains(action, "/api/sites"), strings.Contains(action, "/api/web"), strings.Contains(action, "/api/settings/acme"), strings.HasPrefix(action, "site."):
		return "site"
	case strings.Contains(action, "/api/db/"), strings.HasPrefix(action, "database."):
		return "database"
	case strings.Contains(action, "/api/backup/"), strings.HasPrefix(action, "backup."):
		return "backup"
	case strings.Contains(action, "/api/notification"), strings.Contains(action, "/api/alerts"), strings.HasPrefix(action, "alerting."):
		return "alerting"
	default:
		return "general"
	}
}

// SanitizeCSVCell neutralizes spreadsheet formula injection (OWASP CSV Injection)
// by prefixing a single quote whenever a cell starts with =, +, -, @, tab, or CR
// (either directly or after leading whitespace).
func SanitizeCSVCell(s string) string {
	if s == "" {
		return ""
	}
	first := s[0]
	if isFormulaTrigger(first) {
		return "'" + s
	}
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed != "" && isFormulaTrigger(trimmed[0]) {
		return "'" + s
	}
	return s
}

func isFormulaTrigger(b byte) bool {
	switch b {
	case '=', '+', '-', '@', '\t', '\r':
		return true
	default:
		return false
	}
}

// ExportCSV streams filtered audit records as formula-injection-safe CSV with a
// UTF-8 BOM prefix so Excel opens Chinese and Unicode text cleanly.
func (s *Service) ExportCSV(ctx context.Context, filter domain.AuditFilter, w io.Writer) error {
	limit := filter.Limit
	if limit <= 0 || limit > DefaultMaxExportRows {
		limit = DefaultMaxExportRows
	}
	events, err := s.repo.Export(ctx, filter, limit)
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	header := []string{
		"id", "created_at", "finished_at", "org_id", "actor_id", "username",
		"module", "action", "target", "client_ip", "request_id", "http_status", "outcome",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, ev := range events {
		created := ""
		if !ev.CreatedAt.IsZero() {
			created = ev.CreatedAt.UTC().Format(time.RFC3339)
		}
		finished := ""
		if !ev.FinishedAt.IsZero() {
			finished = ev.FinishedAt.UTC().Format(time.RFC3339)
		}
		row := []string{
			SanitizeCSVCell(ev.ID),
			SanitizeCSVCell(created),
			SanitizeCSVCell(finished),
			SanitizeCSVCell(ev.OrgID),
			SanitizeCSVCell(ev.ActorID),
			SanitizeCSVCell(ev.Username),
			SanitizeCSVCell(ev.Module),
			SanitizeCSVCell(ev.Action),
			SanitizeCSVCell(ev.Target),
			SanitizeCSVCell(ev.ClientIP),
			SanitizeCSVCell(ev.RequestID),
			strconv.Itoa(ev.HTTPStatus),
			SanitizeCSVCell(ev.Outcome),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// ExportJSON writes filtered audit records as a UTF-8 JSON document.
func (s *Service) ExportJSON(ctx context.Context, filter domain.AuditFilter, w io.Writer) error {
	limit := filter.Limit
	if limit <= 0 || limit > DefaultMaxExportRows {
		limit = DefaultMaxExportRows
	}
	events, err := s.repo.Export(ctx, filter, limit)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"exported_at": time.Now().UTC().Format(time.RFC3339),
		"count":       len(events),
		"entries":     events,
	})
}
