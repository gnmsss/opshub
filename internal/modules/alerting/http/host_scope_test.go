package http_test

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"opshub/internal/modules/alerting/app"
	"opshub/internal/modules/alerting/domain"
	alertinghttp "opshub/internal/modules/alerting/http"
	"opshub/internal/modules/alerting/infra"
	platformdb "opshub/internal/platform/db"
	"opshub/internal/server/store"
)

func TestEventSummaryFollowsHostAndOrganization(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "alerts.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	repo := infra.NewRepository(platformdb.Wrap(st.DB(), platformdb.DialectSQLite))
	for _, ev := range []domain.AlertEvent{
		{ID: "a-critical", OrgID: "org-1", ServerID: "A", Severity: "critical", State: "firing"},
		{ID: "b-warning", OrgID: "org-1", ServerID: "B", Severity: "warning", State: "firing"},
		{ID: "b-info", OrgID: "org-1", ServerID: "B", Severity: "info", State: "firing"},
		{ID: "b-resolved", OrgID: "org-1", ServerID: "B", Severity: "critical", State: "resolved"},
		{ID: "foreign", OrgID: "org-2", ServerID: "B", Severity: "critical", State: "firing"},
	} {
		if _, err := repo.CreateEvent(t.Context(), &ev); err != nil {
			t.Fatal(err)
		}
	}
	h := alertinghttp.NewHandler(app.NewService(repo, repo))
	for _, tc := range []struct {
		host                           string
		total, critical, warning, info int
	}{
		{"", 3, 1, 1, 1}, {"A", 1, 1, 0, 0}, {"B", 2, 0, 1, 1}, {"missing", 0, 0, 0, 0},
	} {
		t.Run("host_"+tc.host, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/api/alerts/events?state=firing&server_id="+tc.host, nil)
			w := httptest.NewRecorder()
			h.ListEvents(w, req, "org-1")
			if w.Code != 200 {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			var got struct {
				Events  []domain.AlertEvent      `json:"events"`
				Summary domain.ActiveAlertCounts `json:"summary"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			want := domain.ActiveAlertCounts{ActiveTotal: tc.total, Critical: tc.critical, Warning: tc.warning, Info: tc.info}
			if got.Summary != want || len(got.Events) != tc.total {
				t.Fatalf("got %+v; want %+v", got, want)
			}
			for _, ev := range got.Events {
				if ev.OrgID != "org-1" || (tc.host != "" && ev.ServerID != tc.host) {
					t.Fatalf("cross-scope event: %+v", ev)
				}
			}
		})
	}
}
