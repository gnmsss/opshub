package api

import (
	"encoding/json"
	"opshub/internal/server/store"
	"testing"
	"time"
)

func TestMetricHistoryValidityJSON(t *testing.T) {
	a, session, id := nativeAttemptAPIFixture(t)
	a.hub = nil
	a.web = nil
	now := time.Now().Unix() / 60 * 60
	p := store.MetricPoint{TS: now - 120, CPUStatus: "valid", MemoryStatus: "valid", DiskStatus: "valid", CPU: 0, MemTotal: 100, DiskTotal: 200}
	if e := a.store.InsertMetric(t.Context(), id, p); e != nil {
		t.Fatal(e)
	}
	p.TS += 60
	p.CPUStatus = "unavailable"
	p.MemoryStatus = ""
	p.DiskStatus = "future"
	if e := a.store.InsertMetric(t.Context(), id, p); e != nil {
		t.Fatal(e)
	}
	w := nativeAttemptRequest(a, session, "GET", "/api/servers/"+id+"/metrics?range=1h", "")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var v struct {
		Points []store.MetricPoint `json:"points"`
	}
	if e := json.Unmarshal(w.Body.Bytes(), &v); e != nil || len(v.Points) != 2 {
		t.Fatal(e, w.Body.String())
	}
	if v.Points[0].CPUStatus != "valid" || v.Points[0].CPU != 0 || v.Points[0].MemoryStatus != "valid" || v.Points[1].CPUStatus != "unavailable" || v.Points[1].MemoryStatus != "unknown" || v.Points[1].DiskStatus != "unknown" {
		t.Fatal(v)
	}
	if e := a.store.DeleteSession(t.Context(), session); e != nil {
		t.Fatal(e)
	}
	if w = nativeAttemptRequest(a, session, "GET", "/api/servers/"+id+"/metrics?range=1h", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
}
