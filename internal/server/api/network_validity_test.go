package api

import (
	"encoding/json"
	"opshub/internal/server/store"
	"testing"
	"time"
)

func TestNetworkHistoryJSON(t *testing.T) {
	a, session, id := nativeAttemptAPIFixture(t)
	a.hub = nil
	a.web = nil
	now := time.Now().Unix() / 60 * 60
	for i, state := range []string{"valid", "unknown", "unavailable"} {
		if e := a.store.InsertMetric(t.Context(), id, store.MetricPoint{TS: now - int64(3-i)*60, NetworkStatus: state, NetRxRate: 0, NetTxRate: 0}); e != nil {
			t.Fatal(e)
		}
	}
	w := nativeAttemptRequest(a, session, "GET", "/api/servers/"+id+"/metrics?range=1h", "")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var result struct {
		Points []store.MetricPoint `json:"points"`
	}
	if e := json.Unmarshal(w.Body.Bytes(), &result); e != nil || len(result.Points) != 3 {
		t.Fatal(e, w.Body.String())
	}
	for i, s := range []string{"valid", "unknown", "unavailable"} {
		if result.Points[i].NetworkStatus != s {
			t.Fatal(result)
		}
	}
}
