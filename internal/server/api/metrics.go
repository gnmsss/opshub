package api

import (
	"net/http"
	"time"
)

// metricRanges maps the ?range= values the UI offers to a window and a
// bucket size (seconds) that keeps each chart around 300-400 points.
var metricRanges = map[string]struct {
	window time.Duration
	bucket int64
}{
	"1h":  {time.Hour, 60},
	"6h":  {6 * time.Hour, 60},
	"24h": {24 * time.Hour, 300},
	"7d":  {7 * 24 * time.Hour, 1800},
	"30d": {30 * 24 * time.Hour, 7200},
}

func (a *API) serverMetrics(w http.ResponseWriter, r *http.Request) {
	rg, ok := metricRanges[r.URL.Query().Get("range")]
	if !ok {
		rg = metricRanges["1h"]
	}
	points, err := a.store.QueryMetrics(r.Context(), r.PathValue("id"), time.Now().Add(-rg.window), rg.bucket)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bucket": rg.bucket, "points": points})
}
