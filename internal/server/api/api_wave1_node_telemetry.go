package api

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	nodeapp "opshub/internal/modules/node/app"
	nodehttp "opshub/internal/modules/node/http"
	nodeinfra "opshub/internal/modules/node/infra"
	telemetryapp "opshub/internal/modules/telemetry/app"
	telemetryhttp "opshub/internal/modules/telemetry/http"
	telemetryinfra "opshub/internal/modules/telemetry/infra"
)

func (a *API) registerWave1NodeTelemetryRoutes(mux *http.ServeMux) {
	// Node: host groups CRUD
	mux.Handle("GET /api/server-groups", a.authed(a.listServerGroups))
	mux.Handle("POST /api/server-groups", a.authed(a.createServerGroup))
	mux.Handle("PATCH /api/server-groups/{id}", a.authed(a.updateServerGroup))
	mux.Handle("DELETE /api/server-groups/{id}", a.authed(a.deleteServerGroup))

	// Telemetry: global multi-host overview dashboard
	mux.Handle("GET /api/dashboard/overview", a.authed(a.dashboardOverview))
}

func (a *API) ensureNodeHandler() *nodehttp.Handler {
	if a.store == nil {
		return nil
	}
	storeAdapter := nodeinfra.NewStoreAdapter(a.store, a.box)
	router := a.agentRouter()
	svc := nodeapp.NewService(storeAdapter, storeAdapter, router)
	return nodehttp.NewHandler(svc)
}

func (a *API) ensureTelemetryHandler() *telemetryhttp.Handler {
	if a.store == nil {
		return nil
	}
	entSvc, _ := a.ensureEntitlement()
	metricsAdapter := telemetryinfra.NewStoreMetricAdapter(a.store)
	router := a.agentRouter()
	dataAdapter := telemetryinfra.NewDashboardDataAdapter(a.store, router, entSvc)
	dataAdapter.SetAlertProvider(a.activeAlertSummary)
	svc := telemetryapp.NewService(metricsAdapter, dataAdapter)
	return telemetryhttp.NewHandler(svc)
}

func (a *API) listServerGroups(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	h := a.ensureNodeHandler()
	if h == nil {
		writeErr(w, http.StatusInternalServerError, "node service unavailable")
		return
	}
	h.ListGroups(w, r)
}

func (a *API) createServerGroup(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	h := a.ensureNodeHandler()
	if h == nil {
		writeErr(w, http.StatusInternalServerError, "node service unavailable")
		return
	}
	h.CreateGroup(w, r)
}

func (a *API) updateServerGroup(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	h := a.ensureNodeHandler()
	if h == nil {
		writeErr(w, http.StatusInternalServerError, "node service unavailable")
		return
	}
	h.UpdateGroup(w, r)
}

func (a *API) deleteServerGroup(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	h := a.ensureNodeHandler()
	if h == nil {
		writeErr(w, http.StatusInternalServerError, "node service unavailable")
		return
	}
	h.DeleteGroup(w, r)
}

func (a *API) listServersWave1(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	h := a.ensureNodeHandler()
	if h == nil {
		writeErr(w, http.StatusInternalServerError, "node service unavailable")
		return
	}
	h.ListServers(w, r)
}

func (a *API) getServerWave1(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	h := a.ensureNodeHandler()
	if h == nil {
		writeErr(w, http.StatusInternalServerError, "node service unavailable")
		return
	}
	h.GetServer(w, r)
}

func (a *API) updateServerWave1(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "write") {
		return
	}
	h := a.ensureNodeHandler()
	if h == nil {
		writeErr(w, http.StatusInternalServerError, "node service unavailable")
		return
	}
	h.UpdateServer(w, r)
}

func (a *API) dashboardOverview(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "hosts", "read") {
		return
	}
	h := a.ensureTelemetryHandler()
	if h == nil {
		writeErr(w, http.StatusInternalServerError, "telemetry service unavailable")
		return
	}
	h.Overview(w, r)
}

// downloadAgentArtifact serves both /download/{file} binaries and
// /download/{file}.sha256 checksum sidecars for deploy/install.sh verification.
func (a *API) downloadAgentArtifact(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if strings.HasSuffix(name, ".sha256") {
		base := strings.TrimSuffix(name, ".sha256")
		if !agentFileRe.MatchString(base) {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		p := filepath.Join(a.cfg.AgentDir, base)
		f, err := os.Open(p)
		if err != nil {
			writeErr(w, http.StatusNotFound, "agent binary not available for this platform: "+base)
			return
		}
		defer f.Close()
		sum := sha256.New()
		if _, err := io.Copy(sum, f); err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to hash agent binary")
			return
		}
		digest := hex.EncodeToString(sum.Sum(nil))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, "%s  %s\n", digest, base)
		return
	}

	if !agentFileRe.MatchString(name) {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	p := filepath.Join(a.cfg.AgentDir, name)
	if _, err := os.Stat(p); err != nil {
		writeErr(w, http.StatusNotFound, "agent binary not available for this platform: "+name)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, p)
}
