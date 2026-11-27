package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"opshub/internal/platform/httpkit"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

func (a *API) discoveryServer(w http.ResponseWriter, r *http.Request, id string) (*store.Server, bool) {
	if !a.wave5aHasPermission(r, "sites", "read", id) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return nil, false
	}
	server, err := a.store.GetServer(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		httpkit.WriteError(w, r, httpkit.NotFound("server not found"))
		return nil, false
	}
	if err != nil || server == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("cannot read server"))
		return nil, false
	}
	if normOrgID(server.OrgID) != normOrgID(a.actorFromRequest(r).OrgID) {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return nil, false
	}
	return server, true
}

func (a *API) listWebDiscovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	refresh := r.URL.Query().Get("refresh")
	if refresh != "" && refresh != "0" && refresh != "1" {
		httpkit.WriteError(w, r, httpkit.ValidationError("refresh must be 0 or 1", nil))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	force := refresh == "1"
	router := a.agentRouter()
	if a.web == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("web discovery unavailable"))
		return
	}
	if id := strings.TrimSpace(r.URL.Query().Get("server_id")); id != "" {
		server, ok := a.discoveryServer(w, r, id)
		if !ok {
			return
		}
		view, err := a.web.NginxDiscovery(r.Context(), server, router.HostStatus(id).Online, force)
		if err != nil {
			httpkit.WriteError(w, r, httpkit.InternalError("cannot read discovery"))
			return
		}
		writeJSON(w, http.StatusOK, []web.NginxDiscovery{view})
		return
	}

	servers, err := a.store.ListServersByOrg(r.Context(), a.actorFromRequest(r).OrgID)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("cannot read servers"))
		return
	}
	var allowed []*store.Server
	var ids []string
	for _, server := range servers {
		if a.wave5aHasPermission(r, "sites", "read", server.ID) {
			allowed = append(allowed, server)
			ids = append(ids, server.ID)
		}
	}
	if len(allowed) == 0 && !a.authorizeRequest(w, r, "sites", "read") {
		return
	}
	statuses := make(map[string]hub.Status, len(ids))
	for _, id := range ids {
		statuses[id] = router.HostStatus(id)
	}

	out := make([]web.NginxDiscovery, 0, len(allowed))
	for _, server := range allowed {
		view, err := a.web.NginxDiscovery(r.Context(), server, statuses[server.ID].Online, force)
		if err != nil {
			view = web.NginxDiscovery{ServerID: server.ID, ServerName: server.Name, Status: "unavailable", Entries: []web.NginxDiscoveredEntry{}}
		}
		out = append(out, view)
	}
	writeJSON(w, http.StatusOK, out)
}
