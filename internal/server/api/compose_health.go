package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/docker"
	"opshub/internal/server/store"
)

type ComposeHealthPolicy struct {
	UserID   int64
	ServerID string
	Project  string
}

func ParseComposeHealthPolicy(raw string) (ComposeHealthPolicy, error) {
	if raw == "" {
		return ComposeHealthPolicy{}, nil
	}
	id, target, ok := strings.Cut(raw, "@")
	server, project, ok2 := strings.Cut(target, "/")
	user, err := strconv.ParseInt(id, 10, 64)
	if !ok || !ok2 || err != nil || user <= 0 || strconv.FormatInt(user, 10) != id ||
		!store.ValidComposeOperationScope(server, project) {
		return ComposeHealthPolicy{}, errors.New("compose health requires one exact USER_ID@SERVER_ID/PROJECT")
	}
	return ComposeHealthPolicy{user, server, project}, nil
}

type composeHealthControl func(context.Context, string) (agentv1.AgentControlServiceClient, context.Context, error)

func (a *API) registerComposeHealth(mux *http.ServeMux, control composeHealthControl) {
	p := a.cfg.ComposeHealth
	if p.UserID <= 0 || !store.ValidComposeOperationScope(p.ServerID, p.Project) {
		return
	}
	var running atomic.Bool
	mux.Handle("GET /api/servers/{id}/docker/compose-health/{project}", a.authed(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		// Check the deployment-owned tuple before any Agent lookup or Docker call.
		u := userFrom(r.Context())
		if u == nil || u.ID != p.UserID || r.PathValue("id") != p.ServerID || r.PathValue("project") != p.Project {
			writeErr(w, http.StatusNotFound, "compose health not available")
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			writeErr(w, http.StatusBadRequest, "unsupported compose health request")
			return
		}
		if !running.CompareAndSwap(false, true) {
			writeErr(w, http.StatusTooManyRequests, "compose health observation already in progress")
			return
		}
		defer running.Store(false)
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		c, life, err := control(ctx, p.ServerID)
		if err != nil || c == nil || life == nil || life.Err() != nil || ctx.Err() != nil {
			writeErr(w, http.StatusServiceUnavailable, "compose health observation unavailable")
			return
		}
		stop := context.AfterFunc(life, cancel)
		defer stop()
		if life.Err() != nil {
			cancel()
		}
		out, err := docker.New(c).ObserveComposeHealth(ctx, life, p.Project)
		if err != nil || life.Err() != nil || ctx.Err() != nil {
			writeErr(w, http.StatusServiceUnavailable, "compose health observation unavailable")
			return
		}
		// Revalidate the same browser session before releasing any result.
		cookie, err := r.Cookie(sessionCookie)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		current, err := a.store.UserBySession(ctx, cookie.Value)
		if life.Err() != nil || ctx.Err() != nil {
			writeErr(w, http.StatusServiceUnavailable, "compose health observation unavailable")
			return
		}
		if err != nil || current == nil || current.ID != p.UserID {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		writeJSON(w, http.StatusOK, out)
	}))
}
