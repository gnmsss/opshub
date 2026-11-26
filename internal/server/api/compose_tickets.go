package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"opshub/internal/server/docker"
	"opshub/internal/server/store"
)

const composeTicketHeader = "X-OpsHub-Compose-Ticket"
const composeTicketActorHeader = "X-OpsHub-Compose-Actor"

func (a *API) composeTicketCapability(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		Enabled bool   `json:"enabled"`
		ActorID string `json:"actor_id"`
	}{a.cfg.ComposeTicketPreview, strconv.FormatInt(userFrom(r.Context()).ID, 10)})
}

type composeTicketPrepare func(http.ResponseWriter, *http.Request) (func(context.Context) error, bool)

func (a *API) registerComposeTicketRoutes(mux *http.ServeMux, prepare composeTicketPrepare) {
	if !a.cfg.ComposeTicketPreview {
		return
	}
	mux.Handle(store.ComposeTicketIssuePattern, a.authedPerm("docker", "write", a.issueComposeTicket))
	mux.Handle(store.ComposeTicketReadPattern, a.authedPerm("docker", "read", a.readComposeTicket))
	mux.Handle(store.ComposeTicketRunPattern, a.authedPerm("docker", "write", func(w http.ResponseWriter, r *http.Request) {
		a.runComposeTicket(w, r, prepare)
	}))
}

func (a *API) prepareComposeTicketRunner(w http.ResponseWriter, r *http.Request) (func(context.Context) error, bool) {
	steps, known := composeActions[r.PathValue("action")]
	if !known {
		return nil, false
	}
	d, ctrl, ok := a.dockerClient(w, r)
	if !ok {
		return nil, false
	}
	p, err := a.resolveComposeProject(r.Context(), r.PathValue("id"), r.PathValue("project"), d)
	if err != nil {
		dockerErr(w, err)
		return nil, false
	}
	run, err := docker.PrepareGuardedCompose(r.Context(), ctrl, p)
	if err != nil {
		dockerErr(w, err)
		return nil, false
	}
	return func(ctx context.Context) error {
		for _, args := range steps {
			if err := run(ctx, args, nil); err != nil {
				return err
			}
		}
		return nil
	}, true
}

func composeTicketScope(r *http.Request) (store.ComposeTicketScope, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return store.ComposeTicketScope{}, false
	}
	actor := userFrom(r.Context()).ID
	expected := r.Header.Values(composeTicketActorHeader)
	if len(expected) > 0 && (len(expected) != 1 || expected[0] != strconv.FormatInt(actor, 10)) {
		return store.ComposeTicketScope{}, false
	}
	return store.ComposeTicketScope{
		Actor: actor, Session: cookie.Value, Server: r.PathValue("id"),
		Project: r.PathValue("project"), Action: r.PathValue("action"),
	}, true
}

// v1 has no optional mutation parameters, accepts only the two exact JSON
// bytes, and cannot accidentally extend the original arbitrary-JSON parser.
func exactComposeTicketBody(r *http.Request) bool {
	if r.Body == nil || r.Header.Get("Content-Type") != "application/json" {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 3))
	return err == nil && bytes.Equal(data, []byte("{}"))
}

func composeTicketKey(r *http.Request) string {
	values := r.Header.Values(composeTicketHeader)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func composeTicketError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "无可用的 Compose 票据")
	case errors.Is(err, store.ErrComposeTicketsFull):
		writeErr(w, http.StatusServiceUnavailable, "Compose 票据预览已达到上限，本次未派发")
	default:
		writeErr(w, http.StatusServiceUnavailable, "无法确认 Compose 票据状态；请查询，不要重发")
	}
}

func (a *API) issueComposeTicket(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	scope, ok := composeTicketScope(r)
	if !ok || !exactComposeTicketBody(r) || len(r.Header.Values(composeTicketHeader)) != 0 {
		writeErr(w, http.StatusBadRequest, "Compose 票据参数无效")
		return
	}
	key, status, err := a.store.IssueComposeTicket(r.Context(), scope, auditEntryID(r.Context()))
	if err != nil {
		composeTicketError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		Key string `json:"ticket"`
		store.ComposeTicketStatus
	}{key, status})
}

func (a *API) readComposeTicket(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	scope, ok := composeTicketScope(r)
	if !ok {
		composeTicketError(w, store.ErrNotFound)
		return
	}
	a.writeComposeTicketStatus(w, r, scope, composeTicketKey(r), http.StatusOK)
}

func (a *API) writeComposeTicketStatus(w http.ResponseWriter, r *http.Request, scope store.ComposeTicketScope, key string, code int) {
	status, err := a.store.ReadComposeTicket(r.Context(), scope, key)
	if err != nil {
		composeTicketError(w, err)
		return
	}
	writeJSON(w, code, status)
}

func (a *API) runComposeTicket(w http.ResponseWriter, r *http.Request, prepare composeTicketPrepare) {
	w.Header().Set("Cache-Control", "no-store")
	scope, ok := composeTicketScope(r)
	if !ok || !exactComposeTicketBody(r) {
		writeErr(w, http.StatusBadRequest, "Compose 票据参数无效")
		return
	}
	id, key := auditEntryID(r.Context()), composeTicketKey(r)
	status, err := a.store.ReadComposeTicketForDispatch(r.Context(), scope, key)
	if err != nil {
		composeTicketError(w, err)
		return
	}
	if status.Phase != "prepared" {
		writeJSON(w, http.StatusOK, status) // replay never even re-runs preflight
		return
	}
	// Buffer/discard preflight errors; they are not mutation evidence and
	// could contain paths. The status is the only external business result.
	probe := &composeProbeResponse{headers: make(http.Header)}
	run, ready := prepare(probe, r)
	if !ready || run == nil {
		err := a.store.SettleComposeTicketBeforeDispatch(r.Context(), scope, key, id)
		if err != nil && !errors.Is(err, store.ErrComposeOperationUnresolved) {
			composeTicketError(w, err)
			return
		}
		a.writeComposeTicketStatus(w, r, scope, key, http.StatusOK)
		return
	}
	if err = a.store.ClaimComposeTicket(r.Context(), scope, key, id); err != nil {
		if errors.Is(err, store.ErrComposeOperationUnresolved) {
			a.writeComposeTicketStatus(w, r, scope, key, http.StatusConflict)
		} else {
			composeTicketError(w, err)
		}
		return
	}
	if r.Context().Err() == nil && run(r.Context()) == nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		err = a.store.CompleteComposeTicket(ctx, scope, key, id)
		cancel()
		if err != nil {
			composeTicketError(w, err)
			return
		}
	}
	a.writeComposeTicketStatus(w, r, scope, key, http.StatusOK)
}

type composeProbeResponse struct{ headers http.Header }

func (p *composeProbeResponse) Header() http.Header       { return p.headers }
func (*composeProbeResponse) WriteHeader(int)             {}
func (*composeProbeResponse) Write(b []byte) (int, error) { return len(b), nil }
