package api

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	auditapp "opshub/internal/modules/audit/app"
	auditdomain "opshub/internal/modules/audit/domain"
	"opshub/internal/platform/httpkit"
	"opshub/internal/server/store"
)

const auditPageSize = 50

type auditSink interface {
	StartAuditEntry(context.Context, *store.User, string, string) (int64, error)
	CompleteAuditEntry(context.Context, int64, int, string) error
}

type auditHealth struct {
	Degraded       bool   `json:"degraded"`
	StartFailures  uint64 `json:"start_failures"`
	FinishFailures uint64 `json:"finish_failures"`
	LastFailureAt  int64  `json:"last_failure_at"`
}

// Process-local warning only, not a durable audit recovery mechanism.
type auditHealthState struct {
	mu    sync.Mutex
	value auditHealth
}

func (h *auditHealthState) failed(start bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.value.Degraded = true
	if start {
		h.value.StartFailures++
	} else {
		h.value.FinishFailures++
	}
	h.value.LastFailureAt = time.Now().Unix()
}
func (h *auditHealthState) snapshot() auditHealth {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.value
}

type auditPage struct {
	Entries    []store.AuditEntry `json:"entries"`
	NextBefore int64              `json:"next_before,omitempty"`
	Health     auditHealth        `json:"health"`
}

func (a *API) listAuditEntries(w http.ResponseWriter, r *http.Request) {
	var before int64
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query) > 1 || (len(query) == 1 && len(query["before"]) != 1) {
		writeErr(w, http.StatusBadRequest, "无效的审计记录分页参数")
		return
	}
	if values, exists := query["before"]; exists {
		raw := values[0]
		var err error
		before, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || before <= 0 {
			writeErr(w, http.StatusBadRequest, "无效的审计记录分页参数")
			return
		}
	}
	entries, err := a.store.ListAuditEntriesByOrg(r.Context(), a.actorFromRequest(r).OrgID, before, auditPageSize+1)
	if err != nil {
		a.log.Error("list audit entries", "error", err)
		writeErr(w, http.StatusInternalServerError, "无法读取操作审计记录")
		return
	}
	page := auditPage{Entries: entries, Health: a.auditHealth.snapshot()}
	if len(entries) > auditPageSize {
		page.Entries = entries[:auditPageSize]
		page.NextBefore = page.Entries[auditPageSize-1].ID
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, page)
}

var auditIdentifier = regexp.MustCompile(`^[a-zA-Z0-9_.:@-]{1,128}$`)

func auditTarget(r *http.Request) string {
	var values []string
	// Use selected resource identifiers from the matched route. Request bodies,
	// query strings, and responses can contain credentials or file contents.
	for _, key := range []string{"id", "sid", "iid", "jid", "rid", "cid", "project", "name", "user", "action"} {
		if value := r.PathValue(key); auditIdentifier.MatchString(value) {
			values = append(values, value)
		}
	}
	return strings.Join(values, " / ")
}

type auditEntryContextKey struct{}

func auditEntryID(ctx context.Context) int64 {
	id, _ := ctx.Value(auditEntryContextKey{}).(int64)
	return id
}

type mutationAuditAdapter struct {
	sink auditSink
	user *store.User
}

func (m mutationAuditAdapter) Start(ctx context.Context, ev auditdomain.AuditEvent) (string, error) {
	id, err := m.sink.StartAuditEntry(ctx, m.user, ev.Action, ev.Target)
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(id, 10), nil
}

func (m mutationAuditAdapter) Complete(ctx context.Context, id string, httpStatus int, outcome string) error {
	numID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	return m.sink.CompleteAuditEntry(ctx, numID, httpStatus, outcome)
}

func (m mutationAuditAdapter) Record(_ context.Context, _ auditdomain.AuditEvent) error {
	return nil
}

func (a *API) auditMutation(w http.ResponseWriter, r *http.Request, user *store.User, fn http.HandlerFunc) {
	module := auditapp.DeriveModule(r.Pattern)
	ip := a.requestClientIP(r)
	reqID := httpkit.RequestIDFromContext(r.Context())
	target := auditTarget(r)

	auditCtx := store.WithAuditMeta(r.Context(), store.AuditMeta{
		OrgID:     user.OrgID,
		Module:    module,
		ClientIP:  ip,
		RequestID: reqID,
	})

	var sink auditdomain.AuditSink = mutationAuditAdapter{sink: a.audit, user: user}
	if ext := a.extensions(); ext != nil {
		sink = ext.DecorateAuditSink(sink)
	}

	ev := auditdomain.AuditEvent{
		OrgID:     user.OrgID,
		ActorID:   strconv.FormatInt(user.ID, 10),
		Username:  user.Username,
		Module:    module,
		Action:    r.Pattern,
		Target:    target,
		ClientIP:  ip,
		RequestID: reqID,
		CreatedAt: time.Now().UTC(),
	}
	idStr, err := sink.Start(auditCtx, ev)
	id, _ := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		a.auditHealth.failed(true)
		a.log.Error("start audit entry", "action", r.Pattern, "error", err)
		// Only self-service password rotation is safety-critical. Database
		// password changes and similarly named routes are NOT exempt.
		if r.Method == http.MethodPost && r.Pattern == "POST /api/auth/password" {
			w.Header().Set("X-OpsHub-Audit", "unavailable")
			fn(w, r)
		} else {
			writeErr(w, http.StatusServiceUnavailable, "操作审计暂不可用，未执行此请求")
		}
		return
	}

	response := &auditResponseWriter{ResponseWriter: w}
	returned := false
	defer func() {
		outcome := "response_recorded"
		if !returned || r.Context().Err() != nil || response.writeFailed {
			outcome = "interrupted"
		} else if response.status == 0 {
			response.status = http.StatusOK
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		if err := sink.Complete(ctx, idStr, response.status, outcome); err != nil {
			a.auditHealth.failed(false)
			a.log.Error("finish audit entry", "entry_id", id, "error", err)
		}
	}()
	fn(response, r.WithContext(context.WithValue(r.Context(), auditEntryContextKey{}, id)))
	returned = true
}

type auditResponseWriter struct {
	http.ResponseWriter
	status      int
	writeFailed bool
}

// Unwrap allows http.ResponseController to flush existing NDJSON streams.
func (w *auditResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *auditResponseWriter) WriteHeader(status int) {
	w.ResponseWriter.WriteHeader(status)
	if w.status == 0 && status >= 200 {
		w.status = status
	}
}

func (w *auditResponseWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(data)
	if err != nil {
		w.writeFailed = true
	}
	return n, err
}

func (w *auditResponseWriter) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if err != nil {
		w.writeFailed = true
	}
	return err
}
