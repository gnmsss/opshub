package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	alertingapp "opshub/internal/modules/alerting/app"
	alertingdomain "opshub/internal/modules/alerting/domain"
	alertinghttp "opshub/internal/modules/alerting/http"
	alertinginfra "opshub/internal/modules/alerting/infra"
	telemetrydomain "opshub/internal/modules/telemetry/domain"
	"opshub/internal/platform/extension"
	"opshub/internal/platform/httpkit"
	"opshub/internal/server/notifications"
	"opshub/internal/server/store"
)

type wave2dModules struct {
	alertSvc     *alertingapp.Service
	alertEval    *alertingapp.Evaluator
	alertHTTP    *alertinghttp.Handler
	directSender *notifications.DirectSender
	eventSubbed  bool
}

var languageTagRe = regexp.MustCompile(`^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8}){0,2}$`)

func (a *API) ensureWave2D() *wave2dModules {
	a.wave2dMu.Lock()
	defer a.wave2dMu.Unlock()
	if a.wave2d != nil {
		return a.wave2d
	}
	if a.store == nil || a.store.DB() == nil {
		return nil
	}

	pdb := a.store.PlatformDB()
	sender := a.cfg.DirectNotificationSender
	if sender == nil {
		sender = notifications.NewDirectSender()
	}

	repo := alertinginfra.NewRepository(pdb)
	svc := alertingapp.NewService(repo, repo)
	_ = svc.EnsureBuiltinRules(context.Background(), "default")

	ds := alertinginfra.NewStoreHubDataSource(a.store, a.hub)
	notifier := alertinginfra.NewChannelNotifier(a.store, a.box, sender)
	eval := alertingapp.NewEvaluator(repo, repo, ds, notifier, a.log)
	handler := alertinghttp.NewHandler(svc)

	w2 := &wave2dModules{
		alertSvc:     svc,
		alertEval:    eval,
		alertHTTP:    handler,
		directSender: sender,
	}
	if a.cfg.EventBus != nil {
		eval.SubscribeEventBus(a.cfg.EventBus)
		w2.eventSubbed = true
	}
	a.wave2d = w2
	return w2
}

// AlertingService exposes the alerting application service for server wiring and tests.
func (a *API) AlertingService() *alertingapp.Service {
	w2 := a.ensureWave2D()
	if w2 == nil {
		return nil
	}
	return w2.alertSvc
}

// AlertingEvaluator exposes the alerting evaluator for server wiring and tests.
func (a *API) AlertingEvaluator() *alertingapp.Evaluator {
	w2 := a.ensureWave2D()
	if w2 == nil {
		return nil
	}
	return w2.alertEval
}

// StartAlertingLoop starts the background alert evaluation ticker until ctx is cancelled.
func (a *API) StartAlertingLoop(ctx context.Context, interval time.Duration) {
	w2 := a.ensureWave2D()
	if w2 == nil || w2.alertEval == nil {
		return
	}
	w2.alertEval.Run(ctx, interval)
}

// PauseAndDrainAlerting pauses the background alert evaluator and drains any in-flight tick.
func (a *API) PauseAndDrainAlerting(ctx context.Context) error {
	a.wave2dMu.Lock()
	w2 := a.wave2d
	a.wave2dMu.Unlock()
	if w2 == nil || w2.alertEval == nil {
		return nil
	}
	return w2.alertEval.PauseAndDrain(ctx)
}

// ResumeAlerting resumes the background alert evaluator after maintenance mode ends.
func (a *API) ResumeAlerting() {
	a.wave2dMu.Lock()
	w2 := a.wave2d
	a.wave2dMu.Unlock()
	if w2 == nil || w2.alertEval == nil {
		return
	}
	w2.alertEval.Resume()
}

func (a *API) activeAlertSummary(ctx context.Context) telemetrydomain.AlertOverview {
	w2 := a.ensureWave2D()
	if w2 == nil || w2.alertSvc == nil {
		return telemetrydomain.AlertOverview{}
	}
	orgID := "default"
	if actor, ok := extension.ActorFromContext(ctx); ok && strings.TrimSpace(actor.OrgID) != "" {
		orgID = strings.TrimSpace(actor.OrgID)
	}
	counts, err := w2.alertSvc.ActiveAlertCounts(ctx, orgID)
	if err != nil {
		return telemetrydomain.AlertOverview{}
	}
	return telemetrydomain.AlertOverview{
		ActiveTotal: counts.ActiveTotal,
		Critical:    counts.Critical,
		Warning:     counts.Warning,
	}
}

func (a *API) registerWave2AlertingSettingsRoutes(mux *http.ServeMux) {
	// Automated Alert Engine
	mux.Handle("GET /api/alerts/events", a.authed(a.wave2dListAlertEvents))
	mux.Handle("POST /api/alerts/events/{id}/ack", a.authed(a.wave2dAckAlertEvent))
	mux.Handle("GET /api/alerts/rules", a.authed(a.wave2dListAlertRules))
	mux.Handle("POST /api/alerts/rules", a.authed(a.wave2dCreateAlertRule))
	mux.Handle("PATCH /api/alerts/rules/{id}", a.authed(a.wave2dUpdateAlertRule))
	mux.Handle("DELETE /api/alerts/rules/{id}", a.authed(a.wave2dDeleteAlertRule))
	mux.Handle("POST /api/alerts/rules/{id}/toggle", a.authed(a.wave2dToggleAlertRule))

	// 7-Channel UI 1-Click Test Send (unlocked by default; preserves legacy /api/notification-channels routes)
	mux.Handle("GET /api/notifications/channels", a.authedPerm("alerts", "read", a.listNotificationChannels))
	mux.Handle("POST /api/notifications/channels/{id}/test", a.authed(a.wave2dTestNotificationChannel))

	// Unified System Settings
	mux.Handle("GET /api/system/settings", a.authed(a.wave2dGetSystemSettings))
	mux.Handle("PUT /api/system/settings", a.authed(a.wave2dUpdateSystemSettings))
}

func (a *API) wave2dListAlertEvents(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "alerts", "read") {
		return
	}
	w2 := a.ensureWave2D()
	if w2 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("alerting service unavailable"))
		return
	}
	w2.alertHTTP.ListEvents(w, r, a.actorFromRequest(r).OrgID)
}

func (a *API) wave2dAckAlertEvent(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "alerts", "write") {
		return
	}
	w2 := a.ensureWave2D()
	if w2 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("alerting service unavailable"))
		return
	}
	w2.alertHTTP.AckEvent(w, r, a.actorFromRequest(r).OrgID)
}

func (a *API) wave2dListAlertRules(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "alerts", "read") {
		return
	}
	w2 := a.ensureWave2D()
	if w2 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("alerting service unavailable"))
		return
	}
	w2.alertHTTP.ListRules(w, r, a.actorFromRequest(r).OrgID)
}

func (a *API) wave2dCreateAlertRule(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "alerts", "write") {
		return
	}
	w2 := a.ensureWave2D()
	if w2 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("alerting service unavailable"))
		return
	}
	w2.alertHTTP.CreateRule(w, r, a.actorFromRequest(r).OrgID)
}

func (a *API) wave2dUpdateAlertRule(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "alerts", "write") {
		return
	}
	w2 := a.ensureWave2D()
	if w2 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("alerting service unavailable"))
		return
	}
	w2.alertHTTP.UpdateRule(w, r, a.actorFromRequest(r).OrgID)
}

func (a *API) wave2dDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "alerts", "write") {
		return
	}
	w2 := a.ensureWave2D()
	if w2 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("alerting service unavailable"))
		return
	}
	w2.alertHTTP.DeleteRule(w, r, a.actorFromRequest(r).OrgID)
}

func (a *API) wave2dToggleAlertRule(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "alerts", "write") {
		return
	}
	w2 := a.ensureWave2D()
	if w2 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("alerting service unavailable"))
		return
	}
	w2.alertHTTP.ToggleRule(w, r, a.actorFromRequest(r).OrgID)
}

// wave2dTestNotificationChannel handles POST /api/notifications/channels/{id}/test.
// Works out of the box from the Web UI without requiring hidden CLI flags while
// preserving redirect rejection, bounded timeout, TLS >= 1.2, and SSRF controls.
func (a *API) wave2dTestNotificationChannel(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "alerts", "write") {
		return
	}
	if a.store == nil || a.box == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("notification service unavailable"))
		return
	}
	w2 := a.ensureWave2D()
	if w2 == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("notification service unavailable"))
		return
	}

	channelID := strings.TrimSpace(r.PathValue("id"))
	if channelID == "" {
		httpkit.WriteError(w, r, httpkit.ValidationError("channel id is required", map[string]any{"field": "id"}))
		return
	}

	var req struct {
		Recipient string `json:"recipient"`
		Message   string `json:"message"`
	}
	if r.Body != nil {
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
		if err != nil {
			httpkit.WriteError(w, r, httpkit.ValidationError("failed to read request body", nil))
			return
		}
		if len(strings.TrimSpace(string(rawBody))) > 0 {
			if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
				httpkit.WriteError(w, r, httpkit.ValidationError("content-type must be application/json", nil))
				return
			}
			dec := json.NewDecoder(strings.NewReader(string(rawBody)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				httpkit.WriteError(w, r, httpkit.ValidationError("invalid JSON request payload", nil))
				return
			}
			var extra any
			if err := dec.Decode(&extra); err != io.EOF {
				httpkit.WriteError(w, r, httpkit.ValidationError("unexpected trailing data in JSON body", nil))
				return
			}
		}
	}

	ch, err := a.store.GetNotificationChannel(r.Context(), channelID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			httpkit.WriteError(w, r, httpkit.NotFound("notification channel not found"))
			return
		}
		httpkit.WriteError(w, r, httpkit.InternalError("failed to load notification channel"))
		return
	}
	actorOrg := a.actorFromRequest(r).OrgID
	chOrg := ch.OrgID
	if chOrg == "" {
		chOrg = "default"
	}
	if actorOrg != "" && chOrg != actorOrg {
		httpkit.WriteError(w, r, httpkit.Forbidden("permission denied"))
		return
	}

	req.Recipient = strings.TrimSpace(req.Recipient)
	if req.Recipient != "" {
		if err := notifications.ValidateRecipientOverride(ch.Provider, req.Recipient); err != nil {
			httpkit.WriteError(w, r, httpkit.ValidationError("invalid recipient for notification channel provider", map[string]any{
				"field":    "recipient",
				"provider": ch.Provider,
			}))
			return
		}
	}

	plain, err := a.box.DecryptBound(notificationBinding(ch), ch.EncryptedConfig)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to decrypt notification channel configuration"))
		return
	}
	defer clear(plain)

	text := strings.TrimSpace(req.Message)
	if text == "" {
		text = "OpsHub 告警测试消息（渠道: " + ch.Name + "）"
	}
	sendErr := w2.directSender.Send(r.Context(), ch.Provider, plain, notifications.DirectMessage{
		Subject:   "OpsHub 通知测试 - " + ch.Name,
		Text:      text,
		Recipient: req.Recipient,
	})

	nowUnix := time.Now().UTC().Unix()
	status := "ok"
	errMsg := ""
	errCode := ""
	if sendErr != nil {
		status = "failed"
		switch {
		case errors.Is(sendErr, notifications.ErrRedirectRejected):
			errCode = "REDIRECT_REJECTED"
			errMsg = "HTTP redirect rejected by security policy"
		case errors.Is(sendErr, notifications.ErrDeliveryRejected):
			errCode = "DELIVERY_REJECTED"
			errMsg = "notification provider rejected the test message"
		case errors.Is(sendErr, notifications.ErrConfig):
			errCode = "INVALID_CHANNEL_CONFIG"
			errMsg = "saved notification channel configuration is invalid"
		default:
			errCode = "DELIVERY_FAILED"
			errMsg = "notification test delivery failed"
		}
	}

	_ = a.store.RecordNotificationChannelTestStatus(r.Context(), ch.ID, nowUnix, status, errMsg)
	ch.LastTestAt = nowUnix
	ch.LastTestStatus = status
	ch.LastTestError = errMsg

	w.Header().Set("Cache-Control", "no-store")
	if sendErr != nil {
		httpkit.WriteJSON(w, http.StatusBadGateway, map[string]any{
			"ok":               false,
			"code":             errCode,
			"error":            errMsg,
			"channel":          notificationView(ch),
			"last_test_at":     nowUnix,
			"last_test_status": status,
			"last_test_error":  errMsg,
		})
		return
	}

	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"channel":          notificationView(ch),
		"last_test_at":     nowUnix,
		"last_test_status": status,
		"last_test_error":  "",
	})
}

func (a *API) wave2dGetSystemSettings(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "settings", "read") {
		return
	}
	if a.store == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("settings store unavailable"))
		return
	}
	orgID := a.actorFromRequest(r).OrgID
	gs, err := a.store.GetGeneralSettings(r.Context(), orgID)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to load system settings"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, gs)
}

func (a *API) wave2dUpdateSystemSettings(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "settings", "write") {
		return
	}
	if a.store == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("settings store unavailable"))
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		httpkit.WriteError(w, r, httpkit.ValidationError("content-type must be application/json", nil))
		return
	}
	var req store.GeneralSettings
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid JSON request payload", nil))
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		httpkit.WriteError(w, r, httpkit.ValidationError("unexpected trailing data in JSON body", nil))
		return
	}

	normalized, fieldErrs := validateGeneralSettings(req)
	if len(fieldErrs) > 0 {
		httpkit.WriteError(w, r, httpkit.ValidationError("invalid system settings", map[string]any{"fields": fieldErrs}))
		return
	}

	orgID := a.actorFromRequest(r).OrgID
	saved, err := a.store.SaveGeneralSettings(r.Context(), orgID, normalized)
	if err != nil {
		httpkit.WriteError(w, r, httpkit.InternalError("failed to save system settings"))
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	httpkit.WriteJSON(w, http.StatusOK, saved)
}

func validateGeneralSettings(in store.GeneralSettings) (store.GeneralSettings, map[string]string) {
	errs := map[string]string{}

	panelName := strings.TrimSpace(in.PanelName)
	if panelName == "" || utf8.RuneCountInString(panelName) > 64 || hasControlChar(panelName) {
		errs["panel_name"] = "panel_name must be 1..64 printable characters"
	}

	tz := strings.TrimSpace(in.Timezone)
	if tz == "" || strings.EqualFold(tz, "local") {
		errs["timezone"] = "timezone must be a valid IANA timezone (e.g. UTC or Asia/Shanghai)"
	} else if _, err := time.LoadLocation(tz); err != nil {
		errs["timezone"] = "invalid IANA timezone"
	}

	lang := strings.TrimSpace(in.Language)
	if !languageTagRe.MatchString(lang) {
		errs["language"] = "language must be a valid BCP-47 tag (e.g. zh-CN or en-US)"
	}

	theme := strings.TrimSpace(in.DefaultTheme)
	switch theme {
	case "dark", "light", "system":
	default:
		errs["default_theme"] = "default_theme must be one of dark, light, system"
	}

	if in.MetricsRetentionDays < 1 || in.MetricsRetentionDays > 3650 {
		errs["metrics_retention_days"] = "metrics_retention_days must be between 1 and 3650"
	}
	if in.AuditRetentionDays < 1 || in.AuditRetentionDays > 3650 {
		errs["audit_retention_days"] = "audit_retention_days must be between 1 and 3650"
	}

	return store.GeneralSettings{
		PanelName:            panelName,
		Timezone:             tz,
		Language:             lang,
		DefaultTheme:         theme,
		MetricsRetentionDays: in.MetricsRetentionDays,
		AuditRetentionDays:   in.AuditRetentionDays,
		CheckUpdatesEnabled:  in.CheckUpdatesEnabled,
	}, errs
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// Keep alertingdomain imported and referenced cleanly for compile checks if needed.
var _ = alertingdomain.StateFiring
