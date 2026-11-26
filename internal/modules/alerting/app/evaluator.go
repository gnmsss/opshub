package app

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"

	"opshub/internal/modules/alerting/domain"
	"opshub/internal/platform/eventbus"
	"opshub/internal/platform/extension"
)

// Evaluator runs periodic metric/liveness/SSL evaluations and consumes eventbus
// events to drive the debounce -> fire -> silence -> auto-recovery state machine.
type Evaluator struct {
	orgID    string
	rules    domain.RuleRepository
	events   domain.EventRepository
	source   domain.EvaluationDataSource
	notifier domain.Notifier
	log      *slog.Logger

	mu          sync.Mutex
	now         func() time.Time
	breachSince map[string]time.Time
	drainer     extension.LoopDrainer
}

// NewEvaluator constructs an alert rule Evaluator.
func NewEvaluator(
	rules domain.RuleRepository,
	events domain.EventRepository,
	source domain.EvaluationDataSource,
	notifier domain.Notifier,
	log *slog.Logger,
) *Evaluator {
	if log == nil {
		log = slog.Default()
	}
	return &Evaluator{
		orgID:       domain.DefaultOrgID,
		rules:       rules,
		events:      events,
		source:      source,
		notifier:    notifier,
		log:         log,
		now:         func() time.Time { return time.Now().UTC() },
		breachSince: make(map[string]time.Time),
	}
}

// SetNow overrides the clock for deterministic testing.
func (e *Evaluator) SetNow(fn func() time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if fn != nil {
		e.now = fn
	}
}

func (e *Evaluator) currentTime() time.Time {
	e.mu.Lock()
	fn := e.now
	e.mu.Unlock()
	return fn().UTC()
}

func breachKey(ruleID, serverID, targetRef string) string {
	return ruleID + "|" + serverID + "|" + targetRef
}

// PauseAndDrain pauses alert evaluation ticks and waits for any active tick to drain.
func (e *Evaluator) PauseAndDrain(ctx context.Context) error {
	if e == nil {
		return nil
	}
	return e.drainer.PauseAndDrain(ctx)
}

// Resume lifts the maintenance pause on alert evaluation ticks.
func (e *Evaluator) Resume() {
	if e == nil {
		return
	}
	e.drainer.Resume()
}

// Run starts the periodic evaluation ticker until ctx is cancelled.
func (e *Evaluator) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.drainer.RunTick(func() {
				if err := e.EvaluateOnce(ctx); err != nil && ctx.Err() == nil {
					e.log.Warn("alert evaluation tick failed", "err", err)
				}
			})
		}
	}
}

// SubscribeEventBus registers instant event-driven alert handlers on bus and
// returns a single unsubscribe function that detaches all subscriptions.
func (e *Evaluator) SubscribeEventBus(bus *eventbus.Bus) func() {
	if bus == nil {
		return func() {}
	}
	unsubs := []func(){
		eventbus.SubscribeTyped(bus, domain.TopicBackupFailed, func(ctx context.Context, ev domain.BackupFailedEvent) {
			if err := e.HandleBackupFailed(ctx, ev); err != nil {
				e.log.Warn("handle backup.failed alert", "err", err)
			}
		}),
		eventbus.SubscribeTyped(bus, domain.TopicContainerExited, func(ctx context.Context, ev domain.ContainerExitedEvent) {
			if err := e.HandleContainerExited(ctx, ev); err != nil {
				e.log.Warn("handle container.exited alert", "err", err)
			}
		}),
		eventbus.SubscribeTyped(bus, domain.TopicHostOffline, func(ctx context.Context, ev domain.HostOfflineEvent) {
			if err := e.HandleHostOffline(ctx, ev); err != nil {
				e.log.Warn("handle host.offline alert", "err", err)
			}
		}),
		eventbus.SubscribeTyped(bus, domain.TopicHostOnline, func(ctx context.Context, ev domain.HostOnlineEvent) {
			if err := e.HandleHostOnline(ctx, ev); err != nil {
				e.log.Warn("handle host.online recovery", "err", err)
			}
		}),
	}
	return func() {
		for _, fn := range unsubs {
			fn()
		}
	}
}

// EvaluateOnce executes one full evaluation pass across all enabled periodic rules
// across all organizations, strictly isolating each organization's rules to its
// own hosts and SSL certificates.
func (e *Evaluator) EvaluateOnce(ctx context.Context) error {
	if e.source == nil {
		return nil
	}
	var (
		rules []domain.AlertRule
		err   error
	)
	if multi, ok := e.rules.(domain.MultiOrgRuleLister); ok {
		rules, err = multi.ListAllRules(ctx)
	} else {
		rules, err = e.rules.ListRules(ctx, e.orgID)
	}
	if err != nil {
		return err
	}
	hosts, err := e.source.ListHostSnapshots(ctx)
	if err != nil {
		return err
	}
	certs, err := e.source.ListSSLCertSnapshots(ctx)
	if err != nil {
		return err
	}

	now := e.currentTime()
	for _, rule := range rules {
		if !rule.Enabled {
			e.clearRuleBreaches(rule.ID)
			continue
		}
		ruleOrg := rule.OrgID
		if ruleOrg == "" {
			ruleOrg = domain.DefaultOrgID
		}
		switch rule.MetricType {
		case domain.MetricCPU, domain.MetricMemory, domain.MetricDisk, domain.MetricLoad, domain.MetricHostOffline:
			for _, h := range hosts {
				hostOrg := h.OrgID
				if hostOrg == "" {
					hostOrg = domain.DefaultOrgID
				}
				if hostOrg != ruleOrg {
					continue
				}
				if !rule.Scope.Matches(h.ServerID, h.GroupID) {
					continue
				}
				if rule.MetricType == domain.MetricHostOffline && h.Mode != "" && h.Mode != "agent" {
					continue
				}
				valid, val := extractHostMetric(rule.MetricType, h)
				if !valid {
					continue
				}
				breached := domain.Compare(val, rule.Threshold, rule.Operator)
				targetRef := h.ServerID
				msg := formatMetricMessage(rule, h.ServerName, val)
				if err := e.processEvaluation(ctx, now, rule, h.ServerID, h.ServerName, targetRef, val, breached, msg); err != nil {
					return err
				}
			}
		case domain.MetricSSLExpiring:
			for _, c := range certs {
				certOrg := c.OrgID
				if certOrg == "" {
					certOrg = domain.DefaultOrgID
				}
				if certOrg != ruleOrg {
					continue
				}
				if c.NotAfter <= 0 {
					continue
				}
				if !rule.Scope.Matches(c.ServerID, c.GroupID) {
					continue
				}
				daysRemaining := math.Floor(float64(c.NotAfter-now.Unix())/86400.0*10) / 10
				breached := domain.Compare(daysRemaining, rule.Threshold, rule.Operator)
				msg := formatSSLMessage(rule, c, daysRemaining)
				if err := e.processEvaluation(ctx, now, rule, c.ServerID, c.ServerName, c.TargetRef, daysRemaining, breached, msg); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func extractHostMetric(metricType string, h domain.HostSnapshot) (bool, float64) {
	switch metricType {
	case domain.MetricCPU:
		return h.CPUValid, round1(h.CPUPercent)
	case domain.MetricMemory:
		return h.MemValid, round1(h.MemPercent)
	case domain.MetricDisk:
		return h.DiskValid, round1(h.DiskPercent)
	case domain.MetricLoad:
		return h.LoadValid, round2(h.Load1)
	case domain.MetricHostOffline:
		if h.Online {
			return true, 0
		}
		return true, 1
	default:
		return false, 0
	}
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }
func round2(v float64) float64 { return math.Round(v*100) / 100 }

func (e *Evaluator) clearRuleBreaches(ruleID string) {
	prefix := ruleID + "|"
	e.mu.Lock()
	defer e.mu.Unlock()
	for k := range e.breachSince {
		if strings.HasPrefix(k, prefix) {
			delete(e.breachSince, k)
		}
	}
}

func (e *Evaluator) processEvaluation(
	ctx context.Context,
	now time.Time,
	rule domain.AlertRule,
	serverID, serverName, targetRef string,
	currentVal float64,
	breached bool,
	msg string,
) error {
	key := breachKey(rule.ID, serverID, targetRef)
	nowUnix := now.Unix()

	if !breached {
		e.mu.Lock()
		delete(e.breachSince, key)
		e.mu.Unlock()

		active, err := e.events.FindActiveEvent(ctx, rule.OrgID, rule.ID, serverID, targetRef)
		if err != nil {
			return err
		}
		if active == nil {
			return nil
		}
		deliveryStatus := active.DeliveryStatus
		deliveryErr := active.DeliveryError
		lastNotified := active.LastNotifiedAt
		if rule.NotifyOnRecovery {
			resolvedCopy := *active
			resolvedCopy.State = domain.StateResolved
			resolvedCopy.ResolvedAt = nowUnix
			resolvedCopy.CurrentValue = currentVal
			res := e.dispatch(ctx, rule, resolvedCopy, true)
			deliveryStatus = res.Status
			deliveryErr = res.Error
			if res.Status != domain.DeliveryNoChannel {
				lastNotified = nowUnix
			}
		}
		_, err = e.events.ResolveEvent(ctx, rule.OrgID, active.ID, nowUnix, currentVal, lastNotified, deliveryStatus, deliveryErr)
		return err
	}

	// Breaching: track consecutive breach start for duration_seconds debounce.
	e.mu.Lock()
	start, ok := e.breachSince[key]
	if !ok {
		start = now
		e.breachSince[key] = start
	}
	e.mu.Unlock()

	if rule.DurationSeconds > 0 && now.Sub(start) < time.Duration(rule.DurationSeconds)*time.Second {
		return nil
	}

	active, err := e.events.FindActiveEvent(ctx, rule.OrgID, rule.ID, serverID, targetRef)
	if err != nil {
		return err
	}
	if active == nil {
		ev := &domain.AlertEvent{
			ID:             randomID("ae_"),
			OrgID:          rule.OrgID,
			RuleID:         rule.ID,
			RuleName:       rule.Name,
			ServerID:       serverID,
			ServerName:     serverName,
			TargetRef:      targetRef,
			Severity:       rule.Severity,
			State:          domain.StateFiring,
			CurrentValue:   currentVal,
			ThresholdValue: rule.Threshold,
			Message:        msg,
			FiredAt:        nowUnix,
			ResolvedAt:     0,
			LastNotifiedAt: 0,
			DeliveryStatus: domain.DeliveryNoChannel,
		}
		res := e.dispatch(ctx, rule, *ev, false)
		ev.DeliveryStatus = res.Status
		ev.DeliveryError = res.Error
		if res.Status != domain.DeliveryNoChannel {
			ev.LastNotifiedAt = nowUnix
		}
		_, err = e.events.CreateEvent(ctx, ev)
		return err
	}

	// Active firing event exists: update current value & message, and only re-notify
	// when silence_seconds cooldown has elapsed.
	active.CurrentValue = currentVal
	active.ThresholdValue = rule.Threshold
	active.Message = msg
	active.Severity = rule.Severity
	active.RuleName = rule.Name
	if serverName != "" {
		active.ServerName = serverName
	}

	if rule.SilenceSeconds > 0 && nowUnix-active.LastNotifiedAt >= int64(rule.SilenceSeconds) {
		res := e.dispatch(ctx, rule, *active, false)
		active.DeliveryStatus = res.Status
		active.DeliveryError = res.Error
		if res.Status != domain.DeliveryNoChannel {
			active.LastNotifiedAt = nowUnix
		}
	}
	_, err = e.events.UpdateEvent(ctx, active)
	return err
}

// HandleBackupFailed processes an instant backup.failed eventbus event.
func (e *Evaluator) HandleBackupFailed(ctx context.Context, ev domain.BackupFailedEvent) error {
	orgID := ev.OrgID
	if orgID == "" {
		orgID = e.orgID
	}
	rules, err := e.rules.ListRules(ctx, orgID)
	if err != nil {
		return err
	}
	now := ev.OccurredAt().UTC()
	targetRef := ev.JobID
	if targetRef == "" {
		targetRef = ev.Label
	}
	if targetRef == "" {
		targetRef = "backup"
	}
	msg := fmt.Sprintf("备份任务 %s 执行失败", ev.Label)
	if ev.Error != "" {
		msg = fmt.Sprintf("备份任务 %s 执行失败：%s", ev.Label, ev.Error)
	}
	for _, rule := range rules {
		if !rule.Enabled || rule.MetricType != domain.MetricBackupFailed {
			continue
		}
		if !rule.Scope.Matches(ev.ServerID, ev.GroupID) {
			continue
		}
		if err := e.fireInstantEvent(ctx, now, rule, ev.ServerID, ev.ServerName, targetRef, 1, msg); err != nil {
			return err
		}
	}
	return nil
}

// HandleContainerExited processes an instant container.exited eventbus event.
func (e *Evaluator) HandleContainerExited(ctx context.Context, ev domain.ContainerExitedEvent) error {
	orgID := ev.OrgID
	if orgID == "" {
		orgID = e.orgID
	}
	rules, err := e.rules.ListRules(ctx, orgID)
	if err != nil {
		return err
	}
	now := ev.OccurredAt().UTC()
	targetRef := ev.ContainerID
	if targetRef == "" {
		targetRef = ev.ContainerName
	}
	if targetRef == "" {
		targetRef = "container"
	}
	name := ev.ContainerName
	if name == "" {
		name = targetRef
	}
	msg := fmt.Sprintf("容器 %s 异常退出 (exit=%d)", name, ev.ExitCode)
	if ev.Reason != "" {
		msg += "：" + ev.Reason
	}
	for _, rule := range rules {
		if !rule.Enabled || rule.MetricType != domain.MetricContainerExit {
			continue
		}
		if !rule.Scope.Matches(ev.ServerID, ev.GroupID) {
			continue
		}
		if err := e.fireInstantEvent(ctx, now, rule, ev.ServerID, ev.ServerName, targetRef, float64(ev.ExitCode), msg); err != nil {
			return err
		}
	}
	return nil
}

// HandleHostOffline processes a host.offline eventbus event.
func (e *Evaluator) HandleHostOffline(ctx context.Context, ev domain.HostOfflineEvent) error {
	orgID := ev.OrgID
	if orgID == "" {
		orgID = e.orgID
	}
	rules, err := e.rules.ListRules(ctx, orgID)
	if err != nil {
		return err
	}
	now := ev.OccurredAt().UTC()
	name := ev.ServerName
	if name == "" {
		name = ev.ServerID
	}
	msg := fmt.Sprintf("主机 %s 已离线", name)
	if ev.Reason != "" {
		msg += "：" + ev.Reason
	}
	for _, rule := range rules {
		if !rule.Enabled || rule.MetricType != domain.MetricHostOffline {
			continue
		}
		if !rule.Scope.Matches(ev.ServerID, ev.GroupID) {
			continue
		}
		if err := e.processEvaluation(ctx, now, rule, ev.ServerID, name, ev.ServerID, 1, true, msg); err != nil {
			return err
		}
	}
	return nil
}

// HandleHostOnline processes a host.online eventbus event for immediate recovery.
func (e *Evaluator) HandleHostOnline(ctx context.Context, ev domain.HostOnlineEvent) error {
	orgID := ev.OrgID
	if orgID == "" {
		orgID = e.orgID
	}
	rules, err := e.rules.ListRules(ctx, orgID)
	if err != nil {
		return err
	}
	now := ev.OccurredAt().UTC()
	name := ev.ServerName
	if name == "" {
		name = ev.ServerID
	}
	for _, rule := range rules {
		if !rule.Enabled || rule.MetricType != domain.MetricHostOffline {
			continue
		}
		if !rule.Scope.Matches(ev.ServerID, ev.GroupID) {
			continue
		}
		if err := e.processEvaluation(ctx, now, rule, ev.ServerID, name, ev.ServerID, 0, false, ""); err != nil {
			return err
		}
	}
	return nil
}

func (e *Evaluator) fireInstantEvent(
	ctx context.Context,
	now time.Time,
	rule domain.AlertRule,
	serverID, serverName, targetRef string,
	currentVal float64,
	msg string,
) error {
	nowUnix := now.Unix()
	active, err := e.events.FindActiveEvent(ctx, rule.OrgID, rule.ID, serverID, targetRef)
	if err != nil {
		return err
	}
	if active != nil {
		active.CurrentValue = currentVal
		active.Message = msg
		if rule.SilenceSeconds > 0 && nowUnix-active.LastNotifiedAt >= int64(rule.SilenceSeconds) {
			res := e.dispatch(ctx, rule, *active, false)
			active.DeliveryStatus = res.Status
			active.DeliveryError = res.Error
			if res.Status != domain.DeliveryNoChannel {
				active.LastNotifiedAt = nowUnix
			}
		}
		_, err = e.events.UpdateEvent(ctx, active)
		return err
	}

	// Also respect silence window against a recently resolved event for identical target.
	latest, err := e.events.FindLatestEvent(ctx, rule.OrgID, rule.ID, serverID, targetRef)
	if err != nil {
		return err
	}
	silenced := latest != nil && rule.SilenceSeconds > 0 && latest.LastNotifiedAt > 0 && nowUnix-latest.LastNotifiedAt < int64(rule.SilenceSeconds)

	ev := &domain.AlertEvent{
		ID:             randomID("ae_"),
		OrgID:          rule.OrgID,
		RuleID:         rule.ID,
		RuleName:       rule.Name,
		ServerID:       serverID,
		ServerName:     serverName,
		TargetRef:      targetRef,
		Severity:       rule.Severity,
		State:          domain.StateFiring,
		CurrentValue:   currentVal,
		ThresholdValue: rule.Threshold,
		Message:        msg,
		FiredAt:        nowUnix,
		ResolvedAt:     0,
		LastNotifiedAt: 0,
		DeliveryStatus: domain.DeliveryNoChannel,
	}
	if !silenced {
		res := e.dispatch(ctx, rule, *ev, false)
		ev.DeliveryStatus = res.Status
		ev.DeliveryError = res.Error
		if res.Status != domain.DeliveryNoChannel {
			ev.LastNotifiedAt = nowUnix
		}
	}
	_, err = e.events.CreateEvent(ctx, ev)
	return err
}

func (e *Evaluator) dispatch(ctx context.Context, rule domain.AlertRule, ev domain.AlertEvent, isRecovery bool) domain.DeliveryResult {
	if len(rule.ChannelIDs) == 0 || e.notifier == nil {
		return domain.DeliveryResult{Status: domain.DeliveryNoChannel}
	}
	subject, text := renderNotification(rule, ev, isRecovery)
	return e.notifier.Dispatch(ctx, rule.ChannelIDs, domain.AlertNotification{
		Rule:       rule,
		Event:      ev,
		IsRecovery: isRecovery,
		Subject:    subject,
		Text:       text,
	})
}

func renderNotification(rule domain.AlertRule, ev domain.AlertEvent, isRecovery bool) (string, string) {
	prefix := "[OpsHub 告警]"
	statusText := "触发"
	if isRecovery {
		prefix = "[OpsHub 恢复]"
		statusText = "已恢复"
	}
	target := ev.ServerName
	if target == "" {
		target = ev.ServerID
	}
	if target == "" {
		target = ev.TargetRef
	}
	subject := fmt.Sprintf("%s [%s] %s - %s", prefix, strings.ToUpper(rule.Severity), rule.Name, target)
	var b strings.Builder
	b.WriteString(subject)
	b.WriteString("\n状态: ")
	b.WriteString(statusText)
	if ev.ServerName != "" || ev.ServerID != "" {
		b.WriteString("\n主机: ")
		if ev.ServerName != "" {
			b.WriteString(ev.ServerName)
		} else {
			b.WriteString(ev.ServerID)
		}
	}
	if ev.Message != "" {
		b.WriteString("\n详情: ")
		b.WriteString(ev.Message)
	}
	// Sanitize characters rejected by strict webhook bots (e.g. <, >, @ in DingTalk/Feishu/Telegram).
	clean := sanitizeNotificationText(b.String())
	cleanSubj := sanitizeNotificationText(subject)
	return cleanSubj, clean
}

func sanitizeNotificationText(s string) string {
	r := strings.NewReplacer("<", "(", ">", ")", "@", "(at)")
	out := r.Replace(s)
	if len(out) > 1800 {
		out = out[:1800]
	}
	return out
}

func formatMetricMessage(rule domain.AlertRule, serverName string, val float64) string {
	if serverName == "" {
		serverName = "unknown"
	}
	switch rule.MetricType {
	case domain.MetricCPU:
		return fmt.Sprintf("主机 %s CPU 使用率 %.1f%% 超过阈值 %.1f%%", serverName, val, rule.Threshold)
	case domain.MetricMemory:
		return fmt.Sprintf("主机 %s 内存使用率 %.1f%% 超过阈值 %.1f%%", serverName, val, rule.Threshold)
	case domain.MetricDisk:
		return fmt.Sprintf("主机 %s 根磁盘使用率 %.1f%% 超过阈值 %.1f%%", serverName, val, rule.Threshold)
	case domain.MetricLoad:
		return fmt.Sprintf("主机 %s 1分钟负载 %.2f 超过阈值 %.2f", serverName, val, rule.Threshold)
	case domain.MetricHostOffline:
		return fmt.Sprintf("主机 %s 当前离线", serverName)
	default:
		return fmt.Sprintf("主机 %s 触发规则 %s (当前值 %.2f)", serverName, rule.Name, val)
	}
}

func formatSSLMessage(rule domain.AlertRule, cert domain.SSLCertSnapshot, daysRemaining float64) string {
	name := cert.SiteName
	if len(cert.Domains) > 0 {
		name = cert.Domains[0]
	}
	if daysRemaining <= 0 {
		return fmt.Sprintf("站点 %s 的 SSL 证书已过期", name)
	}
	return fmt.Sprintf("站点 %s 的 SSL 证书将在 %.1f 天后过期 (阈值 %.0f 天)", name, daysRemaining, rule.Threshold)
}
