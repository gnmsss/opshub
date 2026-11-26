package app_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	alertingapp "opshub/internal/modules/alerting/app"
	"opshub/internal/modules/alerting/domain"
	"opshub/internal/modules/alerting/infra"
	platformdb "opshub/internal/platform/db"
	"opshub/internal/platform/eventbus"
	"opshub/internal/server/store"
)

type stubDataSource struct {
	mu    sync.RWMutex
	hosts []domain.HostSnapshot
	certs []domain.SSLCertSnapshot
}

func (s *stubDataSource) SetHosts(hosts []domain.HostSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts = append([]domain.HostSnapshot(nil), hosts...)
}

func (s *stubDataSource) SetCerts(certs []domain.SSLCertSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.certs = append([]domain.SSLCertSnapshot(nil), certs...)
}

func (s *stubDataSource) ListHostSnapshots(_ context.Context) ([]domain.HostSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]domain.HostSnapshot(nil), s.hosts...), nil
}

func (s *stubDataSource) ListSSLCertSnapshots(_ context.Context) ([]domain.SSLCertSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]domain.SSLCertSnapshot(nil), s.certs...), nil
}

type recordedDispatch struct {
	ChannelIDs   []string
	Notification domain.AlertNotification
}

type stubNotifier struct {
	mu        sync.Mutex
	calls     []recordedDispatch
	forceFail string
}

func (n *stubNotifier) Dispatch(_ context.Context, channelIDs []string, notification domain.AlertNotification) domain.DeliveryResult {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls = append(n.calls, recordedDispatch{
		ChannelIDs:   append([]string(nil), channelIDs...),
		Notification: notification,
	})
	if len(channelIDs) == 0 {
		return domain.DeliveryResult{Status: domain.DeliveryNoChannel}
	}
	if n.forceFail != "" {
		return domain.DeliveryResult{Status: domain.DeliveryFailed, Error: n.forceFail}
	}
	return domain.DeliveryResult{Status: domain.DeliverySent}
}

func (n *stubNotifier) Calls() []recordedDispatch {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]recordedDispatch(nil), n.calls...)
}

func (n *stubNotifier) Reset() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls = nil
}

func newTestAlertingEnv(t *testing.T) (*alertingapp.Service, *alertingapp.Evaluator, *stubDataSource, *stubNotifier, *time.Time) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "opshub.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	pdb := platformdb.Wrap(st.DB(), platformdb.DialectSQLite)
	repo := infra.NewRepository(pdb)
	svc := alertingapp.NewService(repo, repo)
	ds := &stubDataSource{}
	notifier := &stubNotifier{}
	eval := alertingapp.NewEvaluator(repo, repo, ds, notifier, nil)

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	eval.SetNow(func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	})
	return svc, eval, ds, notifier, &now
}

func TestBuiltinRulesSeedingAndCRUD(t *testing.T) {
	svc, _, _, _, _ := newTestAlertingEnv(t)
	ctx := t.Context()

	// Seed twice to verify strict idempotency.
	if err := svc.EnsureBuiltinRules(ctx, domain.DefaultOrgID); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	if err := svc.EnsureBuiltinRules(ctx, domain.DefaultOrgID); err != nil {
		t.Fatalf("second seed: %v", err)
	}

	rules, err := svc.ListRules(ctx, domain.DefaultOrgID)
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	if len(rules) != 8 {
		t.Fatalf("expected 8 built-in rules, got %d", len(rules))
	}

	// Verify built-in rules are editable and toggleable, but protected from deletion.
	if err := svc.DeleteRule(ctx, domain.DefaultOrgID, "builtin_cpu_high"); !errors.Is(err, domain.ErrBuiltinProtected) {
		t.Fatalf("expected ErrBuiltinProtected on builtin delete, got %v", err)
	}

	toggled, err := svc.ToggleRule(ctx, domain.DefaultOrgID, "builtin_cpu_high", nil)
	if err != nil {
		t.Fatalf("toggle builtin rule: %v", err)
	}
	if toggled.Enabled {
		t.Fatalf("expected toggled builtin rule to become disabled")
	}

	// Create custom rule, update it, and delete it.
	created, err := svc.CreateRule(ctx, domain.DefaultOrgID, domain.AlertRule{
		Name:             "Custom Load Alert",
		MetricType:       domain.MetricLoad,
		Operator:         domain.OpGT,
		Threshold:        4.5,
		DurationSeconds:  120,
		SilenceSeconds:   300,
		Severity:         domain.SeverityWarning,
		NotifyOnRecovery: true,
		ChannelIDs:       []string{"ch-1"},
		Scope:            domain.RuleScope{ServerIDs: []string{"srv-1"}},
		Enabled:          true,
	})
	if err != nil {
		t.Fatalf("create custom rule: %v", err)
	}
	if created.ID == "" || created.Builtin {
		t.Fatalf("unexpected created rule: %+v", created)
	}

	nextThresh := 6.0
	updated, err := svc.UpdateRule(ctx, domain.DefaultOrgID, created.ID, alertingapp.RulePatch{
		Threshold: &nextThresh,
	})
	if err != nil {
		t.Fatalf("update custom rule: %v", err)
	}
	if updated.Threshold != 6.0 {
		t.Fatalf("expected updated threshold 6.0, got %v", updated.Threshold)
	}

	if err := svc.DeleteRule(ctx, domain.DefaultOrgID, created.ID); err != nil {
		t.Fatalf("delete custom rule: %v", err)
	}
	if _, err := svc.GetRule(ctx, domain.DefaultOrgID, created.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestDebounceSilenceAndAutoRecoveryStateMachine(t *testing.T) {
	svc, eval, ds, notifier, now := newTestAlertingEnv(t)
	ctx := t.Context()

	// Disable all built-ins so we isolate our test rule cleanly.
	rules, err := svc.ListRules(ctx, domain.DefaultOrgID)
	if err != nil {
		t.Fatal(err)
	}
	f := false
	for _, r := range rules {
		if _, err := svc.ToggleRule(ctx, domain.DefaultOrgID, r.ID, &f); err != nil {
			t.Fatal(err)
		}
	}

	rule, err := svc.CreateRule(ctx, domain.DefaultOrgID, domain.AlertRule{
		Name:             "CPU High Debounce Test",
		MetricType:       domain.MetricCPU,
		Operator:         domain.OpGTE,
		Threshold:        85,
		DurationSeconds:  180,
		SilenceSeconds:   600,
		Severity:         domain.SeverityCritical,
		NotifyOnRecovery: true,
		ChannelIDs:       []string{"chan-wecom"},
		Enabled:          true,
	})
	if err != nil {
		t.Fatal(err)
	}

	host := domain.HostSnapshot{
		ServerID:   "srv-1",
		ServerName: "prod-web-01",
		Mode:       "agent",
		Online:     true,
		CPUValid:   true,
		CPUPercent: 92.5,
	}
	ds.SetHosts([]domain.HostSnapshot{host})

	// t = 0s: first breach observed -> starts debounce window, must NOT fire.
	if err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(notifier.Calls()) != 0 {
		t.Fatalf("expected 0 notifications at t=0s, got %d", len(notifier.Calls()))
	}

	// t = 120s: still below 180s duration -> must NOT fire.
	*now = now.Add(120 * time.Second)
	if err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(notifier.Calls()) != 0 {
		t.Fatalf("expected 0 notifications at t=120s, got %d", len(notifier.Calls()))
	}

	// t = 150s: brief drop below threshold resets debounce window.
	*now = now.Add(30 * time.Second)
	host.CPUPercent = 50.0
	ds.SetHosts([]domain.HostSnapshot{host})
	if err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}

	// t = 180s: breach starts again -> must NOT fire immediately because debounce reset.
	*now = now.Add(30 * time.Second)
	host.CPUPercent = 91.0
	ds.SetHosts([]domain.HostSnapshot{host})
	if err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(notifier.Calls()) != 0 {
		t.Fatalf("expected debounce reset to prevent firing at new breach t=0, got %d", len(notifier.Calls()))
	}

	// t = 359s (179s since restart): still must NOT fire.
	*now = now.Add(179 * time.Second)
	if err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(notifier.Calls()) != 0 {
		t.Fatalf("expected no fire at 179s, got %d", len(notifier.Calls()))
	}

	// t = 360s (180s since restart): MUST FIRE!
	*now = now.Add(1 * time.Second)
	if err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	calls := notifier.Calls()
	if len(calls) != 1 || calls[0].Notification.IsRecovery {
		t.Fatalf("expected 1 firing notification, got %+v", calls)
	}
	events, err := svc.ListEvents(ctx, domain.EventFilter{OrgID: domain.DefaultOrgID, State: domain.StateFiring})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].RuleID != rule.ID || events[0].DeliveryStatus != domain.DeliverySent {
		t.Fatalf("unexpected firing events: %+v", events)
	}

	// Silence window deduplication: evaluate at +300s and +599s -> NO duplicate notifications.
	*now = now.Add(300 * time.Second)
	if err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(299 * time.Second)
	if err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(notifier.Calls()) != 1 {
		t.Fatalf("expected silence window to deduplicate notifications, got %d calls", len(notifier.Calls()))
	}

	// +600s elapsed since last_notified_at -> re-notifies while still breaching!
	*now = now.Add(1 * time.Second)
	if err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(notifier.Calls()) != 2 {
		t.Fatalf("expected re-notification after silence window, got %d calls", len(notifier.Calls()))
	}

	// Auto-recovery: metric drops to 40% -> resolves event & sends recovery notification!
	*now = now.Add(30 * time.Second)
	host.CPUPercent = 40.0
	ds.SetHosts([]domain.HostSnapshot{host})
	if err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	calls = notifier.Calls()
	if len(calls) != 3 || !calls[2].Notification.IsRecovery {
		t.Fatalf("expected recovery notification as 3rd call, got %+v", calls)
	}
	counts, err := svc.ActiveAlertCounts(ctx, domain.DefaultOrgID)
	if err != nil {
		t.Fatal(err)
	}
	if counts.ActiveTotal != 0 {
		t.Fatalf("expected 0 active alerts after recovery, got %+v", counts)
	}
	resolved, err := svc.ListEvents(ctx, domain.EventFilter{OrgID: domain.DefaultOrgID, State: domain.StateResolved})
	if err != nil {
		t.Fatal(err)
	}
	if len(resolved) != 1 || resolved[0].ResolvedAt == 0 {
		t.Fatalf("expected 1 resolved event with resolved_at > 0, got %+v", resolved)
	}
}

func TestSSLCertExpiryAndNoChannelDelivery(t *testing.T) {
	svc, eval, ds, notifier, now := newTestAlertingEnv(t)
	ctx := t.Context()

	// Disable non-SSL built-in rules, keep built-in 14d & 7d SSL rules enabled (with no channels bound).
	rules, err := svc.ListRules(ctx, domain.DefaultOrgID)
	if err != nil {
		t.Fatal(err)
	}
	f := false
	for _, r := range rules {
		if r.MetricType != domain.MetricSSLExpiring {
			if _, err := svc.ToggleRule(ctx, domain.DefaultOrgID, r.ID, &f); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Certificate expiring in 5 days should trigger both 14d (warning) and 7d (critical) rules.
	ds.SetCerts([]domain.SSLCertSnapshot{{
		TargetRef:  "site:s1:example.com",
		SiteName:   "example.com",
		ServerID:   "srv-1",
		ServerName: "web-01",
		Domains:    []string{"example.com"},
		NotAfter:   now.Add(5 * 24 * time.Hour).Unix(),
	}})

	if err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	counts, err := svc.ActiveAlertCounts(ctx, domain.DefaultOrgID)
	if err != nil {
		t.Fatal(err)
	}
	if counts.ActiveTotal != 2 || counts.Critical != 1 || counts.Warning != 1 {
		t.Fatalf("expected 1 critical + 1 warning SSL alert, got %+v", counts)
	}
	events, err := svc.ListEvents(ctx, domain.EventFilter{OrgID: domain.DefaultOrgID, State: domain.StateFiring})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if ev.DeliveryStatus != domain.DeliveryNoChannel {
			t.Fatalf("expected delivery_status=no_channel when no channel bound, got %q", ev.DeliveryStatus)
		}
	}
	if len(notifier.Calls()) != 0 {
		t.Fatalf("expected 0 notifier dispatches when no channels bound, got %d", len(notifier.Calls()))
	}
}

func TestEventBusDrivenBackupContainerAndHostAlerts(t *testing.T) {
	svc, eval, _, notifier, _ := newTestAlertingEnv(t)
	ctx := t.Context()

	// Bind a channel to built-in backup_failed, container_exit, and host_offline rules,
	// and set host_offline duration_seconds=0 so instant eventbus test fires immediately.
	for _, id := range []string{"builtin_backup_failed", "builtin_container_exit", "builtin_host_offline"} {
		chans := []string{"ch-ops"}
		patch := alertingapp.RulePatch{ChannelIDs: &chans}
		if id == "builtin_host_offline" {
			zero := 0
			patch.DurationSeconds = &zero
		}
		if _, err := svc.UpdateRule(ctx, domain.DefaultOrgID, id, patch); err != nil {
			t.Fatal(err)
		}
	}

	bus := eventbus.New(32, 2, nil)
	unsub := eval.SubscribeEventBus(bus)
	defer func() {
		unsub()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = bus.Shutdown(shutdownCtx)
	}()

	bus.Publish(ctx, domain.BackupFailedEvent{
		OrgID:      domain.DefaultOrgID,
		ServerID:   "srv-db",
		ServerName: "db-01",
		JobID:      "job-nightly",
		Label:      "Nightly MySQL",
		Error:      "S3 upload timeout",
		At:         time.Now().UTC(),
	})
	bus.Publish(ctx, domain.ContainerExitedEvent{
		OrgID:         domain.DefaultOrgID,
		ServerID:      "srv-app",
		ServerName:    "app-01",
		ContainerID:   "cid-1234",
		ContainerName: "api-worker",
		ExitCode:      137,
		At:            time.Now().UTC(),
	})
	bus.Publish(ctx, domain.HostOfflineEvent{
		OrgID:      domain.DefaultOrgID,
		ServerID:   "srv-edge",
		ServerName: "edge-01",
		Reason:     "heartbeat timeout",
		At:         time.Now().UTC(),
	})

	// Wait briefly for async eventbus workers to process all 3 events.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		counts, err := svc.ActiveAlertCounts(ctx, domain.DefaultOrgID)
		if err == nil && counts.ActiveTotal == 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	counts, err := svc.ActiveAlertCounts(ctx, domain.DefaultOrgID)
	if err != nil {
		t.Fatal(err)
	}
	if counts.ActiveTotal != 3 || counts.Critical != 2 || counts.Warning != 1 {
		t.Fatalf("expected 3 eventbus-triggered alerts (2 critical, 1 warning), got %+v", counts)
	}

	// Publish HostOnlineEvent to auto-resolve host_offline alert!
	bus.Publish(ctx, domain.HostOnlineEvent{
		OrgID:      domain.DefaultOrgID,
		ServerID:   "srv-edge",
		ServerName: "edge-01",
		At:         time.Now().UTC(),
	})
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := svc.ActiveAlertCounts(ctx, domain.DefaultOrgID)
		if err == nil && c.ActiveTotal == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	counts, err = svc.ActiveAlertCounts(ctx, domain.DefaultOrgID)
	if err != nil {
		t.Fatal(err)
	}
	if counts.ActiveTotal != 2 {
		t.Fatalf("expected 2 active alerts after host.online auto-recovery, got %+v", counts)
	}
	calls := notifier.Calls()
	foundRecovery := false
	for _, c := range calls {
		if c.Notification.IsRecovery && c.Notification.Event.ServerID == "srv-edge" {
			foundRecovery = true
		}
	}
	if !foundRecovery {
		t.Fatalf("expected recovery notification for srv-edge, got %+v", calls)
	}
}

func TestEvaluatorRunGracefulShutdown(t *testing.T) {
	_, eval, _, _, _ := newTestAlertingEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		eval.Run(ctx, 10*time.Millisecond)
	}()
	time.Sleep(35 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("evaluator Run did not shut down promptly on context cancel")
	}
}
