package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	platformdb "opshub/internal/platform/db"
)

func notificationTestFixture(t *testing.T) (*Store, *User, string, NotificationTestPolicy) {
	t.Helper()
	s, u, session, c := notificationFixture(t)
	c.Provider = "wecom"
	r, e := s.CreateNotificationChannel(context.Background(), u.ID, session, c)
	if e != nil {
		t.Fatal(e)
	}
	return s, u, session, NotificationTestPolicy{Enabled: true, UserID: u.ID, ChannelID: r.ID, ChannelRevision: r.Revision, TargetLabel: "合成测试群", TargetHint: "部署描述并非目标证明"}
}
func prepareTestDelivery(t *testing.T, s *Store, u *User, session string, p NotificationTestPolicy) (*NotificationTestDelivery, string) {
	t.Helper()
	id, e := s.StartAuditEntry(context.Background(), u, "POST /api/notification-tests/preview", "")
	if e != nil {
		t.Fatal(e)
	}
	r, token, e := prepareNotificationTestCompatible(s, p, u.ID, session, id)
	if e != nil {
		t.Fatal(e)
	}
	return r, token
}
func dispatchAudit(t *testing.T, s *Store, u *User, id string) int64 {
	t.Helper()
	a, e := s.StartAuditEntry(context.Background(), u, "POST /api/notification-tests/{id}/execute", id)
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func TestNotificationTestLifecycle(t *testing.T) {
	s, u, session, p := notificationTestFixture(t)
	ctx := context.Background()
	r, token := prepareTestDelivery(t, s, u, session, p)
	if len(token) != 64 || len(r.ID) != 32 || r.Sequence < 1 || r.Status != "prepared" || r.ExpiresAt-r.CreatedAt != 300 || r.Reason != "awaiting_confirmation" {
		t.Fatal(r)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), token) || strings.Contains(string(b), r.TokenHash) || strings.Contains(string(b), r.SessionHash) {
		t.Fatal("secret metadata")
	}
	audit := dispatchAudit(t, s, u, r.ID)
	claimed, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, token, audit)
	if e != nil || !yes || claimed.Status != "sending" {
		t.Fatal(claimed, yes, e)
	}
	if _, yes, e = s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, token, audit); e != nil || yes {
		t.Fatal(yes, e)
	}
	if e = s.FinishNotificationTest(ctx, r.ID, "accepted"); e != nil {
		t.Fatal(e)
	}
	if e = s.FinishNotificationTest(ctx, r.ID, "unknown"); !errors.Is(e, ErrNotificationConflict) {
		t.Fatal(e)
	}
	if _, yes, e = s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, token, audit); e != nil || yes {
		t.Fatal(yes, e)
	}
	p.Enabled = false
	got, e := s.GetNotificationTest(ctx, p, u.ID, session, r.ID)
	if e != nil || got.Status != "accepted" {
		t.Fatal(got, e)
	}
	rows, e := s.ListNotificationTests(ctx, p, u.ID, session, 0, 51)
	if e != nil || len(rows) != 1 {
		t.Fatal(rows, e)
	}
	rows, e = s.ListNotificationTests(ctx, p, u.ID, session, r.Sequence, 51)
	if e != nil || len(rows) != 0 {
		t.Fatal(rows, e)
	}
	if _, _, e = s.PrepareNotificationTest(ctx, p, u.ID, session, 1); !errors.Is(e, ErrNotificationForbidden) {
		t.Fatal(e)
	}
}
func TestNotificationTestGuards(t *testing.T) {
	s, u, session, p := notificationTestFixture(t)
	ctx := context.Background()
	r, token := prepareTestDelivery(t, s, u, session, p)
	audit := dispatchAudit(t, s, u, r.ID)
	other, e := s.CreateSession(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct {
		p              NotificationTestPolicy
		session, token string
		audit          int64
	}{{p, session, "wrong", audit}, {p, other, token, audit}, {p, session, token, r.AuditID}} {
		if _, yes, e := s.ClaimNotificationTest(ctx, c.p, u.ID, c.session, r.ID, c.token, c.audit); e == nil || yes {
			t.Fatal("guard bypass")
		}
	}
	changed := p
	changed.TargetHint = "different"
	if _, yes, e := s.ClaimNotificationTest(ctx, changed, u.ID, session, r.ID, token, audit); e == nil || yes {
		t.Fatal("policy drift")
	}
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET expires_at=? WHERE id=?", time.Now().Unix()-1, r.ID); e != nil {
		t.Fatal(e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, token, audit); e == nil || yes {
		t.Fatal("expired")
	}
	p.UserID++
	if _, e = s.GetNotificationTest(ctx, p, u.ID, session, r.ID); e == nil {
		t.Fatal("wrong policy owner")
	}
}
func TestNotificationTestRecoveryAndGlobalBarrier(t *testing.T) {
	s, u, session, p := notificationTestFixture(t)
	ctx := context.Background()
	one, token := prepareTestDelivery(t, s, u, session, p)
	two, _ := prepareTestDelivery(t, s, u, session, p)
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, one.ID, token, dispatchAudit(t, s, u, one.ID)); e != nil || !yes {
		t.Fatal(yes, e)
	}
	if e := s.RecoverNotificationTests(ctx); e != nil {
		t.Fatal(e)
	}
	a, _ := s.GetNotificationTest(ctx, p, u.ID, session, one.ID)
	b, _ := s.GetNotificationTest(ctx, p, u.ID, session, two.ID)
	if a.Status != "unknown" || b.Status != "not_attempted" || a.Reason != "process_interrupted" {
		t.Fatal(a, b)
	}
	if blocked, e := s.NotificationTestsBlocked(ctx); e != nil || !blocked {
		t.Fatal(blocked, e)
	}
	three, token3 := prepareTestDelivery(t, s, u, session, p)
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, three.ID, token3, dispatchAudit(t, s, u, three.ID)); e == nil || yes {
		t.Fatal("unknown re-dispatch")
	}
}
func TestNotificationTestCapacityAndConcurrentClaim(t *testing.T) {
	s, u, session, p := notificationTestFixture(t)
	ctx := context.Background()
	r, token := prepareTestDelivery(t, s, u, session, p)
	for i := 0; i < 4; i++ {
		prepareTestDelivery(t, s, u, session, p)
	}
	audit, _ := s.StartAuditEntry(ctx, u, "POST /api/notification-tests/preview", "")
	if _, _, e := s.PrepareNotificationTest(ctx, p, u.ID, session, audit); !errors.Is(e, ErrNotificationConflict) {
		t.Fatal(e)
	}
	a := dispatchAudit(t, s, u, r.ID)
	var wg sync.WaitGroup
	results := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, yes, _ := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, token, a)
			results <- yes
		}()
	}
	wg.Wait()
	close(results)
	count := 0
	for yes := range results {
		if yes {
			count++
		}
	}
	if count != 1 {
		t.Fatal(count)
	}
}
func TestNotificationTestPolicyValidation(t *testing.T) {
	if ValidateNotificationTestPolicy(NotificationTestPolicy{}) != nil {
		t.Fatal("disabled default")
	}
	_, _, _, p := notificationTestFixture(t)
	for _, label := range []string{"", strings.Repeat("x", 121), "line\nbreak", " padded"} {
		q := p
		q.TargetLabel = label
		if ValidateNotificationTestPolicy(q) == nil {
			t.Fatal("invalid label")
		}
	}
}
func TestNotificationTestExpiryCapacityCooldownAndChannelDrift(t *testing.T) {
	s, u, session, p := notificationTestFixture(t)
	ctx := context.Background()
	one, token := prepareTestDelivery(t, s, u, session, p)
	if _, _, e := s.ClaimNotificationTest(ctx, p, u.ID, session, one.ID, token, dispatchAudit(t, s, u, one.ID)); e != nil {
		t.Fatal(e)
	}
	if e := s.FinishNotificationTest(ctx, one.ID, "accepted"); e != nil {
		t.Fatal(e)
	}
	two, token2 := prepareTestDelivery(t, s, u, session, p)
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, two.ID, token2, dispatchAudit(t, s, u, two.ID)); e == nil || yes {
		t.Fatal("cooldown bypass")
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, one.ID); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE notification_channels SET revision=revision+1 WHERE id=?", p.ChannelID); e != nil {
		t.Fatal(e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, two.ID, token2, dispatchAudit(t, s, u, two.ID)); e == nil || yes {
		t.Fatal("channel revision bypass")
	}
	p.ChannelRevision++
	for i := 0; i < 4; i++ {
		prepareTestDelivery(t, s, u, session, p)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET expires_at=? WHERE status='prepared'", time.Now().Unix()-1); e != nil {
		t.Fatal(e)
	}
	prepareTestDelivery(t, s, u, session, p)
}

func TestNotificationTestDifferentIDsGlobalClaim(t *testing.T) {
	s, u, session, p := notificationTestFixture(t)
	ctx := context.Background()
	one, token1 := prepareTestDelivery(t, s, u, session, p)
	two, token2 := prepareTestDelivery(t, s, u, session, p)
	type input struct {
		id, token string
		audit     int64
	}
	inputs := []input{{one.ID, token1, dispatchAudit(t, s, u, one.ID)}, {two.ID, token2, dispatchAudit(t, s, u, two.ID)}}
	type outcome struct {
		claimed bool
		err     error
	}
	out := make(chan outcome, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, in := range inputs {
		wg.Add(1)
		go func(in input) {
			defer wg.Done()
			<-start
			_, claimed, err := s.ClaimNotificationTest(ctx, p, u.ID, session, in.id, in.token, in.audit)
			out <- outcome{claimed, err}
		}(in)
	}
	close(start)
	wg.Wait()
	close(out)
	winners := 0
	for r := range out {
		if r.claimed {
			winners++
			if r.err != nil {
				t.Fatal(r.err)
			}
		} else if !errors.Is(r.err, ErrNotificationConflict) {
			t.Fatalf("unexpected losing error: %v", r.err)
		}
	}
	if winners != 1 {
		t.Fatalf("global winners=%d", winners)
	}
	var sending, prepared int
	if e := s.db.QueryRow("SELECT sum(status='sending'),sum(status='prepared') FROM notification_test_deliveries").Scan(&sending, &prepared); e != nil {
		t.Fatal(e)
	}
	if sending != 1 || prepared != 1 {
		t.Fatal(sending, prepared)
	}
}
func TestNotificationTestCooldownExpiresAllowsClaim(t *testing.T) {
	s, u, session, p := notificationTestFixture(t)
	ctx := context.Background()
	one, token := prepareTestDelivery(t, s, u, session, p)
	if _, claimed, e := s.ClaimNotificationTest(ctx, p, u.ID, session, one.ID, token, dispatchAudit(t, s, u, one.ID)); e != nil || !claimed {
		t.Fatal(claimed, e)
	}
	if e := s.FinishNotificationTest(ctx, one.ID, "accepted"); e != nil {
		t.Fatal(e)
	}
	two, token2 := prepareTestDelivery(t, s, u, session, p)
	audit := dispatchAudit(t, s, u, two.ID)
	if _, claimed, e := s.ClaimNotificationTest(ctx, p, u.ID, session, two.ID, token2, audit); !errors.Is(e, ErrNotificationConflict) || claimed {
		t.Fatal(claimed, e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, one.ID); e != nil {
		t.Fatal(e)
	}
	if r, claimed, e := s.ClaimNotificationTest(ctx, p, u.ID, session, two.ID, token2, audit); e != nil || !claimed || r.Status != "sending" {
		t.Fatal(r, claimed, e)
	}
}
func TestNotificationTestChannelDriftWithoutCooldown(t *testing.T) {
	s, u, session, p := notificationTestFixture(t)
	ctx := context.Background()
	r, token := prepareTestDelivery(t, s, u, session, p)
	if _, e := s.db.Exec("UPDATE notification_channels SET revision=revision+1 WHERE id=?", p.ChannelID); e != nil {
		t.Fatal(e)
	}
	if _, claimed, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, token, dispatchAudit(t, s, u, r.ID)); !errors.Is(e, ErrNotificationConflict) || claimed {
		t.Fatal(claimed, e)
	}
	current, e := s.GetNotificationTest(ctx, p, u.ID, session, r.ID)
	if e != nil || current.Status != "prepared" || current.StartedAt != 0 {
		t.Fatal(current, e)
	}
}

func legacyNotificationPolicyHash(t *testing.T, p NotificationTestPolicy) string {
	t.Helper()
	type oldPolicy struct {
		Enabled         bool
		UserID          int64
		ChannelID       string
		ChannelRevision int64
		TargetLabel     string
		TargetHint      string
	}
	b, e := json.Marshal(struct {
		Version string
		Policy  oldPolicy
		Text    string
	}{"wecom-manual-test-v1", oldPolicy{p.Enabled, p.UserID, p.ChannelID, p.ChannelRevision, p.TargetLabel, p.TargetHint}, NotificationTestText})
	if e != nil {
		t.Fatal(e)
	}
	return HashToken(string(b))
}
func TestNotificationTestProviderHashCompatibility(t *testing.T) {
	_, _, _, p := notificationTestFixture(t)
	old := legacyNotificationPolicyHash(t, p)
	for _, provider := range []string{"", "wecom"} {
		p.Provider = provider
		got, e := NotificationTestPolicyHash(p)
		if e != nil || got != old || NotificationTestProvider(p) != "wecom" {
			t.Fatal("legacy hash changed", e)
		}
	}
	p.Provider = "feishu"
	got, e := NotificationTestPolicyHash(p)
	if e != nil || got == old || NotificationTestProvider(p) != "feishu" {
		t.Fatal("missing scope separation")
	}
	p.Provider = "unsupported"
	if ValidateNotificationTestPolicy(p) == nil || NotificationTestProvider(p) != "" {
		t.Fatal("unsupported provider")
	}
}
func TestNotificationTestFeishuBindingAndSharedBarrier(t *testing.T) {
	s, u, session, wecom := notificationTestFixture(t)
	ctx := context.Background()
	c := NotificationChannel{ID: RandomToken(8), Name: "飞书测试", Provider: "feishu", SchemaVersion: 1, EncryptedConfig: "synthetic"}
	channel, e := s.CreateNotificationChannel(ctx, u.ID, session, c)
	if e != nil {
		t.Fatal(e)
	}
	p := wecom
	p.Provider = "feishu"
	p.ChannelID = channel.ID
	p.ChannelRevision = channel.Revision
	r, token := prepareTestDelivery(t, s, u, session, p)
	if r.Provider != "feishu" {
		t.Fatal(r)
	}
	audit := dispatchAudit(t, s, u, r.ID)
	wrong := p
	wrong.Provider = "wecom"
	if _, yes, e := s.ClaimNotificationTest(ctx, wrong, u.ID, session, r.ID, token, audit); e == nil || yes {
		t.Fatal("wrong provider claim")
	}
	// Even a row with the correct policy hash cannot cross provider boundaries.
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET provider='wecom' WHERE id=?", r.ID); e != nil {
		t.Fatal(e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, token, audit); e == nil || yes {
		t.Fatal("row provider bypass")
	}
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET provider='feishu' WHERE id=?", r.ID); e != nil {
		t.Fatal(e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, token, audit); e != nil || !yes {
		t.Fatal(yes, e)
	}
	if e = s.FinishNotificationTest(ctx, r.ID, "unknown"); e != nil {
		t.Fatal(e)
	}
	// Exclude cooldown as the reason for rejection: unknown itself must block.
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, r.ID); e != nil {
		t.Fatal(e)
	}
	other, otherToken := prepareTestDelivery(t, s, u, session, wecom)
	if _, yes, e := s.ClaimNotificationTest(ctx, wecom, u.ID, session, other.ID, otherToken, dispatchAudit(t, s, u, other.ID)); !errors.Is(e, ErrNotificationConflict) || yes {
		t.Fatal("cross provider unknown barrier bypass", yes, e)
	}
}

func TestNotificationTestCrossProviderCooldownExpires(t *testing.T) {
	s, u, session, wecom := notificationTestFixture(t)
	ctx := context.Background()
	channel, err := s.CreateNotificationChannel(ctx, u.ID, session, NotificationChannel{ID: RandomToken(8), Name: "synthetic feishu", Provider: "feishu", SchemaVersion: 1, EncryptedConfig: "synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	feishu := wecom
	feishu.Provider, feishu.ChannelID, feishu.ChannelRevision = "feishu", channel.ID, channel.Revision
	first, token := prepareTestDelivery(t, s, u, session, feishu)
	if _, claimed, err := s.ClaimNotificationTest(ctx, feishu, u.ID, session, first.ID, token, dispatchAudit(t, s, u, first.ID)); err != nil || !claimed {
		t.Fatal(claimed, err)
	}
	if err := s.FinishNotificationTest(ctx, first.ID, "accepted"); err != nil {
		t.Fatal(err)
	}
	second, secondToken := prepareTestDelivery(t, s, u, session, wecom)
	audit := dispatchAudit(t, s, u, second.ID)
	if _, claimed, err := s.ClaimNotificationTest(ctx, wecom, u.ID, session, second.ID, secondToken, audit); !errors.Is(err, ErrNotificationConflict) || claimed {
		t.Fatal(claimed, err)
	}
	if _, err := s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, first.ID); err != nil {
		t.Fatal(err)
	}
	if row, claimed, err := s.ClaimNotificationTest(ctx, wecom, u.ID, session, second.ID, secondToken, audit); err != nil || !claimed || row.Provider != "wecom" || row.Status != "sending" {
		t.Fatal(row, claimed, err)
	}
}
func TestNotificationTestProviderMigrationRetainsToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	at := -1
	for i, m := range migrations {
		if m == notificationTestProvidersMigration {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatal("missing migration")
	}
	for _, m := range migrations[:at] {
		if _, e = db.Exec(m); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec("CREATE TABLE schema_version(version INTEGER NOT NULL);INSERT INTO schema_version VALUES(?)", at); e != nil {
		t.Fatal(e)
	}
	old := &Store{db: platformdb.Wrap(db, platformdb.DialectSQLite)}
	ctx := context.Background()
	u, e := old.CreateUser(ctx, "synthetic", "hash")
	if e != nil {
		t.Fatal(e)
	}
	session, e := old.CreateSession(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	c, e := old.CreateNotificationChannel(ctx, u.ID, session, NotificationChannel{ID: RandomToken(8), Name: "old", Provider: "wecom", SchemaVersion: 1, EncryptedConfig: "old-cipher"})
	if e != nil {
		t.Fatal(e)
	}
	p := NotificationTestPolicy{Enabled: true, UserID: u.ID, ChannelID: c.ID, ChannelRevision: c.Revision, TargetLabel: "old target", TargetHint: "deployment hint"}
	hash := legacyNotificationPolicyHash(t, p)
	token := RandomToken(32)
	id := RandomToken(16)
	audit, e := old.StartAuditEntry(ctx, u, "POST /api/notification-tests/preview", "")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().Unix()
	if _, e = db.Exec(`INSERT INTO notification_test_deliveries(id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,audit_id) VALUES(?,?,?,?,?,?,?,?,?,'prepared','awaiting_confirmation',?,?,?)`, id, u.ID, c.ID, c.Revision, hash, HashToken(session), HashToken(token), p.TargetLabel, p.TargetHint, now, now+300, audit); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	r, e := s.GetNotificationTest(ctx, p, u.ID, session, id)
	if e != nil || r.Provider != "wecom" || r.PolicyHash != hash || r.TokenHash != HashToken(token) || r.Sequence != 1 {
		t.Fatal(r, e)
	}
	p.Provider = "wecom"
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, id, token, dispatchAudit(t, s, u, id)); e != nil || !yes {
		t.Fatal("old preview unusable", yes, e)
	}
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET provider='unsupported' WHERE id=?", id); e == nil {
		t.Fatal("provider constraint missing")
	}
}

func testProviderPolicy(t *testing.T, s *Store, u *User, session string, base NotificationTestPolicy, provider string) NotificationTestPolicy {
	t.Helper()
	c, e := s.CreateNotificationChannel(context.Background(), u.ID, session, NotificationChannel{ID: RandomToken(8), Name: "synthetic " + provider, Provider: provider, SchemaVersion: 1, EncryptedConfig: "synthetic-cipher"})
	if e != nil {
		t.Fatal(e)
	}
	base.Provider = provider
	base.ChannelID = c.ID
	base.ChannelRevision = c.Revision
	return base
}
func TestNotificationTestDingTalkScopesAndGlobalBarrier(t *testing.T) {
	s, u, session, w := notificationTestFixture(t)
	ctx := context.Background()
	d := testProviderPolicy(t, s, u, session, w, "dingtalk")
	f := testProviderPolicy(t, s, u, session, w, "feishu")
	r, token := prepareTestDelivery(t, s, u, session, d)
	audit := dispatchAudit(t, s, u, r.ID)
	wrong := d
	wrong.Provider = "feishu"
	if _, yes, e := s.ClaimNotificationTest(ctx, wrong, u.ID, session, r.ID, token, audit); !errors.Is(e, ErrNotificationConflict) || yes {
		t.Fatal("wrong channel provider", yes, e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, f, u.ID, session, r.ID, token, audit); !errors.Is(e, ErrNotificationForbidden) || yes {
		t.Fatal("wrong policy", yes, e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET provider='wecom' WHERE id=?", r.ID); e != nil {
		t.Fatal(e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, d, u.ID, session, r.ID, token, audit); !errors.Is(e, ErrNotificationForbidden) || yes {
		t.Fatal("wrong row", yes, e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET provider='dingtalk' WHERE id=?", r.ID); e != nil {
		t.Fatal(e)
	}
	if got, yes, e := s.ClaimNotificationTest(ctx, d, u.ID, session, r.ID, token, audit); e != nil || !yes || got.Provider != "dingtalk" {
		t.Fatal(got, yes, e)
	}
	if e := s.FinishNotificationTest(ctx, r.ID, "unknown"); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, r.ID); e != nil {
		t.Fatal(e)
	}
	for _, p := range []NotificationTestPolicy{w, f} {
		other, key := prepareTestDelivery(t, s, u, session, p)
		if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, other.ID, key, dispatchAudit(t, s, u, other.ID)); !errors.Is(e, ErrNotificationConflict) || yes {
			t.Fatal("unknown barrier after cooldown", yes, e)
		}
	}
}
func TestNotificationTestDingTalkAcceptedCrossProviderCooldown(t *testing.T) {
	s, u, session, w := notificationTestFixture(t)
	ctx := context.Background()
	d := testProviderPolicy(t, s, u, session, w, "dingtalk")
	one, key := prepareTestDelivery(t, s, u, session, w)
	if _, yes, e := s.ClaimNotificationTest(ctx, w, u.ID, session, one.ID, key, dispatchAudit(t, s, u, one.ID)); e != nil || !yes {
		t.Fatal(yes, e)
	}
	if e := s.FinishNotificationTest(ctx, one.ID, "accepted"); e != nil {
		t.Fatal(e)
	}
	two, key2 := prepareTestDelivery(t, s, u, session, d)
	audit := dispatchAudit(t, s, u, two.ID)
	if _, yes, e := s.ClaimNotificationTest(ctx, d, u.ID, session, two.ID, key2, audit); !errors.Is(e, ErrNotificationConflict) || yes {
		t.Fatal(yes, e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, one.ID); e != nil {
		t.Fatal(e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, d, u.ID, session, two.ID, key2, audit); e != nil || !yes {
		t.Fatal(yes, e)
	}
}
func TestNotificationTestDingTalkMigrationPreservesBothProviders(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "two-providers.db")
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	at := -1
	for i, m := range migrations {
		if m == notificationTestDingTalkMigration {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatal("missing migration")
	}
	for _, m := range migrations[:at] {
		if _, e = db.Exec(m); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec("CREATE TABLE schema_version(version INTEGER NOT NULL);INSERT INTO schema_version VALUES(?)", at); e != nil {
		t.Fatal(e)
	}
	old := &Store{db: platformdb.Wrap(db, platformdb.DialectSQLite)}
	u, e := old.CreateUser(ctx, "old-user", "synthetic")
	if e != nil {
		t.Fatal(e)
	}
	session, e := old.CreateSession(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	base := NotificationTestPolicy{Enabled: true, UserID: u.ID, TargetLabel: "original target", TargetHint: "original hint"}
	policies := []NotificationTestPolicy{testProviderPolicy(t, old, u, session, base, "wecom"), testProviderPolicy(t, old, u, session, base, "feishu")}
	var snapshots []*NotificationTestDelivery
	var tokens []string
	for _, p := range policies {
		r, key := prepareTestDelivery(t, old, u, session, p)
		snapshots = append(snapshots, r)
		tokens = append(tokens, key)
		var legacy string
		if p.Provider == "wecom" {
			legacy = legacyNotificationPolicyHash(t, p)
		} else {
			type oldPolicy struct {
				Enabled         bool
				UserID          int64
				ChannelID       string
				ChannelRevision int64
				TargetLabel     string
				TargetHint      string
				Provider        string `json:"Provider,omitempty"`
			}
			b, _ := json.Marshal(struct {
				Version string
				Policy  oldPolicy
				Text    string
			}{"feishu-manual-test-v1", oldPolicy{p.Enabled, p.UserID, p.ChannelID, p.ChannelRevision, p.TargetLabel, p.TargetHint, p.Provider}, NotificationTestText})
			legacy = HashToken(string(b))
		}
		if r.PolicyHash != legacy {
			t.Fatal("old hash changed")
		}
	}
	// Simulate a previously removed highest history row, preserving AUTOINCREMENT high water.
	if _, e = db.Exec(`INSERT INTO notification_test_deliveries(sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider) SELECT 77,?,actor_id,channel_id,channel_revision,policy_hash,session_hash,?,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider FROM notification_test_deliveries WHERE sequence=1`, RandomToken(16), HashToken(RandomToken(32))); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("DELETE FROM notification_test_deliveries WHERE sequence=77"); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	for i, p := range policies {
		r, e := s.GetNotificationTest(ctx, p, u.ID, session, snapshots[i].ID)
		if e != nil || !reflect.DeepEqual(r, snapshots[i]) {
			t.Fatal("migration changed historical data", r, e)
		}
		if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, tokens[i], dispatchAudit(t, s, u, r.ID)); e != nil || !yes {
			t.Fatal("legacy token unusable", yes, e)
		}
		if e = s.FinishNotificationTest(ctx, r.ID, "accepted"); e != nil {
			t.Fatal(e)
		}
		if _, e = s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, r.ID); e != nil {
			t.Fatal(e)
		}
	}
	d := testProviderPolicy(t, s, u, session, policies[0], "dingtalk")
	r, _ := prepareTestDelivery(t, s, u, session, d)
	if r.Sequence != 78 {
		t.Fatal("sequence high water lost", r.Sequence)
	}
	var indexCount, triggerCount int
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='index' AND name='notification_test_actor'").Scan(&indexCount); e != nil {
		t.Fatal(e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name='notification_test_capacity'").Scan(&triggerCount); e != nil {
		t.Fatal(e)
	}
	if indexCount != 1 || triggerCount != 1 {
		t.Fatal("schema objects lost")
	}
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET provider='unsupported' WHERE id=?", r.ID); e == nil {
		t.Fatal("provider constraint lost")
	}
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET status='invalid' WHERE id=?", r.ID); e == nil {
		t.Fatal("status constraint lost")
	}
}

func TestNotificationTestTelegramMigrationPreservesThreeProviders(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "three-providers.db")
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	at := -1
	for i, m := range migrations {
		if m == notificationTestTelegramMigration {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatal("missing migration")
	}
	for _, m := range migrations[:at] {
		if _, e = db.Exec(m); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec("CREATE TABLE schema_version(version INTEGER NOT NULL);INSERT INTO schema_version VALUES(?)", at); e != nil {
		t.Fatal(e)
	}
	old := &Store{db: platformdb.Wrap(db, platformdb.DialectSQLite)}
	u, e := old.CreateUser(ctx, "old-user", "synthetic")
	if e != nil {
		t.Fatal(e)
	}
	session, e := old.CreateSession(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	base := NotificationTestPolicy{Enabled: true, UserID: u.ID, TargetLabel: "original target", TargetHint: "original hint"}
	policies := []NotificationTestPolicy{testProviderPolicy(t, old, u, session, base, "wecom"), testProviderPolicy(t, old, u, session, base, "feishu"), testProviderPolicy(t, old, u, session, base, "dingtalk")}
	var snapshots []*NotificationTestDelivery
	var tokens []string
	for _, p := range policies {
		r, key := prepareTestDelivery(t, old, u, session, p)
		snapshots = append(snapshots, r)
		tokens = append(tokens, key)
		var legacy string
		if p.Provider == "wecom" {
			legacy = legacyNotificationPolicyHash(t, p)
		} else {
			type oldPolicy struct {
				Enabled         bool
				UserID          int64
				ChannelID       string
				ChannelRevision int64
				TargetLabel     string
				TargetHint      string
				Provider        string `json:"Provider,omitempty"`
			}
			b, _ := json.Marshal(struct {
				Version string
				Policy  oldPolicy
				Text    string
			}{p.Provider + "-manual-test-v1", oldPolicy{p.Enabled, p.UserID, p.ChannelID, p.ChannelRevision, p.TargetLabel, p.TargetHint, p.Provider}, NotificationTestText})
			legacy = HashToken(string(b))
		}
		if r.PolicyHash != legacy {
			t.Fatal("old hash changed")
		}
	}
	// Simulate a previously removed highest history row, preserving AUTOINCREMENT high water.
	if _, e = db.Exec(`INSERT INTO notification_test_deliveries(sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider) SELECT 77,?,actor_id,channel_id,channel_revision,policy_hash,session_hash,?,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider FROM notification_test_deliveries WHERE sequence=1`, RandomToken(16), HashToken(RandomToken(32))); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("DELETE FROM notification_test_deliveries WHERE sequence=77"); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	for i, p := range policies {
		r, e := s.GetNotificationTest(ctx, p, u.ID, session, snapshots[i].ID)
		if e != nil || !reflect.DeepEqual(r, snapshots[i]) {
			t.Fatal("migration changed historical data", r, e)
		}
		if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, tokens[i], dispatchAudit(t, s, u, r.ID)); e != nil || !yes {
			t.Fatal("legacy token unusable", yes, e)
		}
		if e = s.FinishNotificationTest(ctx, r.ID, "accepted"); e != nil {
			t.Fatal(e)
		}
		if _, e = s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, r.ID); e != nil {
			t.Fatal(e)
		}
	}
	d := testProviderPolicy(t, s, u, session, policies[0], "telegram")
	r, _ := prepareTestDelivery(t, s, u, session, d)
	if r.Sequence != 78 {
		t.Fatal("sequence high water lost", r.Sequence)
	}
	var indexCount, triggerCount int
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='index' AND name='notification_test_actor'").Scan(&indexCount); e != nil {
		t.Fatal(e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name='notification_test_capacity'").Scan(&triggerCount); e != nil {
		t.Fatal(e)
	}
	if indexCount != 1 || triggerCount != 1 {
		t.Fatal("schema objects lost")
	}
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET provider='unsupported' WHERE id=?", r.ID); e == nil {
		t.Fatal("provider constraint lost")
	}
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET status='invalid' WHERE id=?", r.ID); e == nil {
		t.Fatal("status constraint lost")
	}
}

func TestNotificationTestTelegramScopesAndGlobalBarrier(t *testing.T) {
	s, u, session, w := notificationTestFixture(t)
	ctx := context.Background()
	d := testProviderPolicy(t, s, u, session, w, "telegram")
	f := testProviderPolicy(t, s, u, session, w, "feishu")
	r, token := prepareTestDelivery(t, s, u, session, d)
	audit := dispatchAudit(t, s, u, r.ID)
	wrong := d
	wrong.Provider = "feishu"
	if _, yes, e := s.ClaimNotificationTest(ctx, wrong, u.ID, session, r.ID, token, audit); !errors.Is(e, ErrNotificationConflict) || yes {
		t.Fatal("wrong channel provider", yes, e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, f, u.ID, session, r.ID, token, audit); !errors.Is(e, ErrNotificationForbidden) || yes {
		t.Fatal("wrong policy", yes, e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET provider='wecom' WHERE id=?", r.ID); e != nil {
		t.Fatal(e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, d, u.ID, session, r.ID, token, audit); !errors.Is(e, ErrNotificationForbidden) || yes {
		t.Fatal("wrong row", yes, e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET provider='telegram' WHERE id=?", r.ID); e != nil {
		t.Fatal(e)
	}
	if got, yes, e := s.ClaimNotificationTest(ctx, d, u.ID, session, r.ID, token, audit); e != nil || !yes || got.Provider != "telegram" {
		t.Fatal(got, yes, e)
	}
	if e := s.FinishNotificationTest(ctx, r.ID, "unknown"); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, r.ID); e != nil {
		t.Fatal(e)
	}
	oldDingTalk := testProviderPolicy(t, s, u, session, w, "dingtalk")
	for _, p := range []NotificationTestPolicy{w, f, oldDingTalk} {
		other, key := prepareTestDelivery(t, s, u, session, p)
		if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, other.ID, key, dispatchAudit(t, s, u, other.ID)); !errors.Is(e, ErrNotificationConflict) || yes {
			t.Fatal("unknown barrier after cooldown", yes, e)
		}
	}
}
func TestNotificationTestTelegramAcceptedCrossProviderCooldown(t *testing.T) {
	s, u, session, w := notificationTestFixture(t)
	ctx := context.Background()
	d := testProviderPolicy(t, s, u, session, w, "telegram")
	one, key := prepareTestDelivery(t, s, u, session, w)
	if _, yes, e := s.ClaimNotificationTest(ctx, w, u.ID, session, one.ID, key, dispatchAudit(t, s, u, one.ID)); e != nil || !yes {
		t.Fatal(yes, e)
	}
	if e := s.FinishNotificationTest(ctx, one.ID, "accepted"); e != nil {
		t.Fatal(e)
	}
	two, key2 := prepareTestDelivery(t, s, u, session, d)
	audit := dispatchAudit(t, s, u, two.ID)
	if _, yes, e := s.ClaimNotificationTest(ctx, d, u.ID, session, two.ID, key2, audit); !errors.Is(e, ErrNotificationConflict) || yes {
		t.Fatal(yes, e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, one.ID); e != nil {
		t.Fatal(e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, d, u.ID, session, two.ID, key2, audit); e != nil || !yes {
		t.Fatal(yes, e)
	}
}

func TestNotificationTestSMTPMigrationPreservesFourProviders(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "four-providers.db")
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	at := -1
	for i, m := range migrations {
		if m == notificationTestSMTPMigration {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatal("missing migration")
	}
	for _, m := range migrations[:at] {
		if _, e = db.Exec(m); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec("CREATE TABLE schema_version(version INTEGER NOT NULL);INSERT INTO schema_version VALUES(?)", at); e != nil {
		t.Fatal(e)
	}
	old := &Store{db: platformdb.Wrap(db, platformdb.DialectSQLite)}
	u, e := old.CreateUser(ctx, "old-user", "synthetic")
	if e != nil {
		t.Fatal(e)
	}
	session, e := old.CreateSession(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	base := NotificationTestPolicy{Enabled: true, UserID: u.ID, TargetLabel: "original target", TargetHint: "original hint"}
	policies := []NotificationTestPolicy{testProviderPolicy(t, old, u, session, base, "wecom"), testProviderPolicy(t, old, u, session, base, "feishu"), testProviderPolicy(t, old, u, session, base, "dingtalk"), testProviderPolicy(t, old, u, session, base, "telegram")}
	var snapshots []*NotificationTestDelivery
	var tokens []string
	for _, p := range policies {
		r, key := prepareTestDelivery(t, old, u, session, p)
		snapshots = append(snapshots, r)
		tokens = append(tokens, key)
		var legacy string
		if p.Provider == "wecom" {
			legacy = legacyNotificationPolicyHash(t, p)
		} else {
			type oldPolicy struct {
				Enabled         bool
				UserID          int64
				ChannelID       string
				ChannelRevision int64
				TargetLabel     string
				TargetHint      string
				Provider        string `json:"Provider,omitempty"`
			}
			b, _ := json.Marshal(struct {
				Version string
				Policy  oldPolicy
				Text    string
			}{p.Provider + "-manual-test-v1", oldPolicy{p.Enabled, p.UserID, p.ChannelID, p.ChannelRevision, p.TargetLabel, p.TargetHint, p.Provider}, NotificationTestText})
			legacy = HashToken(string(b))
		}
		if r.PolicyHash != legacy {
			t.Fatal("old hash changed")
		}
	}
	// Simulate a previously removed highest history row, preserving AUTOINCREMENT high water.
	if _, e = db.Exec(`INSERT INTO notification_test_deliveries(sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider) SELECT 77,?,actor_id,channel_id,channel_revision,policy_hash,session_hash,?,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider FROM notification_test_deliveries WHERE sequence=1`, RandomToken(16), HashToken(RandomToken(32))); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("DELETE FROM notification_test_deliveries WHERE sequence=77"); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	for i, p := range policies {
		r, e := s.GetNotificationTest(ctx, p, u.ID, session, snapshots[i].ID)
		if e != nil || !reflect.DeepEqual(r, snapshots[i]) {
			t.Fatal("migration changed historical data", r, e)
		}
		if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, tokens[i], dispatchAudit(t, s, u, r.ID)); e != nil || !yes {
			t.Fatal("legacy token unusable", yes, e)
		}
		if e = s.FinishNotificationTest(ctx, r.ID, "accepted"); e != nil {
			t.Fatal(e)
		}
		if _, e = s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, r.ID); e != nil {
			t.Fatal(e)
		}
	}
	d := testProviderPolicy(t, s, u, session, policies[0], "smtp")
	d.SMTPAllowedHost = "mail.example.com"
	d.SMTPRecipientHint = "a***@e***"
	r, _ := prepareTestDelivery(t, s, u, session, d)
	if r.Sequence != 78 {
		t.Fatal("sequence high water lost", r.Sequence)
	}
	var indexCount, triggerCount int
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='index' AND name='notification_test_actor'").Scan(&indexCount); e != nil {
		t.Fatal(e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name='notification_test_capacity'").Scan(&triggerCount); e != nil {
		t.Fatal(e)
	}
	if indexCount != 1 || triggerCount != 1 {
		t.Fatal("schema objects lost")
	}
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET provider='unsupported' WHERE id=?", r.ID); e == nil {
		t.Fatal("provider constraint lost")
	}
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET status='invalid' WHERE id=?", r.ID); e == nil {
		t.Fatal("status constraint lost")
	}
}

func TestNotificationTestSMTPHostPolicyAndHash(t *testing.T) {
	_, _, _, base := notificationTestFixture(t)
	p := base
	p.Provider = "smtp"
	for _, host := range []string{"", "MAIL.example.com", "mail.example.com.", "*.example.com", "127.0.0.1", "::1", "[::1]", "mail.example.com:465", "https://mail.example.com", "bad host", "a..example", strings.Repeat("a", 254)} {
		p.SMTPAllowedHost = host
		if ValidateNotificationTestPolicy(p) == nil {
			t.Fatal("invalid SMTP host")
		}
	}
	p.SMTPAllowedHost = "mail.example.com"
	p.SMTPRecipientHint = "a***@e***"
	first, e := NotificationTestPolicyHash(p)
	if e != nil {
		t.Fatal(e)
	}
	p.SMTPAllowedHost = "other.example.com"
	second, e := NotificationTestPolicyHash(p)
	if e != nil || first == second {
		t.Fatal("host not bound")
	}
	base.SMTPAllowedHost = "mail.example.com"
	if ValidateNotificationTestPolicy(base) == nil {
		t.Fatal("non-SMTP host accepted")
	}
	p.SMTPAllowedHost = "mail.example.com"
	p.SMTPRecipientHint = "a***@e***"
	b, e := json.Marshal(struct {
		Version string
		Policy  NotificationTestPolicy
		Text    string
		Subject string `json:"Subject,omitempty"`
	}{"smtp-manual-test-v1", p, NotificationTestText, NotificationTestSubject})
	if e != nil || HashToken(string(b)) != first {
		t.Fatal("subject/version not bound")
	}
}
func TestNotificationTestSMTPBindingsAndGlobalUnknown(t *testing.T) {
	s, u, session, w := notificationTestFixture(t)
	ctx := context.Background()
	p := testProviderPolicy(t, s, u, session, w, "smtp")
	p.SMTPAllowedHost = "mail.example.com"
	p.SMTPRecipientHint = "a***@e***"
	r, key := prepareTestDelivery(t, s, u, session, p)
	audit := dispatchAudit(t, s, u, r.ID)
	drift := p
	drift.SMTPAllowedHost = "other.example.com"
	if _, yes, e := s.ClaimNotificationTest(ctx, drift, u.ID, session, r.ID, key, audit); !errors.Is(e, ErrNotificationForbidden) || yes {
		t.Fatal("host drift", yes, e)
	}
	wrong := w
	wrong.ChannelID = p.ChannelID
	wrong.ChannelRevision = p.ChannelRevision
	if _, yes, e := s.ClaimNotificationTest(ctx, wrong, u.ID, session, r.ID, key, audit); !errors.Is(e, ErrNotificationConflict) || yes {
		t.Fatal("wrong provider", yes, e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET provider='wecom' WHERE id=?", r.ID); e != nil {
		t.Fatal(e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, key, audit); !errors.Is(e, ErrNotificationForbidden) || yes {
		t.Fatal("wrong row", yes, e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET provider='smtp' WHERE id=?", r.ID); e != nil {
		t.Fatal(e)
	}
	if got, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, key, audit); e != nil || !yes || got.Provider != "smtp" {
		t.Fatal(got, yes, e)
	}
	if e := s.FinishNotificationTest(ctx, r.ID, "unknown"); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, r.ID); e != nil {
		t.Fatal(e)
	}
	old := []NotificationTestPolicy{w}
	for _, provider := range []string{"feishu", "dingtalk", "telegram"} {
		old = append(old, testProviderPolicy(t, s, u, session, w, provider))
	}
	for _, policy := range old {
		other, token := prepareTestDelivery(t, s, u, session, policy)
		if _, yes, e := s.ClaimNotificationTest(ctx, policy, u.ID, session, other.ID, token, dispatchAudit(t, s, u, other.ID)); !errors.Is(e, ErrNotificationConflict) || yes {
			t.Fatal("unknown cross-provider barrier", yes, e)
		}
	}
}
func TestNotificationTestSMTPAcceptedCooldown(t *testing.T) {
	s, u, session, w := notificationTestFixture(t)
	ctx := context.Background()
	p := testProviderPolicy(t, s, u, session, w, "smtp")
	p.SMTPAllowedHost = "mail.example.com"
	p.SMTPRecipientHint = "a***@e***"
	one, key := prepareTestDelivery(t, s, u, session, w)
	if _, yes, e := s.ClaimNotificationTest(ctx, w, u.ID, session, one.ID, key, dispatchAudit(t, s, u, one.ID)); e != nil || !yes {
		t.Fatal(yes, e)
	}
	if e := s.FinishNotificationTest(ctx, one.ID, "accepted"); e != nil {
		t.Fatal(e)
	}
	two, token := prepareTestDelivery(t, s, u, session, p)
	audit := dispatchAudit(t, s, u, two.ID)
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, two.ID, token, audit); !errors.Is(e, ErrNotificationConflict) || yes {
		t.Fatal(yes, e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, one.ID); e != nil {
		t.Fatal(e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, two.ID, token, audit); e != nil || !yes {
		t.Fatal(yes, e)
	}
}

// Historical migration fixtures deliberately use their original pre-hint shape.
func prepareNotificationTestCompatible(s *Store, p NotificationTestPolicy, actor int64, session string, audit int64) (*NotificationTestDelivery, string, error) {
	var count int
	e := s.db.QueryRow("SELECT count(*) FROM pragma_table_info('notification_test_deliveries') WHERE name='sms_sdk_app_id'").Scan(&count)
	if e != nil {
		return nil, "", e
	}
	if count > 0 {
		return s.PrepareNotificationTest(context.Background(), p, actor, session, audit)
	}
	hash, e := NotificationTestPolicyHash(p)
	if e != nil {
		return nil, "", e
	}
	token := RandomToken(32)
	now := time.Now().Unix()
	r := &NotificationTestDelivery{SMSRecipientHint: p.SMSRecipientHint, SMSSignName: p.SMSApprovedSignName, SMSTemplateCode: p.SMSApprovedTemplateCode, SMSParamsJSON: p.SMSApprovedParamsJSON, SMTPRecipientHint: p.SMTPRecipientHint, ID: RandomToken(16), ActorID: actor, ChannelID: p.ChannelID, ChannelRevision: p.ChannelRevision, PolicyHash: hash, SessionHash: HashToken(session), TokenHash: HashToken(token), TargetLabel: p.TargetLabel, TargetHint: p.TargetHint, Status: "prepared", Reason: "awaiting_confirmation", CreatedAt: now, ExpiresAt: now + 300, AuditID: audit, Provider: NotificationTestProvider(p)}
	result, e := s.db.Exec(`INSERT INTO notification_test_deliveries(id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,audit_id,provider) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, r.ID, r.ActorID, r.ChannelID, r.ChannelRevision, r.PolicyHash, r.SessionHash, r.TokenHash, r.TargetLabel, r.TargetHint, r.Status, r.Reason, r.CreatedAt, r.ExpiresAt, r.AuditID, r.Provider)
	if e != nil {
		return nil, "", e
	}
	if p.SMTPRecipientHint != "" {
		if _, e = s.db.Exec("UPDATE notification_test_deliveries SET smtp_recipient_hint=? WHERE id=?", p.SMTPRecipientHint, r.ID); e != nil {
			return nil, "", e
		}
	}
	if p.SMSRecipientHint != "" {
		if _, e = s.db.Exec("UPDATE notification_test_deliveries SET sms_recipient_hint=?,sms_sign_name=?,sms_template_code=?,sms_params_json=? WHERE id=?", p.SMSRecipientHint, p.SMSApprovedSignName, p.SMSApprovedTemplateCode, p.SMSApprovedParamsJSON, r.ID); e != nil {
			return nil, "", e
		}
	}
	r.Sequence, e = result.LastInsertId()
	return r, token, e
}
func TestNotificationTestSMTPRecipientHintBinding(t *testing.T) {
	s, u, session, base := notificationTestFixture(t)
	ctx := context.Background()
	p := testProviderPolicy(t, s, u, session, base, "smtp")
	p.SMTPAllowedHost = "mail.example.com"
	if ValidateNotificationTestPolicy(p) != nil {
		t.Fatal("startup policy must allow empty derived hint")
	}
	audit, e := s.StartAuditEntry(ctx, u, "POST /api/notification-tests/preview", "")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.PrepareNotificationTest(ctx, p, u.ID, session, audit); !errors.Is(e, ErrNotificationInvalid) {
		t.Fatal("empty derived hint permitted", e)
	}
	for _, hint := range []string{"a@example.com", "a***@E***", "aa***@e***", "a***@e***\n"} {
		p.SMTPRecipientHint = hint
		if ValidateNotificationTestPolicy(p) == nil {
			t.Fatal("invalid hint")
		}
	}
	p.SMTPRecipientHint = "a***@e***"
	r, key := prepareTestDelivery(t, s, u, session, p)
	if r.SMTPRecipientHint != p.SMTPRecipientHint {
		t.Fatal("hint snapshot")
	}
	changed := p
	changed.SMTPRecipientHint = "b***@e***"
	if _, yes, e := s.ClaimNotificationTest(ctx, changed, u.ID, session, r.ID, key, dispatchAudit(t, s, u, r.ID)); !errors.Is(e, ErrNotificationForbidden) || yes {
		t.Fatal("hint drift", yes, e)
	}
	base.SMTPRecipientHint = p.SMTPRecipientHint
	if ValidateNotificationTestPolicy(base) == nil {
		t.Fatal("nonSMTP hint")
	}
}

func TestNotificationTestAliyunMigrationPreservesFiveProviders(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "five-providers.db")
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	at := -1
	for i, m := range migrations {
		if m == notificationTestAliyunSMSMigration {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatal("missing migration")
	}
	for _, m := range migrations[:at] {
		if _, e = db.Exec(m); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec("CREATE TABLE schema_version(version INTEGER NOT NULL);INSERT INTO schema_version VALUES(?)", at); e != nil {
		t.Fatal(e)
	}
	old := &Store{db: platformdb.Wrap(db, platformdb.DialectSQLite)}
	u, e := old.CreateUser(ctx, "old-user", "synthetic")
	if e != nil {
		t.Fatal(e)
	}
	session, e := old.CreateSession(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	base := NotificationTestPolicy{Enabled: true, UserID: u.ID, TargetLabel: "original target", TargetHint: "original hint"}
	policies := []NotificationTestPolicy{testProviderPolicy(t, old, u, session, base, "wecom"), testProviderPolicy(t, old, u, session, base, "feishu"), testProviderPolicy(t, old, u, session, base, "dingtalk"), testProviderPolicy(t, old, u, session, base, "telegram")}
	smtpPolicy := testProviderPolicy(t, old, u, session, base, "smtp")
	smtpPolicy.SMTPAllowedHost = "mail.example.com"
	smtpPolicy.SMTPRecipientHint = "a***@e***"
	policies = append(policies, smtpPolicy)
	var snapshots []*NotificationTestDelivery
	var tokens []string
	for _, p := range policies {
		r, key := prepareTestDelivery(t, old, u, session, p)
		snapshots = append(snapshots, r)
		tokens = append(tokens, key)
		var legacy string
		if p.Provider == "wecom" {
			legacy = legacyNotificationPolicyHash(t, p)
		} else if p.Provider == "smtp" {
			type oldSMTPPolicy struct {
				Enabled           bool
				UserID            int64
				ChannelID         string
				ChannelRevision   int64
				TargetLabel       string
				TargetHint        string
				Provider          string `json:"Provider,omitempty"`
				SMTPAllowedHost   string `json:"SMTPAllowedHost,omitempty"`
				SMTPRecipientHint string `json:"SMTPRecipientHint,omitempty"`
			}
			b, _ := json.Marshal(struct {
				Version string
				Policy  oldSMTPPolicy
				Text    string
				Subject string `json:"Subject,omitempty"`
			}{"smtp-manual-test-v1", oldSMTPPolicy{p.Enabled, p.UserID, p.ChannelID, p.ChannelRevision, p.TargetLabel, p.TargetHint, p.Provider, p.SMTPAllowedHost, p.SMTPRecipientHint}, NotificationTestText, NotificationTestSubject})
			legacy = HashToken(string(b))
		} else {
			type oldPolicy struct {
				Enabled         bool
				UserID          int64
				ChannelID       string
				ChannelRevision int64
				TargetLabel     string
				TargetHint      string
				Provider        string `json:"Provider,omitempty"`
			}
			b, _ := json.Marshal(struct {
				Version string
				Policy  oldPolicy
				Text    string
			}{p.Provider + "-manual-test-v1", oldPolicy{p.Enabled, p.UserID, p.ChannelID, p.ChannelRevision, p.TargetLabel, p.TargetHint, p.Provider}, NotificationTestText})
			legacy = HashToken(string(b))
		}
		if r.PolicyHash != legacy {
			t.Fatal("old hash changed")
		}
	}
	// Simulate a previously removed highest history row, preserving AUTOINCREMENT high water.
	if _, e = db.Exec(`INSERT INTO notification_test_deliveries(sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider) SELECT 77,?,actor_id,channel_id,channel_revision,policy_hash,session_hash,?,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider FROM notification_test_deliveries WHERE sequence=1`, RandomToken(16), HashToken(RandomToken(32))); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("DELETE FROM notification_test_deliveries WHERE sequence=77"); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	for i, p := range policies {
		r, e := s.GetNotificationTest(ctx, p, u.ID, session, snapshots[i].ID)
		if e != nil || !reflect.DeepEqual(r, snapshots[i]) {
			t.Fatal("migration changed historical data", r, e)
		}
		if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, tokens[i], dispatchAudit(t, s, u, r.ID)); e != nil || !yes {
			t.Fatal("legacy token unusable", yes, e)
		}
		if e = s.FinishNotificationTest(ctx, r.ID, "accepted"); e != nil {
			t.Fatal(e)
		}
		if _, e = s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, r.ID); e != nil {
			t.Fatal(e)
		}
	}
	d := testProviderPolicy(t, s, u, session, policies[0], "aliyun_sms")
	d.SMSApprovedSignName = "OpsHub"
	d.SMSApprovedTemplateCode = "SMS_TEST"
	d.SMSApprovedParamsJSON = `{"purpose":"test"}`
	d.SMSRecipientHint = "138****0000"
	r, _ := prepareTestDelivery(t, s, u, session, d)
	if r.Sequence != 78 {
		t.Fatal("sequence high water lost", r.Sequence)
	}
	var indexCount, triggerCount int
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='index' AND name='notification_test_actor'").Scan(&indexCount); e != nil {
		t.Fatal(e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name='notification_test_capacity'").Scan(&triggerCount); e != nil {
		t.Fatal(e)
	}
	if indexCount != 1 || triggerCount != 1 {
		t.Fatal("schema objects lost")
	}
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET provider='unsupported' WHERE id=?", r.ID); e == nil {
		t.Fatal("provider constraint lost")
	}
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET status='invalid' WHERE id=?", r.ID); e == nil {
		t.Fatal("status constraint lost")
	}
}

func approvedAliyunPolicy(t *testing.T, s *Store, u *User, session string, base NotificationTestPolicy) NotificationTestPolicy {
	p := testProviderPolicy(t, s, u, session, base, "aliyun_sms")
	p.SMSApprovedSignName = "OpsHub"
	p.SMSApprovedTemplateCode = "SMS_TEST"
	p.SMSApprovedParamsJSON = `{"purpose":"test"}`
	p.SMSRecipientHint = "138****0000"
	return p
}
func TestNotificationTestSMSParamsStrict(t *testing.T) {
	for _, raw := range []string{`{}`, `{"z":"测试","a":"OpsHub","b":"test"}`} {
		got, e := NormalizeNotificationTestSMSParams(raw)
		if e != nil {
			t.Fatal(e)
		}
		again, e := NormalizeNotificationTestSMSParams(got)
		if e != nil || got != again {
			t.Fatal("canonical unstable")
		}
	}
	for _, raw := range []string{`{"a":"secret-canary"}`, `{"a":""}`, `{"a":null}`, `{"a":1}`, `{"a":{}}`, `{"a":"test","a":"test"}`, `{"1a":"test"}`, `[]`, `null`, `{} {}`, `{"a":"\ud800"}`} {
		if _, e := NormalizeNotificationTestSMSParams(raw); !errors.Is(e, ErrNotificationInvalid) {
			t.Fatal("unsafe params accepted")
		}
	}
}
func TestNotificationTestAliyunBindingAndUnknown(t *testing.T) {
	s, u, session, w := notificationTestFixture(t)
	ctx := context.Background()
	p := approvedAliyunPolicy(t, s, u, session, w)
	r, key := prepareTestDelivery(t, s, u, session, p)
	if r.SMSRecipientHint != p.SMSRecipientHint || r.SMSSignName != p.SMSApprovedSignName || r.SMSTemplateCode != p.SMSApprovedTemplateCode || r.SMSParamsJSON != p.SMSApprovedParamsJSON {
		t.Fatal("snapshot mismatch")
	}
	audit := dispatchAudit(t, s, u, r.ID)
	for _, mutate := range []func(*NotificationTestPolicy){func(p *NotificationTestPolicy) { p.SMSApprovedSignName = "测试" }, func(p *NotificationTestPolicy) { p.SMSApprovedTemplateCode = "SMS_OTHER" }, func(p *NotificationTestPolicy) { p.SMSApprovedParamsJSON = `{"purpose":"OpsHub"}` }, func(p *NotificationTestPolicy) { p.SMSRecipientHint = "139****0000" }} {
		changed := p
		mutate(&changed)
		if _, yes, e := s.ClaimNotificationTest(ctx, changed, u.ID, session, r.ID, key, audit); !errors.Is(e, ErrNotificationForbidden) || yes {
			t.Fatal("approval drift", yes, e)
		}
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, key, audit); e != nil || !yes {
		t.Fatal(yes, e)
	}
	if e := s.FinishNotificationTest(ctx, r.ID, "unknown"); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, r.ID); e != nil {
		t.Fatal(e)
	}
	old := []NotificationTestPolicy{w}
	for _, provider := range []string{"feishu", "dingtalk", "telegram", "smtp"} {
		q := testProviderPolicy(t, s, u, session, w, provider)
		if provider == "smtp" {
			q.SMTPAllowedHost = "mail.example.com"
			q.SMTPRecipientHint = "a***@e***"
		}
		old = append(old, q)
	}
	for _, q := range old {
		other, token := prepareTestDelivery(t, s, u, session, q)
		if _, yes, e := s.ClaimNotificationTest(ctx, q, u.ID, session, other.ID, token, dispatchAudit(t, s, u, other.ID)); !errors.Is(e, ErrNotificationConflict) || yes {
			t.Fatal("unknown shared barrier", yes, e)
		}
	}
}
func TestNotificationTestAliyunAcceptedCooldown(t *testing.T) {
	s, u, session, w := notificationTestFixture(t)
	ctx := context.Background()
	p := approvedAliyunPolicy(t, s, u, session, w)
	one, key := prepareTestDelivery(t, s, u, session, w)
	if _, yes, e := s.ClaimNotificationTest(ctx, w, u.ID, session, one.ID, key, dispatchAudit(t, s, u, one.ID)); e != nil || !yes {
		t.Fatal(yes, e)
	}
	if e := s.FinishNotificationTest(ctx, one.ID, "accepted"); e != nil {
		t.Fatal(e)
	}
	two, token := prepareTestDelivery(t, s, u, session, p)
	audit := dispatchAudit(t, s, u, two.ID)
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, two.ID, token, audit); !errors.Is(e, ErrNotificationConflict) || yes {
		t.Fatal(yes, e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, one.ID); e != nil {
		t.Fatal(e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, two.ID, token, audit); e != nil || !yes {
		t.Fatal(yes, e)
	}
}

func TestNotificationTestTencentMigrationPreservesSixProviders(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "six-providers.db")
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	at := -1
	for i, m := range migrations {
		if m == notificationTestTencentSMSMigration {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatal("missing migration")
	}
	for _, m := range migrations[:at] {
		if _, e = db.Exec(m); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec("CREATE TABLE schema_version(version INTEGER NOT NULL);INSERT INTO schema_version VALUES(?)", at); e != nil {
		t.Fatal(e)
	}
	old := &Store{db: platformdb.Wrap(db, platformdb.DialectSQLite)}
	u, e := old.CreateUser(ctx, "old-user", "synthetic")
	if e != nil {
		t.Fatal(e)
	}
	session, e := old.CreateSession(ctx, u.ID, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	base := NotificationTestPolicy{Enabled: true, UserID: u.ID, TargetLabel: "original target", TargetHint: "original hint"}
	policies := []NotificationTestPolicy{testProviderPolicy(t, old, u, session, base, "wecom"), testProviderPolicy(t, old, u, session, base, "feishu"), testProviderPolicy(t, old, u, session, base, "dingtalk"), testProviderPolicy(t, old, u, session, base, "telegram")}
	smtpPolicy := testProviderPolicy(t, old, u, session, base, "smtp")
	smtpPolicy.SMTPAllowedHost = "mail.example.com"
	smtpPolicy.SMTPRecipientHint = "a***@e***"
	policies = append(policies, smtpPolicy, approvedAliyunPolicy(t, old, u, session, base))
	var snapshots []*NotificationTestDelivery
	var tokens []string
	for _, p := range policies {
		r, key := prepareTestDelivery(t, old, u, session, p)
		if len(snapshots) == 0 {
			r.Status = "accepted"
			r.Reason = "provider_accepted"
			r.StartedAt = time.Now().Unix() - 120
			r.FinishedAt = r.StartedAt + 1
			if _, e = old.db.Exec("UPDATE notification_test_deliveries SET status=?,reason=?,started_at=?,finished_at=? WHERE id=?", r.Status, r.Reason, r.StartedAt, r.FinishedAt, r.ID); e != nil {
				t.Fatal(e)
			}
		}
		snapshots = append(snapshots, r)
		tokens = append(tokens, key)
		var legacy string
		if p.Provider == "wecom" {
			legacy = legacyNotificationPolicyHash(t, p)
		} else if p.Provider == "aliyun_sms" {
			type oldPolicy struct {
				Enabled                 bool
				UserID                  int64
				ChannelID               string
				ChannelRevision         int64
				TargetLabel             string
				TargetHint              string
				Provider                string `json:"Provider,omitempty"`
				SMTPAllowedHost         string `json:"SMTPAllowedHost,omitempty"`
				SMTPRecipientHint       string `json:"SMTPRecipientHint,omitempty"`
				SMSApprovedSignName     string `json:"SMSApprovedSignName,omitempty"`
				SMSApprovedTemplateCode string `json:"SMSApprovedTemplateCode,omitempty"`
				SMSApprovedParamsJSON   string `json:"SMSApprovedParamsJSON,omitempty"`
				SMSRecipientHint        string `json:"SMSRecipientHint,omitempty"`
			}
			b, _ := json.Marshal(struct {
				Version string
				Policy  oldPolicy
				Text    string
				Subject string `json:"Subject,omitempty"`
			}{"aliyun_sms-manual-test-v1", oldPolicy{p.Enabled, p.UserID, p.ChannelID, p.ChannelRevision, p.TargetLabel, p.TargetHint, p.Provider, p.SMTPAllowedHost, p.SMTPRecipientHint, p.SMSApprovedSignName, p.SMSApprovedTemplateCode, p.SMSApprovedParamsJSON, p.SMSRecipientHint}, NotificationTestText, ""})
			legacy = HashToken(string(b))
		} else if p.Provider == "smtp" {
			type oldSMTPPolicy struct {
				Enabled           bool
				UserID            int64
				ChannelID         string
				ChannelRevision   int64
				TargetLabel       string
				TargetHint        string
				Provider          string `json:"Provider,omitempty"`
				SMTPAllowedHost   string `json:"SMTPAllowedHost,omitempty"`
				SMTPRecipientHint string `json:"SMTPRecipientHint,omitempty"`
			}
			b, _ := json.Marshal(struct {
				Version string
				Policy  oldSMTPPolicy
				Text    string
				Subject string `json:"Subject,omitempty"`
			}{"smtp-manual-test-v1", oldSMTPPolicy{p.Enabled, p.UserID, p.ChannelID, p.ChannelRevision, p.TargetLabel, p.TargetHint, p.Provider, p.SMTPAllowedHost, p.SMTPRecipientHint}, NotificationTestText, NotificationTestSubject})
			legacy = HashToken(string(b))
		} else {
			type oldPolicy struct {
				Enabled         bool
				UserID          int64
				ChannelID       string
				ChannelRevision int64
				TargetLabel     string
				TargetHint      string
				Provider        string `json:"Provider,omitempty"`
			}
			b, _ := json.Marshal(struct {
				Version string
				Policy  oldPolicy
				Text    string
			}{p.Provider + "-manual-test-v1", oldPolicy{p.Enabled, p.UserID, p.ChannelID, p.ChannelRevision, p.TargetLabel, p.TargetHint, p.Provider}, NotificationTestText})
			legacy = HashToken(string(b))
		}
		if r.PolicyHash != legacy {
			t.Fatal("old hash changed")
		}
	}
	// Simulate a previously removed highest history row, preserving AUTOINCREMENT high water.
	if _, e = db.Exec(`INSERT INTO notification_test_deliveries(sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider) SELECT 77,?,actor_id,channel_id,channel_revision,policy_hash,session_hash,?,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider FROM notification_test_deliveries WHERE sequence=1`, RandomToken(16), HashToken(RandomToken(32))); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("DELETE FROM notification_test_deliveries WHERE sequence=77"); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	for i, p := range policies {
		r, e := s.GetNotificationTest(ctx, p, u.ID, session, snapshots[i].ID)
		if e != nil || !reflect.DeepEqual(r, snapshots[i]) {
			t.Fatal("migration changed historical data", r, e)
		}
		if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, tokens[i], dispatchAudit(t, s, u, r.ID)); e != nil || yes != (snapshots[i].Status == "prepared") {
			t.Fatal("legacy token unusable", yes, e)
		}
		if snapshots[i].Status == "prepared" {
			if e = s.FinishNotificationTest(ctx, r.ID, "accepted"); e != nil {
				t.Fatal(e)
			}
		}
		if _, e = s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, r.ID); e != nil {
			t.Fatal(e)
		}
	}
	d := testProviderPolicy(t, s, u, session, policies[0], "tencent_sms")
	d.SMSApprovedSignName = "OpsHub"
	d.SMSApprovedTemplateCode = "123"
	d.SMSApprovedSDKAppID = "456"
	d.SMSApprovedRegion = "ap-guangzhou"
	d.SMSApprovedParamsJSON = `["test"]`
	d.SMSRecipientHint = "138****0000"
	r, _ := prepareTestDelivery(t, s, u, session, d)
	if r.Sequence != 78 {
		t.Fatal("sequence high water lost", r.Sequence)
	}
	var indexCount, triggerCount int
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='index' AND name='notification_test_actor'").Scan(&indexCount); e != nil {
		t.Fatal(e)
	}
	if e = s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name='notification_test_capacity'").Scan(&triggerCount); e != nil {
		t.Fatal(e)
	}
	if indexCount != 1 || triggerCount != 1 {
		t.Fatal("schema objects lost")
	}
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET provider='unsupported' WHERE id=?", r.ID); e == nil {
		t.Fatal("provider constraint lost")
	}
	if _, e = s.db.Exec("UPDATE notification_test_deliveries SET status='invalid' WHERE id=?", r.ID); e == nil {
		t.Fatal("status constraint lost")
	}
}

func approvedTencentPolicy(t *testing.T, s *Store, u *User, session string, base NotificationTestPolicy) NotificationTestPolicy {
	p := testProviderPolicy(t, s, u, session, base, "tencent_sms")
	p.SMSApprovedSignName = "OpsHub"
	p.SMSApprovedTemplateCode = "123"
	p.SMSApprovedSDKAppID = "456"
	p.SMSApprovedRegion = "ap-guangzhou"
	p.SMSApprovedParamsJSON = `["OpsHub","test"]`
	p.SMSRecipientHint = "138****0000"
	return p
}
func TestNotificationTestTencentArrayScope(t *testing.T) {
	for _, raw := range []string{`[]`, `["OpsHub","test","测试"]`} {
		got, e := NormalizeNotificationTestTencentSMSParams(raw)
		if e != nil || got != raw {
			t.Fatal(got, e)
		}
	}
	for _, raw := range []string{`{}`, `{"a":"test"}`, `null`, `[null]`, `[1]`, `["secret-canary"]`, `["test","test","test","test","test","test","test","test","test","test","test"]`, `[] []`} {
		if _, e := NormalizeNotificationTestTencentSMSParams(raw); !errors.Is(e, ErrNotificationInvalid) {
			t.Fatal("invalid array")
		}
	}
	if _, e := NormalizeNotificationTestSMSParams(`["test"]`); !errors.Is(e, ErrNotificationInvalid) {
		t.Fatal("Aliyun weakened")
	}
	s, u, session, base := notificationTestFixture(t)
	p := approvedTencentPolicy(t, s, u, session, base)
	for _, mutate := range []func(*NotificationTestPolicy){func(p *NotificationTestPolicy) { p.SMSApprovedParamsJSON = `{}` }, func(p *NotificationTestPolicy) { p.SMSApprovedSDKAppID = "bad" }, func(p *NotificationTestPolicy) { p.SMSApprovedRegion = "other" }, func(p *NotificationTestPolicy) { p.SMSApprovedTemplateCode = "SMS_TEST" }} {
		q := p
		mutate(&q)
		if ValidateNotificationTestPolicy(q) == nil {
			t.Fatal("invalid Tencent policy")
		}
	}
	base.SMSApprovedSDKAppID = "456"
	if ValidateNotificationTestPolicy(base) == nil {
		t.Fatal("nonTencent app")
	}
}
func TestNotificationTestTencentFrozenFields(t *testing.T) {
	s, u, session, base := notificationTestFixture(t)
	ctx := context.Background()
	p := approvedTencentPolicy(t, s, u, session, base)
	r, key := prepareTestDelivery(t, s, u, session, p)
	if r.SMSSDKAppID != p.SMSApprovedSDKAppID || r.SMSRegion != p.SMSApprovedRegion {
		t.Fatal("snapshot")
	}
	audit := dispatchAudit(t, s, u, r.ID)
	for _, mutate := range []func(*NotificationTestPolicy){func(p *NotificationTestPolicy) { p.SMSApprovedSDKAppID = "457" }, func(p *NotificationTestPolicy) { p.SMSApprovedRegion = "ap-beijing" }, func(p *NotificationTestPolicy) { p.SMSApprovedParamsJSON = `["test","OpsHub"]` }} {
		q := p
		mutate(&q)
		if _, yes, e := s.ClaimNotificationTest(ctx, q, u.ID, session, r.ID, key, audit); !errors.Is(e, ErrNotificationForbidden) || yes {
			t.Fatal("frozen drift", yes, e)
		}
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, key, audit); e != nil || !yes {
		t.Fatal(yes, e)
	}
}
func TestNotificationTestTencentUnknownCrossSix(t *testing.T) {
	for _, provider := range []string{"wecom", "feishu", "dingtalk", "telegram", "smtp", "aliyun_sms"} {
		t.Run(provider, func(t *testing.T) {
			s, u, session, base := notificationTestFixture(t)
			ctx := context.Background()
			p := approvedTencentPolicy(t, s, u, session, base)
			r, key := prepareTestDelivery(t, s, u, session, p)
			if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, key, dispatchAudit(t, s, u, r.ID)); e != nil || !yes {
				t.Fatal(yes, e)
			}
			if e := s.FinishNotificationTest(ctx, r.ID, "unknown"); e != nil {
				t.Fatal(e)
			}
			if _, e := s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, r.ID); e != nil {
				t.Fatal(e)
			}
			q := base
			if provider == "aliyun_sms" {
				q = approvedAliyunPolicy(t, s, u, session, base)
			} else if provider != "wecom" {
				q = testProviderPolicy(t, s, u, session, base, provider)
				if provider == "smtp" {
					q.SMTPAllowedHost = "mail.example.com"
					q.SMTPRecipientHint = "a***@e***"
				}
			}
			other, token := prepareTestDelivery(t, s, u, session, q)
			if _, yes, e := s.ClaimNotificationTest(ctx, q, u.ID, session, other.ID, token, dispatchAudit(t, s, u, other.ID)); !errors.Is(e, ErrNotificationConflict) || yes {
				t.Fatal("unknown shared barrier", yes, e)
			}
		})
	}
}
func TestNotificationTestTencentAcceptedCooldown(t *testing.T) {
	s, u, session, w := notificationTestFixture(t)
	ctx := context.Background()
	p := approvedTencentPolicy(t, s, u, session, w)
	one, key := prepareTestDelivery(t, s, u, session, w)
	if _, yes, e := s.ClaimNotificationTest(ctx, w, u.ID, session, one.ID, key, dispatchAudit(t, s, u, one.ID)); e != nil || !yes {
		t.Fatal(yes, e)
	}
	if e := s.FinishNotificationTest(ctx, one.ID, "accepted"); e != nil {
		t.Fatal(e)
	}
	two, token := prepareTestDelivery(t, s, u, session, p)
	audit := dispatchAudit(t, s, u, two.ID)
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, two.ID, token, audit); !errors.Is(e, ErrNotificationConflict) || yes {
		t.Fatal(yes, e)
	}
	if _, e := s.db.Exec("UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Unix()-61, one.ID); e != nil {
		t.Fatal(e)
	}
	if _, yes, e := s.ClaimNotificationTest(ctx, p, u.ID, session, two.ID, token, audit); e != nil || !yes {
		t.Fatal(yes, e)
	}
}
