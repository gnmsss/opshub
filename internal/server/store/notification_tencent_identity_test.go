package store

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNotificationTencentIdentityFinishExactlyOnce(t *testing.T) {
	ctx := t.Context()
	s, u, session, base := notificationTestFixture(t)
	p := approvedTencentPolicy(t, s, u, session, base)
	p.RecordTencentReceiptIdentity = true
	other, _ := prepareTestDelivery(t, s, u, session, p)
	r, key := prepareTestDelivery(t, s, u, session, p)
	claim, won, err := s.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, key, dispatchAudit(t, s, u, r.ID))
	if err != nil || !won {
		t.Fatal("could not claim synthetic send", err)
	}
	sealed := "enc:bound:v1:" + strings.Repeat("A", 80)
	check := func(status string, want int) {
		t.Helper()
		var got string
		var count int
		if s.db.QueryRowContext(ctx, "SELECT status FROM notification_test_deliveries WHERE id=?", r.ID).Scan(&got) != nil || got != status ||
			s.db.QueryRowContext(ctx, "SELECT count(*) FROM notification_tencent_attempt_identity").Scan(&count) != nil || count != want {
			t.Fatal("unexpected submission state or identity count")
		}
	}
	cross := *claim
	cross.ID = other.ID
	if err := s.FinishTencentNotificationTest(ctx, &cross, p, sealed, claim.StartedAt); err == nil {
		t.Fatal("cross attempt bound")
	}
	revised := p
	revised.ChannelRevision += 2
	if err := s.FinishTencentNotificationTest(ctx, claim, revised, sealed, claim.StartedAt); err == nil {
		t.Fatal("revised channel inherited evidence")
	}
	off := p
	off.RecordTencentReceiptIdentity = false
	if err := s.FinishTencentNotificationTest(ctx, claim, off, sealed, claim.StartedAt); !errors.Is(err, ErrNotificationInvalid) {
		t.Fatal("default policy retained evidence")
	}
	if err := s.FinishNotificationTest(ctx, r.ID, "accepted"); err == nil {
		t.Fatal("generic completion omitted a required identity")
	}
	if err := s.FinishTencentNotificationTest(ctx, claim, p, sealed, time.Now().Unix()+60); err == nil {
		t.Fatal("finished before the recorded provider response")
	}
	check("sending", 0)

	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER witness_fail BEFORE INSERT ON notification_tencent_attempt_identity BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishTencentNotificationTest(ctx, claim, p, sealed, claim.StartedAt); err == nil {
		t.Fatal("failed witness write transformed send to accepted")
	}
	check("sending", 0)
	if _, err := s.db.ExecContext(ctx, "DROP TRIGGER witness_fail"); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishTencentNotificationTest(ctx, claim, p, sealed, claim.StartedAt); err != nil {
		t.Fatal(err)
	}
	check("accepted", 1)
	if err := s.FinishTencentNotificationTest(ctx, claim, p, sealed, claim.StartedAt); err == nil {
		t.Fatal("supplied evidence overrode terminal status")
	}
	var path string
	if err := s.db.QueryRowContext(ctx, "SELECT file FROM pragma_database_list WHERE name='main'").Scan(&path); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var raw string
	if err := reopened.db.QueryRowContext(ctx, "SELECT sealed_identity FROM notification_tencent_attempt_identity WHERE attempt_id=?", r.ID).Scan(&raw); err != nil || raw != sealed {
		t.Fatal("reopen did not preserve exact one record", err)
	}
	if err := reopened.RecoverNotificationTests(ctx); err != nil {
		t.Fatal(err)
	}
	if err := reopened.FinishTencentNotificationTest(ctx, claim, p, "enc:bound:v1:"+strings.Repeat("B", 80), claim.StartedAt); err == nil {
		t.Fatal("restart allowed replacement")
	}
}

func TestNotificationTencentIdentityDoesNotBackfillOldAccepted(t *testing.T) {
	s, u, session, base := notificationTestFixture(t)
	ctx := t.Context()
	legacy := approvedTencentPolicy(t, s, u, session, base)
	r, key := prepareTestDelivery(t, s, u, session, legacy)
	claim, won, err := s.ClaimNotificationTest(ctx, legacy, u.ID, session, r.ID, key, dispatchAudit(t, s, u, r.ID))
	if err != nil || !won {
		t.Fatal(err)
	}
	if err := s.FinishNotificationTest(ctx, r.ID, "accepted"); err != nil {
		t.Fatal(err)
	}
	on := legacy
	on.RecordTencentReceiptIdentity = true
	claim.PolicyHash, _ = NotificationTestPolicyHash(on)
	if err := s.FinishTencentNotificationTest(ctx, claim, on, "enc:bound:v1:"+strings.Repeat("A", 80), claim.StartedAt); err == nil {
		t.Fatal("historic success could be retroactively proven")
	}
}
