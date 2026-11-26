package store

import (
	"strings"
	"testing"
	"time"
)

func TestSMSReceiptSharedCooldownAndTimedCleanup(t *testing.T) {
	s, u, session, p := notificationTestFixture(t)
	p = approvedTencentPolicy(t, s, u, session, p)
	p.RecordTencentReceiptIdentity = true
	ctx := t.Context()
	accepted := func() string {
		t.Helper()
		row, token := prepareTestDelivery(t, s, u, session, p)
		claim, won, err := s.ClaimNotificationTest(ctx, p, u.ID, session, row.ID, token, dispatchAudit(t, s, u, row.ID))
		if err != nil || !won {
			t.Fatalf("send claim: %v", err)
		}
		if err := s.FinishTencentNotificationTest(ctx, claim, p, "enc:bound:v1:"+strings.Repeat("A", 80), claim.StartedAt); err != nil {
			t.Fatal(err)
		}
		return row.ID
	}
	one := accepted()
	if _, err := s.db.ExecContext(ctx, "UPDATE notification_test_deliveries SET started_at=? WHERE id=?", time.Now().Add(-time.Hour).Unix(), one); err != nil {
		t.Fatal(err)
	}
	two := accepted()
	var path string
	if err := s.db.QueryRowContext(ctx, "SELECT file FROM pragma_database_list WHERE name='main'").Scan(&path); err != nil {
		t.Fatal(err)
	}
	other, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	claim := func(db *Store, scope NotificationTestPolicy, id, auditTarget string) error {
		t.Helper()
		audit, err := db.StartAuditEntry(ctx, u, "POST /api/notification-tests/{id}/receipt", auditTarget)
		if err != nil {
			t.Fatal(err)
		}
		return db.ClaimSMSReceiptLookup(ctx, scope, u.ID, session, id, audit)
	}
	drift := p
	drift.SMSApprovedParamsJSON = `["test"]`
	if claim(s, drift, one, one) == nil || claim(s, p, one, two) == nil {
		t.Fatal("policy drift or wrong audit target reserved a call")
	}
	if err := claim(s, p, one, one); err != nil {
		t.Fatal(err)
	}
	if claim(other, p, two, two) == nil {
		t.Fatal("separate SQLite handle and distinct record bypassed the store-wide cooldown")
	}
	now := time.Now()
	if err := s.PurgeExpiredSMSReceiptIdentities(ctx, now.Add(71*time.Hour+30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	row, err := s.GetNotificationTest(ctx, p, u.ID, session, one)
	if err != nil || row.Status != "accepted" {
		t.Fatal("cleanup deleted the original accepted attempt")
	}
	if _, _, _, err := s.ReadSMSNotificationTestIdentity(ctx, p, u.ID, session, one); err == nil {
		t.Fatal("expired witness survived cleanup")
	}
	if _, _, _, err := s.ReadSMSNotificationTestIdentity(ctx, p, u.ID, session, two); err != nil {
		t.Fatal("cleanup removed fresh witness", err)
	}
	if claim(other, p, two, two) == nil {
		t.Fatal("cleanup reset the store-wide cooldown")
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE notification_sms_receipt_lookup_limit SET next_at=? WHERE singleton=1", now.Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := claim(other, p, two, two); err != nil {
		t.Fatalf("eligible current attempt after known cooldown: %v", err)
	}
}
