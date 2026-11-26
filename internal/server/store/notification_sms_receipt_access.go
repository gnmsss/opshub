package store

import (
	"context"
	"time"
)

const smsReceiptLookupCooldown = 30 * time.Second

const notificationSMSReceiptLookupMigration = `CREATE TABLE notification_sms_receipt_lookup_limit(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 next_at INTEGER NOT NULL CHECK(next_at>0)
);`

func NotificationSMSReceiptLifetime(provider string) time.Duration {
	switch provider {
	case "tencent_sms":
		return 72 * time.Hour
	case "aliyun_sms":
		return 30 * 24 * time.Hour
	default:
		return 0
	}
}

// ClaimSMSReceiptLookup is a shared throttle for this database, not a send claim.
// Only an exact accepted, still-scoped and audited attempt can create it.
func (s *Store) ClaimSMSReceiptLookup(ctx context.Context, p NotificationTestPolicy, actor int64, session, id string, audit int64) error {
	spec := p.smsIdentityStorage()
	hash, hashErr := NotificationTestPolicyHash(p)
	if !spec.optedIn || hashErr != nil || p.SMSRecipientHint == "" || ValidateNotificationTestPolicy(p) != nil {
		return ErrNotificationForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := notificationTestAuthorize(ctx, tx, p, actor, session, false); err != nil {
		return err
	}
	if err := notificationTestAudit(ctx, tx, actor, audit, "POST /api/notification-tests/{id}/receipt", id); err != nil {
		return err
	}
	now := time.Now().Unix()
	if err := notificationExactlyOne(tx.ExecContext(ctx, `
	 INSERT INTO notification_sms_receipt_lookup_limit(singleton,next_at)
	 SELECT 1, ? FROM notification_test_deliveries d
	 JOIN `+spec.table+` w ON w.attempt_id=d.id
	 JOIN notification_channels c ON c.id=d.channel_id AND c.revision=d.channel_revision AND c.provider=d.provider AND c.schema_version=1 AND c.enabled=0
	 WHERE d.id=? AND d.actor_id=? AND d.session_hash=? AND d.provider=? AND d.channel_id=? AND d.channel_revision=?
	   AND d.policy_hash=? AND d.status='accepted' AND d.reason='provider_accepted' AND d.started_at>?
	 ON CONFLICT(singleton) DO UPDATE SET next_at=excluded.next_at WHERE notification_sms_receipt_lookup_limit.next_at<=?`,
		now+int64(smsReceiptLookupCooldown/time.Second), id, actor, HashToken(session), spec.provider, p.ChannelID, p.ChannelRevision, hash,
		now-int64(NotificationSMSReceiptLifetime(spec.provider)/time.Second), now)); err != nil {
		return err
	}
	return tx.Commit()
}

// PurgeExpiredSMSReceiptIdentities reaps sealed recipient/receipt evidence only,
// not the attempt/audit history or any provider record. It opens no sockets.
func (s *Store) PurgeExpiredSMSReceiptIdentities(ctx context.Context, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, provider := range []string{"aliyun_sms", "tencent_sms"} {
		spec := (NotificationTestPolicy{Provider: provider}).smsIdentityStorage()
		cutoff := now.Add(-NotificationSMSReceiptLifetime(provider)).Unix()
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+spec.table+` WHERE attempt_id IN
		 (SELECT id FROM notification_test_deliveries WHERE provider=? AND started_at<=?)`, provider, cutoff); err != nil {
			return err
		}
	}
	return tx.Commit()
}
