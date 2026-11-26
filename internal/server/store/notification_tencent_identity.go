package store

import (
	"context"
	"strings"
	"time"
)

const tencentReceiptIdentityMigration = `ALTER TABLE notification_test_deliveries
 ADD COLUMN requires_tencent_identity INTEGER NOT NULL DEFAULT 0 CHECK(requires_tencent_identity IN(0,1));
 CREATE TABLE notification_tencent_attempt_identity(
 attempt_id TEXT PRIMARY KEY REFERENCES notification_test_deliveries(id) ON DELETE RESTRICT,
 sealed_identity TEXT NOT NULL CHECK(length(sealed_identity) BETWEEN 48 AND 2048)
);
 CREATE TRIGGER notification_tencent_witness_required BEFORE UPDATE OF status ON notification_test_deliveries
 WHEN NEW.status='accepted' AND OLD.requires_tencent_identity=1
  AND NOT EXISTS(SELECT 1 FROM notification_tencent_attempt_identity WHERE attempt_id=OLD.id)
 BEGIN SELECT RAISE(ABORT,'Tencent submission identity required'); END;`

const aliyunReceiptIdentityMigration = `ALTER TABLE notification_test_deliveries
 ADD COLUMN requires_aliyun_identity INTEGER NOT NULL DEFAULT 0 CHECK(requires_aliyun_identity IN(0,1));
 CREATE TABLE notification_aliyun_attempt_identity(
 attempt_id TEXT PRIMARY KEY REFERENCES notification_test_deliveries(id) ON DELETE RESTRICT,
 sealed_identity TEXT NOT NULL CHECK(length(sealed_identity) BETWEEN 48 AND 2048)
 );
 CREATE TRIGGER notification_aliyun_witness_required BEFORE UPDATE OF status ON notification_test_deliveries
 WHEN NEW.status='accepted' AND OLD.requires_aliyun_identity=1
  AND NOT EXISTS(SELECT 1 FROM notification_aliyun_attempt_identity WHERE attempt_id=OLD.id)
 BEGIN SELECT RAISE(ABORT,'Aliyun submission identity required'); END;`

type smsIdentityStorage struct {
	provider, table, requiredColumn string
	optedIn                         bool
}

func (p NotificationTestPolicy) smsIdentityStorage() smsIdentityStorage {
	switch NotificationTestProvider(p) {
	case "tencent_sms":
		return smsIdentityStorage{"tencent_sms", "notification_tencent_attempt_identity", "requires_tencent_identity", p.RecordTencentReceiptIdentity}
	case "aliyun_sms":
		return smsIdentityStorage{"aliyun_sms", "notification_aliyun_attempt_identity", "requires_aliyun_identity", p.RecordAliyunReceiptIdentity}
	default:
		return smsIdentityStorage{}
	}
}

func (s *Store) FinishTencentNotificationTest(ctx context.Context, claimed *NotificationTestDelivery, p NotificationTestPolicy, sealed string, acknowledgedAt int64) error {
	if NotificationTestProvider(p) != "tencent_sms" {
		return ErrNotificationInvalid
	}
	return s.FinishSMSNotificationTestIdentity(ctx, claimed, p, sealed, acknowledgedAt)
}

// FinishSMSNotificationTestIdentity atomically seals the already-verified
// submission witness and the exact claimed attempt. It cannot add a witness
// to a legacy or terminal row. Nothing here asserts SMS delivery.
func (s *Store) FinishSMSNotificationTestIdentity(ctx context.Context, claimed *NotificationTestDelivery, p NotificationTestPolicy, sealed string, acknowledgedAt int64) error {
	spec := p.smsIdentityStorage()
	hash, err := NotificationTestPolicyHash(p)
	finishedAt := time.Now().Unix()
	if err != nil || !spec.optedIn || claimed == nil || claimed.Status != "sending" ||
		claimed.ActorID != p.UserID || claimed.ChannelID != p.ChannelID || claimed.ChannelRevision != p.ChannelRevision ||
		claimed.Provider != spec.provider || claimed.SMSSDKAppID != p.SMSApprovedSDKAppID || claimed.SMSRegion != p.SMSApprovedRegion ||
		claimed.PolicyHash != hash || claimed.StartedAt <= 0 || claimed.DispatchAuditID <= 0 ||
		acknowledgedAt < claimed.StartedAt || acknowledgedAt > finishedAt ||
		len(sealed) < 48 || len(sealed) > 2048 || !strings.HasPrefix(sealed, "enc:bound:v1:") {
		return ErrNotificationInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := notificationExactlyOne(tx.ExecContext(ctx, `INSERT INTO `+spec.table+`
	 SELECT id,? FROM notification_test_deliveries WHERE id=? AND `+spec.requiredColumn+`=1 AND status='sending'`, sealed, claimed.ID)); err != nil {
		return err
	}
	if err := notificationExactlyOne(tx.ExecContext(ctx, `UPDATE notification_test_deliveries
	   SET status='accepted',reason='provider_accepted',finished_at=?
	   WHERE id=? AND status='sending' AND `+spec.requiredColumn+`=1 AND actor_id=? AND channel_id=? AND channel_revision=?
	   AND policy_hash=? AND session_hash=? AND started_at=? AND dispatch_audit_id=? AND provider=? AND sms_sdk_app_id=? AND sms_region=?`,
		finishedAt, claimed.ID, claimed.ActorID, claimed.ChannelID, claimed.ChannelRevision, hash, claimed.SessionHash, claimed.StartedAt, claimed.DispatchAuditID, spec.provider,
		claimed.SMSSDKAppID, claimed.SMSRegion)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ReadTencentNotificationTestIdentity(ctx context.Context, p NotificationTestPolicy, actor int64, session, id string) (*NotificationTestDelivery, *NotificationChannel, string, error) {
	if NotificationTestProvider(p) != "tencent_sms" {
		return nil, nil, "", ErrNotificationForbidden
	}
	return s.ReadSMSNotificationTestIdentity(ctx, p, actor, session, id)
}

// ReadSMSNotificationTestIdentity opens no provider connection. It freezes
// the exact accepted attempt, original live session, and still-current
// channel revision in one local SQLite snapshot.
func (s *Store) ReadSMSNotificationTestIdentity(ctx context.Context, p NotificationTestPolicy, actor int64, session, id string) (*NotificationTestDelivery, *NotificationChannel, string, error) {
	spec := p.smsIdentityStorage()
	if !spec.optedIn || ValidateNotificationTestPolicy(p) != nil || len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		return nil, nil, "", ErrNotificationForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, "", err
	}
	defer tx.Rollback()
	if err := notificationTestAuthorize(ctx, tx, p, actor, session, false); err != nil {
		return nil, nil, "", err
	}
	r, err := scanNotificationTest(tx.QueryRowContext(ctx, "SELECT "+notificationTestCols+" FROM notification_test_deliveries WHERE id=? AND actor_id=? AND session_hash=? AND "+spec.requiredColumn+"=1", id, actor, HashToken(session)))
	if err != nil || r.Provider != spec.provider || r.Status != "accepted" || r.Reason != "provider_accepted" ||
		r.ChannelID != p.ChannelID || r.ChannelRevision != p.ChannelRevision || r.SMSSDKAppID != p.SMSApprovedSDKAppID ||
		r.SMSRegion != p.SMSApprovedRegion || r.DispatchAuditID <= 0 || r.StartedAt <= 0 || r.FinishedAt < r.StartedAt {
		return nil, nil, "", ErrNotificationForbidden
	}
	if p.SMSRecipientHint == "" {
		p.SMSRecipientHint = r.SMSRecipientHint
	}
	hash, err := NotificationTestPolicyHash(p)
	if err != nil || hash != r.PolicyHash {
		return nil, nil, "", ErrNotificationForbidden
	}
	channel, err := scanNotificationChannel(tx.QueryRowContext(ctx, "SELECT "+notificationChannelCols+
		" FROM notification_channels WHERE id=? AND revision=? AND provider=? AND schema_version=1 AND enabled=0", r.ChannelID, r.ChannelRevision, spec.provider))
	if err != nil {
		return nil, nil, "", err
	}
	var sealed string
	if err := tx.QueryRowContext(ctx, "SELECT sealed_identity FROM "+spec.table+" WHERE attempt_id=?", r.ID).Scan(&sealed); err != nil {
		return nil, nil, "", err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, "", err
	}
	return r, channel, sealed, nil
}
