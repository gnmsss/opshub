package store

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	platformdb "opshub/internal/platform/db"
)

const NotificationTestText = "OpsHub 通知通道测试（手动确认）。这是一条测试消息，不包含服务器或业务数据。"

const NotificationTestSubject = "OpsHub 通知通道测试"

type NotificationTestPolicy struct {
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
	SMSApprovedSDKAppID     string `json:"SMSApprovedSDKAppID,omitempty"`
	SMSApprovedRegion       string `json:"SMSApprovedRegion,omitempty"`
	// Internal opt-in only, with no launch flag until receipt lookup is reviewed.
	RecordTencentReceiptIdentity bool `json:"RecordTencentReceiptIdentity,omitempty"`
	RecordAliyunReceiptIdentity  bool `json:"RecordAliyunReceiptIdentity,omitempty"`
}
type NotificationTestDelivery struct {
	SMSSDKAppID       string `json:"sms_sdk_app_id"`
	SMSRegion         string `json:"sms_region"`
	SMSRecipientHint  string `json:"sms_recipient_hint"`
	SMSSignName       string `json:"sms_sign_name"`
	SMSTemplateCode   string `json:"sms_template_code"`
	SMSParamsJSON     string `json:"sms_params_json"`
	SMTPRecipientHint string `json:"smtp_recipient_hint"`
	Provider          string `json:"provider"`
	Sequence          int64  `json:"sequence"`
	ID                string `json:"id"`
	ActorID           int64  `json:"actor_id"`
	ChannelID         string `json:"channel_id"`
	ChannelRevision   int64  `json:"channel_revision"`
	PolicyHash        string `json:"-"`
	SessionHash       string `json:"-"`
	TokenHash         string `json:"-"`
	TargetLabel       string `json:"target_label"`
	TargetHint        string `json:"target_hint"`
	Status            string `json:"status"`
	Reason            string `json:"reason"`
	CreatedAt         int64  `json:"created_at"`
	ExpiresAt         int64  `json:"expires_at"`
	StartedAt         int64  `json:"started_at"`
	FinishedAt        int64  `json:"finished_at"`
	AuditID           int64  `json:"-"`
	DispatchAuditID   int64  `json:"-"`
}

const notificationTestsMigration = `CREATE TABLE notification_test_deliveries(
 sequence INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE CHECK(length(id)=32 AND ltrim(id,'0123456789abcdef')=''),actor_id INTEGER NOT NULL,
 channel_id TEXT NOT NULL,channel_revision INTEGER NOT NULL,policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64),session_hash TEXT NOT NULL CHECK(length(session_hash)=64),token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),target_label TEXT NOT NULL,target_hint TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN('prepared','sending','accepted','rejected','unknown','not_attempted')),reason TEXT NOT NULL CHECK(reason IN('awaiting_confirmation','dispatch_started','provider_accepted','provider_rejected','outcome_unknown','preflight_rejected','process_interrupted')),
 created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,started_at INTEGER NOT NULL DEFAULT 0,finished_at INTEGER NOT NULL DEFAULT 0,audit_id INTEGER NOT NULL,dispatch_audit_id INTEGER NOT NULL DEFAULT 0);
 CREATE INDEX notification_test_actor ON notification_test_deliveries(actor_id,created_at);
 CREATE TRIGGER notification_test_capacity BEFORE INSERT ON notification_test_deliveries WHEN (SELECT count(*) FROM notification_test_deliveries)>=1000 BEGIN SELECT RAISE(ABORT,'notification test capacity reached');END;`

const notificationTestProvidersMigration = `ALTER TABLE notification_test_deliveries ADD COLUMN provider TEXT NOT NULL DEFAULT 'wecom' CHECK(provider IN('wecom','feishu'));`

func NotificationTestProvider(p NotificationTestPolicy) string {
	switch p.Provider {
	case "", "wecom":
		return "wecom"
	case "feishu", "dingtalk", "telegram", "smtp", "aliyun_sms", "tencent_sms":
		return p.Provider
	}
	return ""
}

func ValidateNotificationTestPolicy(p NotificationTestPolicy) error {
	if p.RecordTencentReceiptIdentity && (!p.Enabled || NotificationTestProvider(p) != "tencent_sms") {
		return ErrNotificationInvalid
	}
	if p.RecordAliyunReceiptIdentity && (!p.Enabled || NotificationTestProvider(p) != "aliyun_sms") {
		return ErrNotificationInvalid
	}
	if NotificationTestProvider(p) == "" {
		return ErrNotificationInvalid
	}
	if NotificationTestProvider(p) == "smtp" {
		if !notificationTestSMTPHost(p.SMTPAllowedHost) {
			return ErrNotificationInvalid
		}
	} else if p.SMTPAllowedHost != "" {
		return ErrNotificationInvalid
	}
	if NotificationTestProvider(p) == "smtp" {
		if p.SMTPRecipientHint != "" && !regexp.MustCompile(`^[A-Za-z0-9*]\*{3}@[a-z0-9*]\*{3}$`).MatchString(p.SMTPRecipientHint) {
			return ErrNotificationInvalid
		}
	} else if p.SMTPRecipientHint != "" {
		return ErrNotificationInvalid
	}
	if NotificationTestProvider(p) == "aliyun_sms" {
		if !notificationTestSMSText(p.SMSApprovedSignName, 64) || strings.TrimSpace(p.SMSApprovedSignName) != p.SMSApprovedSignName || !regexp.MustCompile(`^SMS_[A-Za-z0-9]{1,64}$`).MatchString(p.SMSApprovedTemplateCode) {
			return ErrNotificationInvalid
		}
		canonical, e := NormalizeNotificationTestSMSParams(p.SMSApprovedParamsJSON)
		if e != nil || canonical != p.SMSApprovedParamsJSON {
			return ErrNotificationInvalid
		}
		if p.SMSRecipientHint != "" && !regexp.MustCompile(`^1[3-9][0-9]\*{4}[0-9]{4}$`).MatchString(p.SMSRecipientHint) {
			return ErrNotificationInvalid
		}
	} else if NotificationTestProvider(p) == "tencent_sms" {
		if !notificationTestSMSText(p.SMSApprovedSignName, 64) || strings.TrimSpace(p.SMSApprovedSignName) != p.SMSApprovedSignName || !regexp.MustCompile(`^[0-9]{1,32}$`).MatchString(p.SMSApprovedTemplateCode) || !regexp.MustCompile(`^[0-9]{1,32}$`).MatchString(p.SMSApprovedSDKAppID) {
			return ErrNotificationInvalid
		}
		switch p.SMSApprovedRegion {
		case "ap-guangzhou", "ap-beijing", "ap-nanjing":
		default:
			return ErrNotificationInvalid
		}
		canonical, e := NormalizeNotificationTestTencentSMSParams(p.SMSApprovedParamsJSON)
		if e != nil || canonical != p.SMSApprovedParamsJSON {
			return ErrNotificationInvalid
		}
		if p.SMSRecipientHint != "" && !regexp.MustCompile(`^1[3-9][0-9]\*{4}[0-9]{4}$`).MatchString(p.SMSRecipientHint) {
			return ErrNotificationInvalid
		}
	} else if p.SMSApprovedSignName != "" || p.SMSApprovedTemplateCode != "" || p.SMSApprovedParamsJSON != "" || p.SMSRecipientHint != "" {
		return ErrNotificationInvalid
	}
	if NotificationTestProvider(p) != "tencent_sms" && (p.SMSApprovedSDKAppID != "" || p.SMSApprovedRegion != "") {
		return ErrNotificationInvalid
	}
	if p == (NotificationTestPolicy{}) {
		return nil
	}
	if p.UserID < 1 || p.UserID > 9007199254740991 || !notificationChannelID.MatchString(p.ChannelID) || p.ChannelRevision < 1 || p.ChannelRevision > 9007199254740991 {
		return ErrNotificationInvalid
	}
	for _, v := range []string{p.TargetLabel, p.TargetHint} {
		if len(v) < 1 || len(v) > 120 || !utf8.ValidString(v) || strings.TrimSpace(v) != v {
			return ErrNotificationInvalid
		}
		for _, r := range v {
			if unicode.IsControl(r) {
				return ErrNotificationInvalid
			}
		}
	}
	return nil
}
func NotificationTestPolicyHash(p NotificationTestPolicy) (string, error) {
	if e := ValidateNotificationTestPolicy(p); e != nil {
		return "", e
	}
	provider := NotificationTestProvider(p)
	version := "wecom-manual-test-v1"
	if provider == "wecom" {
		p.Provider = ""
	} else {
		version = provider + "-manual-test-v1"
	}
	subject := ""
	if provider == "smtp" {
		subject = NotificationTestSubject
	}
	b, e := json.Marshal(struct {
		Version string
		Policy  NotificationTestPolicy
		Text    string
		Subject string `json:"Subject,omitempty"`
	}{version, p, NotificationTestText, subject})
	if e != nil {
		return "", e
	}
	return HashToken(string(b)), nil
}

const notificationTestCols = "sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider,smtp_recipient_hint,sms_recipient_hint,sms_sign_name,sms_template_code,sms_params_json,sms_sdk_app_id,sms_region"

func scanNotificationTest(row interface{ Scan(...any) error }) (*NotificationTestDelivery, error) {
	r := new(NotificationTestDelivery)
	e := row.Scan(&r.Sequence, &r.ID, &r.ActorID, &r.ChannelID, &r.ChannelRevision, &r.PolicyHash, &r.SessionHash, &r.TokenHash, &r.TargetLabel, &r.TargetHint, &r.Status, &r.Reason, &r.CreatedAt, &r.ExpiresAt, &r.StartedAt, &r.FinishedAt, &r.AuditID, &r.DispatchAuditID, &r.Provider, &r.SMTPRecipientHint, &r.SMSRecipientHint, &r.SMSSignName, &r.SMSTemplateCode, &r.SMSParamsJSON, &r.SMSSDKAppID, &r.SMSRegion)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, e
}
func notificationTestAuthorize(ctx context.Context, tx *platformdb.Tx, p NotificationTestPolicy, actor int64, session string, write bool) error {
	if p.UserID != actor || actor < 1 {
		return ErrNotificationForbidden
	}
	if e := notificationAuthorize(ctx, tx, actor, session); e != nil {
		return e
	}
	if !write {
		return nil
	}
	if !p.Enabled {
		return ErrNotificationForbidden
	}
	if e := ValidateNotificationTestPolicy(p); e != nil {
		return e
	}
	if NotificationTestProvider(p) == "smtp" && p.SMTPRecipientHint == "" {
		return ErrNotificationInvalid
	}
	if (NotificationTestProvider(p) == "aliyun_sms" || NotificationTestProvider(p) == "tencent_sms") && p.SMSRecipientHint == "" {
		return ErrNotificationInvalid
	}
	var count int
	if e := tx.QueryRowContext(ctx, "SELECT count(*) FROM notification_channels WHERE id=? AND revision=? AND provider=? AND schema_version=1 AND enabled=0", p.ChannelID, p.ChannelRevision, NotificationTestProvider(p)).Scan(&count); e != nil {
		return e
	}
	if count != 1 {
		return ErrNotificationConflict
	}
	return nil
}
func notificationTestAudit(ctx context.Context, tx *platformdb.Tx, actor, id int64, action string, target string) error {
	var n int
	if e := tx.QueryRowContext(ctx, "SELECT count(*) FROM audit_entries WHERE id=? AND actor_id=? AND action=? AND target=? AND outcome='pending' AND finished_at=0 AND http_status=0", id, actor, action, target).Scan(&n); e != nil {
		return e
	}
	if n != 1 {
		return ErrNotificationForbidden
	}
	return nil
}
func (s *Store) PrepareNotificationTest(ctx context.Context, p NotificationTestPolicy, actor int64, session string, auditID int64) (*NotificationTestDelivery, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, "", e
	}
	defer tx.Rollback()
	if e = notificationTestAuthorize(ctx, tx, p, actor, session, true); e != nil {
		return nil, "", e
	}
	if e = notificationTestAudit(ctx, tx, actor, auditID, "POST /api/notification-tests/preview", ""); e != nil {
		return nil, "", e
	}
	var total, prepared, used int
	if e = tx.QueryRowContext(ctx, "SELECT count(*), COALESCE(SUM(CASE WHEN actor_id = ? AND status = 'prepared' AND expires_at > ? THEN 1 ELSE 0 END), 0), COALESCE(SUM(CASE WHEN audit_id = ? THEN 1 ELSE 0 END), 0) FROM notification_test_deliveries", actor, time.Now().Unix(), auditID).Scan(&total, &prepared, &used); e != nil {
		return nil, "", e
	}
	if total >= 1000 || prepared >= 5 || used != 0 {
		return nil, "", ErrNotificationConflict
	}
	hash, _ := NotificationTestPolicyHash(p)
	now := time.Now().Unix()
	token := RandomToken(32)
	r := &NotificationTestDelivery{SMSSDKAppID: p.SMSApprovedSDKAppID, SMSRegion: p.SMSApprovedRegion, SMSRecipientHint: p.SMSRecipientHint, SMSSignName: p.SMSApprovedSignName, SMSTemplateCode: p.SMSApprovedTemplateCode, SMSParamsJSON: p.SMSApprovedParamsJSON, Provider: NotificationTestProvider(p), SMTPRecipientHint: p.SMTPRecipientHint, ID: RandomToken(16), ActorID: actor, ChannelID: p.ChannelID, ChannelRevision: p.ChannelRevision, PolicyHash: hash, SessionHash: HashToken(session), TokenHash: HashToken(token), TargetLabel: p.TargetLabel, TargetHint: p.TargetHint, Status: "prepared", Reason: "awaiting_confirmation", CreatedAt: now, ExpiresAt: now + 300, AuditID: auditID}
	r.Sequence, e = tx.InsertReturningID(ctx, "INSERT INTO notification_test_deliveries("+strings.TrimPrefix(notificationTestCols, "sequence,")+",requires_tencent_identity,requires_aliyun_identity) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", "sequence", r.ID, r.ActorID, r.ChannelID, r.ChannelRevision, r.PolicyHash, r.SessionHash, r.TokenHash, r.TargetLabel, r.TargetHint, r.Status, r.Reason, r.CreatedAt, r.ExpiresAt, 0, 0, r.AuditID, 0, r.Provider, r.SMTPRecipientHint, r.SMSRecipientHint, r.SMSSignName, r.SMSTemplateCode, r.SMSParamsJSON, r.SMSSDKAppID, r.SMSRegion, boolToInt(p.RecordTencentReceiptIdentity), boolToInt(p.RecordAliyunReceiptIdentity))
	if e != nil {
		return nil, "", e
	}
	if e = tx.Commit(); e != nil {
		return nil, "", e
	}
	return r, token, nil
}
func (s *Store) ClaimNotificationTest(ctx context.Context, p NotificationTestPolicy, actor int64, session, id, token string, auditID int64) (*NotificationTestDelivery, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, false, e
	}
	defer tx.Rollback()
	if e = notificationTestAuthorize(ctx, tx, p, actor, session, true); e != nil {
		return nil, false, e
	}
	r, e := scanNotificationTest(tx.QueryRowContext(ctx, "SELECT "+notificationTestCols+" FROM notification_test_deliveries WHERE id=?", id))
	if e != nil {
		return nil, false, e
	}
	hash, _ := NotificationTestPolicyHash(p)
	if r.SMSSDKAppID != p.SMSApprovedSDKAppID || r.SMSRegion != p.SMSApprovedRegion || r.SMSRecipientHint != p.SMSRecipientHint || r.SMSSignName != p.SMSApprovedSignName || r.SMSTemplateCode != p.SMSApprovedTemplateCode || r.SMSParamsJSON != p.SMSApprovedParamsJSON || r.Provider != NotificationTestProvider(p) || r.ActorID != actor || r.PolicyHash != hash || r.SessionHash != HashToken(session) || subtle.ConstantTimeCompare([]byte(r.TokenHash), []byte(HashToken(token))) != 1 {
		return nil, false, ErrNotificationForbidden
	}
	if e = notificationTestAudit(ctx, tx, actor, auditID, "POST /api/notification-tests/{id}/execute", id); e != nil {
		return nil, false, e
	}
	if r.Status != "prepared" {
		return r, false, nil
	}
	now := time.Now().Unix()
	if r.ExpiresAt <= now {
		return nil, false, ErrNotificationConflict
	}
	var blocked int
	if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM notification_test_deliveries WHERE status IN('sending','unknown') OR started_at>?", now-60).Scan(&blocked); e != nil {
		return nil, false, e
	}
	if blocked != 0 {
		return nil, false, ErrNotificationConflict
	}
	if e = notificationExactlyOne(tx.ExecContext(ctx, "UPDATE notification_test_deliveries SET status='sending',reason='dispatch_started',started_at=?,dispatch_audit_id=? WHERE id=? AND status='prepared'", now, auditID, id)); e != nil {
		return nil, false, e
	}
	r.Status = "sending"
	r.Reason = "dispatch_started"
	r.StartedAt = now
	r.DispatchAuditID = auditID
	if e = tx.Commit(); e != nil {
		return nil, false, e
	}
	return r, true, nil
}
func (s *Store) FinishNotificationTest(ctx context.Context, id, state string) error {
	reason := ""
	switch state {
	case "accepted":
		reason = "provider_accepted"
	case "rejected":
		reason = "provider_rejected"
	case "unknown":
		reason = "outcome_unknown"
	case "not_attempted":
		reason = "preflight_rejected"
	default:
		return ErrNotificationInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return notificationExactlyOne(s.db.ExecContext(ctx, "UPDATE notification_test_deliveries SET status=?,reason=?,finished_at=? WHERE id=? AND status='sending'", state, reason, time.Now().Unix(), id))
}
func (s *Store) RecoverNotificationTests(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, e := s.db.ExecContext(ctx, "UPDATE notification_test_deliveries SET status=CASE status WHEN 'sending' THEN 'unknown' ELSE 'not_attempted' END,reason='process_interrupted',finished_at=? WHERE status IN('sending','prepared')", time.Now().Unix())
	return e
}
func (s *Store) GetNotificationTest(ctx context.Context, p NotificationTestPolicy, actor int64, session, id string) (*NotificationTestDelivery, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if e = notificationTestAuthorize(ctx, tx, p, actor, session, false); e != nil {
		return nil, e
	}
	return scanNotificationTest(tx.QueryRowContext(ctx, "SELECT "+notificationTestCols+" FROM notification_test_deliveries WHERE id=? AND actor_id=?", id, actor))
}
func (s *Store) ListNotificationTests(ctx context.Context, p NotificationTestPolicy, actor int64, session string, before int64, limit int) ([]NotificationTestDelivery, error) {
	if before < 0 || limit < 1 || limit > 100 {
		return nil, ErrNotificationInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if e = notificationTestAuthorize(ctx, tx, p, actor, session, false); e != nil {
		return nil, e
	}
	rows, e := tx.QueryContext(ctx, "SELECT "+notificationTestCols+" FROM notification_test_deliveries WHERE actor_id=? AND (?=0 OR sequence<?) ORDER BY sequence DESC LIMIT ?", actor, before, before, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []NotificationTestDelivery{}
	for rows.Next() {
		r, e := scanNotificationTest(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (s *Store) NotificationTestsBlocked(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var n int
	e := s.db.QueryRowContext(ctx, "SELECT count(*) FROM notification_test_deliveries WHERE status IN('sending','unknown')").Scan(&n)
	return n != 0, e
}

const notificationTestDingTalkMigration = `CREATE TABLE notification_test_sequence_backup(value INTEGER NOT NULL);
INSERT INTO notification_test_sequence_backup SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='notification_test_deliveries'),0);
CREATE TABLE notification_test_deliveries_next(
 sequence INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE CHECK(length(id)=32 AND ltrim(id,'0123456789abcdef')=''),actor_id INTEGER NOT NULL,
 channel_id TEXT NOT NULL,channel_revision INTEGER NOT NULL,policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64),session_hash TEXT NOT NULL CHECK(length(session_hash)=64),token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),target_label TEXT NOT NULL,target_hint TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN('prepared','sending','accepted','rejected','unknown','not_attempted')),reason TEXT NOT NULL CHECK(reason IN('awaiting_confirmation','dispatch_started','provider_accepted','provider_rejected','outcome_unknown','preflight_rejected','process_interrupted')),
 created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,started_at INTEGER NOT NULL DEFAULT 0,finished_at INTEGER NOT NULL DEFAULT 0,audit_id INTEGER NOT NULL,dispatch_audit_id INTEGER NOT NULL DEFAULT 0,provider TEXT NOT NULL DEFAULT 'wecom' CHECK(provider IN('wecom','feishu','dingtalk')));
INSERT INTO notification_test_deliveries_next(sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider) SELECT sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider FROM notification_test_deliveries;
DROP TABLE notification_test_deliveries;
ALTER TABLE notification_test_deliveries_next RENAME TO notification_test_deliveries;
UPDATE sqlite_sequence SET seq=max(seq,(SELECT value FROM notification_test_sequence_backup)) WHERE name='notification_test_deliveries';
INSERT INTO sqlite_sequence(name,seq) SELECT 'notification_test_deliveries',value FROM notification_test_sequence_backup WHERE NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='notification_test_deliveries');
DROP TABLE notification_test_sequence_backup;
CREATE INDEX notification_test_actor ON notification_test_deliveries(actor_id,created_at);
CREATE TRIGGER notification_test_capacity BEFORE INSERT ON notification_test_deliveries WHEN (SELECT count(*) FROM notification_test_deliveries)>=1000 BEGIN SELECT RAISE(ABORT,'notification test capacity reached');END;`

const notificationTestTelegramMigration = `CREATE TABLE notification_test_sequence_backup(value INTEGER NOT NULL);
INSERT INTO notification_test_sequence_backup SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='notification_test_deliveries'),0);
CREATE TABLE notification_test_deliveries_next(
 sequence INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE CHECK(length(id)=32 AND ltrim(id,'0123456789abcdef')=''),actor_id INTEGER NOT NULL,
 channel_id TEXT NOT NULL,channel_revision INTEGER NOT NULL,policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64),session_hash TEXT NOT NULL CHECK(length(session_hash)=64),token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),target_label TEXT NOT NULL,target_hint TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN('prepared','sending','accepted','rejected','unknown','not_attempted')),reason TEXT NOT NULL CHECK(reason IN('awaiting_confirmation','dispatch_started','provider_accepted','provider_rejected','outcome_unknown','preflight_rejected','process_interrupted')),
 created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,started_at INTEGER NOT NULL DEFAULT 0,finished_at INTEGER NOT NULL DEFAULT 0,audit_id INTEGER NOT NULL,dispatch_audit_id INTEGER NOT NULL DEFAULT 0,provider TEXT NOT NULL DEFAULT 'wecom' CHECK(provider IN('wecom','feishu','dingtalk','telegram')));
INSERT INTO notification_test_deliveries_next(sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider) SELECT sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider FROM notification_test_deliveries;
DROP TABLE notification_test_deliveries;
ALTER TABLE notification_test_deliveries_next RENAME TO notification_test_deliveries;
UPDATE sqlite_sequence SET seq=max(seq,(SELECT value FROM notification_test_sequence_backup)) WHERE name='notification_test_deliveries';
INSERT INTO sqlite_sequence(name,seq) SELECT 'notification_test_deliveries',value FROM notification_test_sequence_backup WHERE NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='notification_test_deliveries');
DROP TABLE notification_test_sequence_backup;
CREATE INDEX notification_test_actor ON notification_test_deliveries(actor_id,created_at);
CREATE TRIGGER notification_test_capacity BEFORE INSERT ON notification_test_deliveries WHEN (SELECT count(*) FROM notification_test_deliveries)>=1000 BEGIN SELECT RAISE(ABORT,'notification test capacity reached');END;`

const notificationTestSMTPMigration = `CREATE TABLE notification_test_sequence_backup(value INTEGER NOT NULL);
INSERT INTO notification_test_sequence_backup SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='notification_test_deliveries'),0);
CREATE TABLE notification_test_deliveries_next(
 sequence INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE CHECK(length(id)=32 AND ltrim(id,'0123456789abcdef')=''),actor_id INTEGER NOT NULL,
 channel_id TEXT NOT NULL,channel_revision INTEGER NOT NULL,policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64),session_hash TEXT NOT NULL CHECK(length(session_hash)=64),token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),target_label TEXT NOT NULL,target_hint TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN('prepared','sending','accepted','rejected','unknown','not_attempted')),reason TEXT NOT NULL CHECK(reason IN('awaiting_confirmation','dispatch_started','provider_accepted','provider_rejected','outcome_unknown','preflight_rejected','process_interrupted')),
 created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,started_at INTEGER NOT NULL DEFAULT 0,finished_at INTEGER NOT NULL DEFAULT 0,audit_id INTEGER NOT NULL,dispatch_audit_id INTEGER NOT NULL DEFAULT 0,provider TEXT NOT NULL DEFAULT 'wecom' CHECK(provider IN('wecom','feishu','dingtalk','telegram','smtp')),smtp_recipient_hint TEXT NOT NULL DEFAULT '');
INSERT INTO notification_test_deliveries_next(sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider) SELECT sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider FROM notification_test_deliveries;
DROP TABLE notification_test_deliveries;
ALTER TABLE notification_test_deliveries_next RENAME TO notification_test_deliveries;
UPDATE sqlite_sequence SET seq=max(seq,(SELECT value FROM notification_test_sequence_backup)) WHERE name='notification_test_deliveries';
INSERT INTO sqlite_sequence(name,seq) SELECT 'notification_test_deliveries',value FROM notification_test_sequence_backup WHERE NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='notification_test_deliveries');
DROP TABLE notification_test_sequence_backup;
CREATE INDEX notification_test_actor ON notification_test_deliveries(actor_id,created_at);
CREATE TRIGGER notification_test_capacity BEFORE INSERT ON notification_test_deliveries WHEN (SELECT count(*) FROM notification_test_deliveries)>=1000 BEGIN SELECT RAISE(ABORT,'notification test capacity reached');END;`

func notificationTestSMTPHost(s string) bool {
	if len(s) < 1 || len(s) > 253 || s != strings.ToLower(s) || strings.HasSuffix(s, ".") || strings.ContainsAny(s, "%/\\[] \t\r\n") {
		return false
	}
	if _, e := netip.ParseAddr(s); e == nil {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`).MatchString(part) {
			return false
		}
	}
	return strings.Trim(s, "0123456789.") != ""
}

const notificationTestAliyunSMSMigration = `CREATE TABLE notification_test_sequence_backup(value INTEGER NOT NULL);
INSERT INTO notification_test_sequence_backup SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='notification_test_deliveries'),0);
CREATE TABLE notification_test_deliveries_next(
 sequence INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE CHECK(length(id)=32 AND ltrim(id,'0123456789abcdef')=''),actor_id INTEGER NOT NULL,
 channel_id TEXT NOT NULL,channel_revision INTEGER NOT NULL,policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64),session_hash TEXT NOT NULL CHECK(length(session_hash)=64),token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),target_label TEXT NOT NULL,target_hint TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN('prepared','sending','accepted','rejected','unknown','not_attempted')),reason TEXT NOT NULL CHECK(reason IN('awaiting_confirmation','dispatch_started','provider_accepted','provider_rejected','outcome_unknown','preflight_rejected','process_interrupted')),
 created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,started_at INTEGER NOT NULL DEFAULT 0,finished_at INTEGER NOT NULL DEFAULT 0,audit_id INTEGER NOT NULL,dispatch_audit_id INTEGER NOT NULL DEFAULT 0,provider TEXT NOT NULL DEFAULT 'wecom' CHECK(provider IN('wecom','feishu','dingtalk','telegram','smtp','aliyun_sms')),smtp_recipient_hint TEXT NOT NULL DEFAULT '',sms_recipient_hint TEXT NOT NULL DEFAULT '',sms_sign_name TEXT NOT NULL DEFAULT '',sms_template_code TEXT NOT NULL DEFAULT '',sms_params_json TEXT NOT NULL DEFAULT '');
INSERT INTO notification_test_deliveries_next(sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider,smtp_recipient_hint) SELECT sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider,smtp_recipient_hint FROM notification_test_deliveries;
DROP TABLE notification_test_deliveries;
ALTER TABLE notification_test_deliveries_next RENAME TO notification_test_deliveries;
UPDATE sqlite_sequence SET seq=max(seq,(SELECT value FROM notification_test_sequence_backup)) WHERE name='notification_test_deliveries';
INSERT INTO sqlite_sequence(name,seq) SELECT 'notification_test_deliveries',value FROM notification_test_sequence_backup WHERE NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='notification_test_deliveries');
DROP TABLE notification_test_sequence_backup;
CREATE INDEX notification_test_actor ON notification_test_deliveries(actor_id,created_at);
CREATE TRIGGER notification_test_capacity BEFORE INSERT ON notification_test_deliveries WHEN (SELECT count(*) FROM notification_test_deliveries)>=1000 BEGIN SELECT RAISE(ABORT,'notification test capacity reached');END;`

func notificationTestSMSText(s string, max int) bool {
	if len(s) < 1 || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

// NormalizeNotificationTestSMSParams accepts only a small duplicate-free string object.
func NormalizeNotificationTestSMSParams(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > 16384 || !utf8.ValidString(raw) {
		return "", ErrNotificationInvalid
	}
	d := json.NewDecoder(bytes.NewBufferString(raw))
	start, e := d.Token()
	if e != nil || start != json.Delim('{') {
		return "", ErrNotificationInvalid
	}
	m := map[string]string{}
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return "", ErrNotificationInvalid
		}
		k, ok := key.(string)
		if !ok || !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`).MatchString(k) {
			return "", ErrNotificationInvalid
		}
		if _, exists := m[k]; exists {
			return "", ErrNotificationInvalid
		}
		v, e := d.Token()
		text, ok := v.(string)
		if e != nil || !ok || !notificationTestSMSText(text, 128) || (text != "OpsHub" && text != "test" && text != "测试") {
			return "", ErrNotificationInvalid
		}
		m[k] = text
		if len(m) > 10 {
			return "", ErrNotificationInvalid
		}
	}
	end, e := d.Token()
	if e != nil || end != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return "", ErrNotificationInvalid
	}
	b, e := json.Marshal(m)
	if e != nil {
		return "", ErrNotificationInvalid
	}
	return string(b), nil
}

const notificationTestTencentSMSMigration = `CREATE TABLE notification_test_sequence_backup(value INTEGER NOT NULL);
INSERT INTO notification_test_sequence_backup SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='notification_test_deliveries'),0);
CREATE TABLE notification_test_deliveries_next(
 sequence INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE CHECK(length(id)=32 AND ltrim(id,'0123456789abcdef')=''),actor_id INTEGER NOT NULL,
 channel_id TEXT NOT NULL,channel_revision INTEGER NOT NULL,policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64),session_hash TEXT NOT NULL CHECK(length(session_hash)=64),token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),target_label TEXT NOT NULL,target_hint TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN('prepared','sending','accepted','rejected','unknown','not_attempted')),reason TEXT NOT NULL CHECK(reason IN('awaiting_confirmation','dispatch_started','provider_accepted','provider_rejected','outcome_unknown','preflight_rejected','process_interrupted')),
 created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,started_at INTEGER NOT NULL DEFAULT 0,finished_at INTEGER NOT NULL DEFAULT 0,audit_id INTEGER NOT NULL,dispatch_audit_id INTEGER NOT NULL DEFAULT 0,provider TEXT NOT NULL DEFAULT 'wecom' CHECK(provider IN('wecom','feishu','dingtalk','telegram','smtp','aliyun_sms','tencent_sms')),smtp_recipient_hint TEXT NOT NULL DEFAULT '',sms_recipient_hint TEXT NOT NULL DEFAULT '',sms_sign_name TEXT NOT NULL DEFAULT '',sms_template_code TEXT NOT NULL DEFAULT '',sms_params_json TEXT NOT NULL DEFAULT '',sms_sdk_app_id TEXT NOT NULL DEFAULT '',sms_region TEXT NOT NULL DEFAULT '');
INSERT INTO notification_test_deliveries_next(sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider,smtp_recipient_hint,sms_recipient_hint,sms_sign_name,sms_template_code,sms_params_json) SELECT sequence,id,actor_id,channel_id,channel_revision,policy_hash,session_hash,token_hash,target_label,target_hint,status,reason,created_at,expires_at,started_at,finished_at,audit_id,dispatch_audit_id,provider,smtp_recipient_hint,sms_recipient_hint,sms_sign_name,sms_template_code,sms_params_json FROM notification_test_deliveries;
DROP TABLE notification_test_deliveries;
ALTER TABLE notification_test_deliveries_next RENAME TO notification_test_deliveries;
UPDATE sqlite_sequence SET seq=max(seq,(SELECT value FROM notification_test_sequence_backup)) WHERE name='notification_test_deliveries';
INSERT INTO sqlite_sequence(name,seq) SELECT 'notification_test_deliveries',value FROM notification_test_sequence_backup WHERE NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='notification_test_deliveries');
DROP TABLE notification_test_sequence_backup;
CREATE INDEX notification_test_actor ON notification_test_deliveries(actor_id,created_at);
CREATE TRIGGER notification_test_capacity BEFORE INSERT ON notification_test_deliveries WHEN (SELECT count(*) FROM notification_test_deliveries)>=1000 BEGIN SELECT RAISE(ABORT,'notification test capacity reached');END;`

func NormalizeNotificationTestTencentSMSParams(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > 16384 || !utf8.ValidString(raw) {
		return "", ErrNotificationInvalid
	}
	d := json.NewDecoder(bytes.NewBufferString(raw))
	start, e := d.Token()
	if e != nil || start != json.Delim('[') {
		return "", ErrNotificationInvalid
	}
	values := []string{}
	for d.More() {
		v, e := d.Token()
		text, ok := v.(string)
		if e != nil || !ok || (text != "OpsHub" && text != "test" && text != "测试") {
			return "", ErrNotificationInvalid
		}
		values = append(values, text)
		if len(values) > 10 {
			return "", ErrNotificationInvalid
		}
	}
	end, e := d.Token()
	if e != nil || end != json.Delim(']') || d.Decode(new(any)) != io.EOF {
		return "", ErrNotificationInvalid
	}
	b, e := json.Marshal(values)
	if e != nil {
		return "", ErrNotificationInvalid
	}
	return string(b), nil
}
