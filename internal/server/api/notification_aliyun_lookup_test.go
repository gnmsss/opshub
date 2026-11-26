package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"opshub/internal/server/notifications"
)

type aliyunLookupStub func(notifications.AliyunAcceptedIdentity) notifications.SMSDeliveryEvidence

func (f aliyunLookupStub) Lookup(_ context.Context, v notifications.AliyunAcceptedIdentity) notifications.SMSDeliveryEvidence {
	return f(v)
}

func TestAliyunLookupAuthorizedSealedOriginalOnly(t *testing.T) {
	ctx := t.Context()
	a, session := notificationTestProviderFixture(t, filepath.Join(t.TempDir(), "mock-aliyun.db"), "aliyun_sms", notificationAliyunFixture)
	p := a.cfg.NotificationTests
	p.SMSApprovedSignName, p.SMSApprovedTemplateCode, p.SMSApprovedParamsJSON = "部署测试", "SMS_demo", `{"app":"OpsHub"}`
	p.RecordAliyunReceiptIdentity = true
	a.cfg.NotificationTests = p
	if !notificationTestSMSEvidence(&p, []byte(notificationAliyunFixture)) {
		t.Fatal("fixture config")
	}
	u, err := a.store.UserBySession(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	pa, err := a.store.StartAuditEntry(ctx, u, "POST /api/notification-tests/preview", "")
	if err != nil {
		t.Fatal(err)
	}
	r, token, err := a.store.PrepareNotificationTest(ctx, p, u.ID, session, pa)
	if err != nil {
		t.Fatal(err)
	}
	da, err := a.store.StartAuditEntry(ctx, u, "POST /api/notification-tests/{id}/execute", r.ID)
	if err != nil {
		t.Fatal(err)
	}
	claim, won, err := a.store.ClaimNotificationTest(ctx, p, u.ID, session, r.ID, token, da)
	if err != nil || !won {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("opshub:aliyun-domestic-recipient:v1\x00+8613800138000"))
	original := notifications.AliyunAcceptedIdentity{BizID: "123456^0", OutID: strings.Repeat("d", 32), RecipientSHA256: hex.EncodeToString(digest[:]), RequestStartedAt: claim.StartedAt, AcknowledgedAt: claim.StartedAt}
	wire := a.sealAliyunAcceptedIdentity(claim, &original)
	if wire == "" || strings.Contains(wire, original.BizID) || strings.Contains(wire, original.RecipientSHA256) || strings.Contains(wire, original.OutID) {
		t.Fatal("not sealed")
	}
	if _, err := a.box.DecryptBound(tencentIdentityBinding(claim), wire); err == nil {
		t.Fatal("wrong provider purpose accepted")
	}
	if err := a.store.FinishNotificationTest(ctx, claim.ID, "accepted"); err == nil {
		t.Fatal("opt-in accepted lacked witness")
	}
	if err := a.store.FinishSMSNotificationTestIdentity(ctx, claim, p, wire, original.AcknowledgedAt); err != nil {
		t.Fatal(err)
	}
	calls := 0
	revoke := false
	factory := func(raw json.RawMessage) (notifications.AliyunSMSReceiptLookup, error) {
		if string(raw) != notificationAliyunFixture {
			t.Fatal("configuration not exact")
		}
		return aliyunLookupStub(func(v notifications.AliyunAcceptedIdentity) notifications.SMSDeliveryEvidence {
			calls++
			if v != original {
				t.Fatal("provider lookup did not receive original same scope")
			}
			if revoke {
				if err := a.store.DeleteSession(ctx, session); err != nil {
					t.Fatal(err)
				}
			}
			return notifications.SMSDeliverySuccess
		}), nil
	}
	if got := a.lookupNotificationAliyunWith(ctx, u.ID, session, claim.ID, factory); got != notifications.SMSDeliverySuccess || calls != 1 {
		t.Fatal("exact lookup rejected")
	}
	a.cfg.NotificationTests.RecordAliyunReceiptIdentity = false
	if got := a.lookupNotificationAliyunWith(ctx, u.ID, session, claim.ID, factory); got != notifications.SMSDeliveryUnknown || calls != 1 {
		t.Fatal("default-off performed lookup")
	}
	a.cfg.NotificationTests.RecordAliyunReceiptIdentity = true
	if got := a.lookupNotificationAliyunWith(ctx, u.ID, session, strings.Repeat("2", 32), factory); got != notifications.SMSDeliveryUnknown || calls != 1 {
		t.Fatal("unrelated attempt performed lookup")
	}
	revoke = true
	if got := a.lookupNotificationAliyunWith(ctx, u.ID, session, claim.ID, factory); got != notifications.SMSDeliveryUnknown || calls != 2 {
		t.Fatal("revoked response leaked")
	}
}
