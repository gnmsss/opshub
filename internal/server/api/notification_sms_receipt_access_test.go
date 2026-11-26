package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/notifications"
	"opshub/internal/server/store"
)

func TestSMSReceiptManualRouteBothProviders(t *testing.T) {
	for _, provider := range []string{"aliyun_sms", "tencent_sms"} {
		for _, purgeDuringLookup := range []bool{false, true} {
			name := provider
			if purgeDuringLookup {
				name += "/purged_during_lookup"
			}
			t.Run(name, func(t *testing.T) {
				ctx := t.Context()
				path := filepath.Join(t.TempDir(), "receipt.sqlite")
				raw := notificationAliyunFixture
				if provider == "tencent_sms" {
					raw = notificationTencentFixture
				}
				a, session := notificationTestProviderFixture(t, path, provider, raw)
				p := a.cfg.NotificationTests
				p.SMSApprovedSignName, p.SMSApprovedTemplateCode, p.SMSApprovedParamsJSON = "部署测试", "SMS_demo", `{"app":"OpsHub"}`
				if provider == "tencent_sms" {
					p.SMSApprovedTemplateCode, p.SMSApprovedParamsJSON = "12345", `["OpsHub","test"]`
					p.SMSApprovedSDKAppID, p.SMSApprovedRegion = "1400001234", "ap-guangzhou"
				}
				a.cfg.NotificationTests = p
				off := a.Handler()
				a.cfg.NotificationTests.RecordAliyunReceiptIdentity = provider == "aliyun_sms"
				a.cfg.NotificationTests.RecordTencentReceiptIdentity = provider == "tencent_sms"
				p = a.cfg.NotificationTests
				if !notificationTestSMSEvidence(&p, []byte(raw)) {
					t.Fatal("invalid synthetic SMS policy")
				}
				user, err := a.store.UserBySession(ctx, session)
				if err != nil {
					t.Fatal(err)
				}
				startAudit := func(st *store.Store, action, target string) int64 {
					t.Helper()
					id, err := st.StartAuditEntry(ctx, user, action, target)
					if err != nil {
						t.Fatal(err)
					}
					return id
				}
				row, token, err := a.store.PrepareNotificationTest(ctx, p, user.ID, session, startAudit(a.store, "POST /api/notification-tests/preview", ""))
				if err != nil {
					t.Fatal(err)
				}
				claim, ok, err := a.store.ClaimNotificationTest(ctx, p, user.ID, session, row.ID, token, startAudit(a.store, "POST /api/notification-tests/{id}/execute", row.ID))
				if err != nil || !ok {
					t.Fatalf("claim: %v", err)
				}
				calls := 0
				result := func() notifications.SMSDeliveryEvidence {
					calls++
					if purgeDuringLookup {
						if err := a.store.PurgeExpiredSMSReceiptIdentities(ctx, time.Now().Add(store.NotificationSMSReceiptLifetime(provider))); err != nil {
							t.Fatal(err)
						}
					}
					return notifications.SMSDeliverySuccess
				}
				var sealed string
				if provider == "tencent_sms" {
					sha := sha256.Sum256([]byte("opshub:tencent-recipient:v1\x00+8613800138000"))
					identity := notifications.TencentAcceptedIdentity{App: p.SMSApprovedSDKAppID, Serial: "synthetic:serial", RecipientSHA256: hex.EncodeToString(sha[:]), RequestStartedAt: claim.StartedAt, AcknowledgedAt: claim.StartedAt}
					sealed = a.sealTencentAcceptedIdentity(claim, &identity)
					a.notificationTest.tencentLookup = func(config json.RawMessage) (notifications.TencentSMSReceiptLookup, error) {
						if string(config) != raw {
							t.Fatal("wrong stored synthetic configuration")
						}
						return tencentLookupStub(func(_ context.Context, got notifications.TencentAcceptedIdentity) notifications.TencentDeliveryEvidence {
							if got != identity {
								t.Fatal("wrong original attempt")
							}
							return result()
						}), nil
					}
				} else {
					sha := sha256.Sum256([]byte("opshub:aliyun-domestic-recipient:v1\x00+8613800138000"))
					identity := notifications.AliyunAcceptedIdentity{BizID: "123456^0", OutID: strings.Repeat("d", 32), RecipientSHA256: hex.EncodeToString(sha[:]), RequestStartedAt: claim.StartedAt, AcknowledgedAt: claim.StartedAt}
					sealed = a.sealAliyunAcceptedIdentity(claim, &identity)
					a.notificationTest.aliyunLookup = func(config json.RawMessage) (notifications.AliyunSMSReceiptLookup, error) {
						if string(config) != raw {
							t.Fatal("wrong stored synthetic configuration")
						}
						return aliyunLookupStub(func(got notifications.AliyunAcceptedIdentity) notifications.SMSDeliveryEvidence {
							if got != identity {
								t.Fatal("wrong original attempt")
							}
							return result()
						}), nil
					}
				}
				if err := a.store.FinishSMSNotificationTestIdentity(ctx, claim, p, sealed, claim.StartedAt); err != nil {
					t.Fatal(err)
				}
				h := a.Handler()
				request := "/api/notification-tests/" + claim.ID + "/receipt"
				const ack = `{"ack":"lookup-sms-receipt-v1"}`
				assert := func(handler http.Handler, uri, body, token, origin string, code int, want string) {
					t.Helper()
					w := notificationTestRequest(handler, "POST", uri, body, token, origin)
					if w.Code != code || (want != "" && strings.TrimSpace(w.Body.String()) != want) {
						t.Fatalf("unexpected receipt response %d: %s", w.Code, w.Body.String())
					}
				}
				assert(off, request, ack, session, notificationTestGoodOrigin, 404, "")
				assert(h, request, ack, session, "https://wrong.example.test", 403, "")
				assert(h, request, ack, session, "", 403, "")
				assert(h, request, `{"ack":"lookup-sms-receipt-v1","phone":"not-authorized"}`, session, notificationTestGoodOrigin, 400, "")
				assert(h, request+"?serial=someone-else", ack, session, notificationTestGoodOrigin, 400, "")
				other, err := a.store.CreateSession(ctx, user.ID, time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				assert(h, request, ack, other, notificationTestGoodOrigin, 404, "")
				if calls != 0 {
					t.Fatal("denied request performed lookup")
				}
				want, next := `{"state":"provider_reported_delivered"}`, `{"state":"limited"}`
				if purgeDuringLookup {
					want, next = `{"state":"unconfirmed"}`, `{"state":"unconfirmed"}`
				}
				assert(h, request, ack, session, notificationTestGoodOrigin, 200, want)
				assert(h, request, ack, session, notificationTestGoodOrigin, 200, next)
				if calls != 1 {
					t.Fatalf("lookup ran %d times", calls)
				}
				history, err := a.store.GetNotificationTest(ctx, p, user.ID, session, row.ID)
				if err != nil || history.Status != "accepted" {
					t.Fatal("lookup modified send acceptance")
				}
				// Open a second SQLite connection to prove durable cooldown or deleted witness.
				otherStore, err := store.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer otherStore.Close()
				if err := otherStore.ClaimSMSReceiptLookup(ctx, p, user.ID, session, row.ID,
					startAudit(otherStore, "POST /api/notification-tests/{id}/receipt", row.ID)); err == nil {
					t.Fatal("second store ignored cooldown or deleted witness")
				}
			})
		}
	}
}
