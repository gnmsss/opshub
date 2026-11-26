package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/notifications"
	"opshub/internal/server/store"
)

type tencentLookupStub func(context.Context, notifications.TencentAcceptedIdentity) notifications.TencentDeliveryEvidence

func (f tencentLookupStub) Lookup(ctx context.Context, v notifications.TencentAcceptedIdentity) notifications.TencentDeliveryEvidence {
	return f(ctx, v)
}

func TestTencentLookupUsesExactReceiptAndRechecksAuthorization(t *testing.T) {
	for _, scenario := range []string{"allowed", "no witness", "default off", "other session", "revision ABA before", "revision ABA during", "session revoked during"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			a, session := notificationTestProviderFixture(t, filepath.Join(t.TempDir(), "mock-tencent-lookup.db"), "tencent_sms", notificationTencentFixture)
			p := a.cfg.NotificationTests
			p.SMSApprovedSignName, p.SMSApprovedTemplateCode, p.SMSApprovedParamsJSON = "部署测试", "12345", `["OpsHub","test"]`
			p.SMSApprovedSDKAppID, p.SMSApprovedRegion = "1400001234", "ap-guangzhou"
			p.RecordTencentReceiptIdentity = scenario != "no witness"
			a.cfg.NotificationTests = p
			if !notificationTestSMSEvidence(&p, []byte(notificationTencentFixture)) {
				t.Fatal("invalid fixture config")
			}
			u, err := a.store.UserBySession(ctx, session)
			if err != nil {
				t.Fatal(err)
			}
			audit, err := a.store.StartAuditEntry(ctx, u, "POST /api/notification-tests/preview", "")
			if err != nil {
				t.Fatal(err)
			}
			row, token, err := a.store.PrepareNotificationTest(ctx, p, u.ID, session, audit)
			if err != nil {
				t.Fatal(err)
			}
			audit, err = a.store.StartAuditEntry(ctx, u, "POST /api/notification-tests/{id}/execute", row.ID)
			if err != nil {
				t.Fatal(err)
			}
			claim, won, err := a.store.ClaimNotificationTest(ctx, p, u.ID, session, row.ID, token, audit)
			if err != nil || !won {
				t.Fatal(err)
			}
			sha := sha256.Sum256([]byte("opshub:tencent-recipient:v1\x00+8613800138000"))
			identity := notifications.TencentAcceptedIdentity{App: p.SMSApprovedSDKAppID, Serial: "synthetic:serial", RecipientSHA256: hex.EncodeToString(sha[:]),
				RequestStartedAt: claim.StartedAt, AcknowledgedAt: claim.StartedAt}
			if scenario == "no witness" {
				if err := a.store.FinishNotificationTest(ctx, claim.ID, "accepted"); err != nil {
					t.Fatal(err)
				}
				a.cfg.NotificationTests.RecordTencentReceiptIdentity = true
			} else if err := a.store.FinishTencentNotificationTest(ctx, claim, p, a.sealTencentAcceptedIdentity(claim, &identity), identity.AcknowledgedAt); err != nil {
				t.Fatal(err)
			}
			changeBack := func() {
				t.Helper()
				for rev, raw := range []string{strings.Replace(notificationTencentFixture, "13800138000", "13899998000", 1), notificationTencentFixture} {
					current, err := a.store.GetNotificationChannel(ctx, p.ChannelID)
					if err != nil || current.Revision != int64(rev+1) {
						t.Fatal("unexpected channel revision")
					}
					draft := store.NotificationChannel{ID: current.ID, Name: current.Name, Provider: current.Provider, SchemaVersion: 1, Revision: current.Revision + 1}
					draft.EncryptedConfig, err = a.box.EncryptBound(notificationBinding(&draft), []byte(raw))
					if err != nil {
						t.Fatal(err)
					}
					draft.Revision = 0
					if _, err := a.store.UpdateNotificationChannel(ctx, u.ID, session, current.Revision, draft); err != nil {
						t.Fatal(err)
					}
				}
			}
			activeSession := session
			switch scenario {
			case "default off":
				a.cfg.NotificationTests.RecordTencentReceiptIdentity = false
			case "other session":
				activeSession, err = a.store.CreateSession(ctx, u.ID, time.Hour)
				if err != nil {
					t.Fatal(err)
				}
			case "revision ABA before":
				changeBack()
			}
			calls := 0
			got := a.lookupNotificationTencentWith(ctx, u.ID, activeSession, claim.ID, func(raw json.RawMessage) (notifications.TencentSMSReceiptLookup, error) {
				if string(raw) != notificationTencentFixture {
					t.Fatal("default-off lookup changed stored credentials or recipient")
				}
				return tencentLookupStub(func(_ context.Context, target notifications.TencentAcceptedIdentity) notifications.TencentDeliveryEvidence {
					calls++
					if target != identity {
						t.Fatal("read does not use the immutable original attempt")
					}
					switch scenario {
					case "revision ABA during":
						changeBack()
					case "session revoked during":
						if err := a.store.DeleteSession(ctx, session); err != nil {
							t.Fatal(err)
						}
					}
					return notifications.TencentDeliverySuccess
				}), nil
			})
			want, wantCalls := notifications.TencentDeliveryUnknown, 0
			switch scenario {
			case "allowed":
				want, wantCalls = notifications.TencentDeliverySuccess, 1
			case "revision ABA during", "session revoked during":
				wantCalls = 1
			}
			if got != want || calls != wantCalls {
				t.Fatalf("%s: got %s/%d", scenario, got, calls)
			}
		})
	}
}
