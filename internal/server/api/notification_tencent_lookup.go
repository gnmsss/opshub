package api

import (
	"context"
	"encoding/json"
	"time"

	"opshub/internal/server/notifications"
	"opshub/internal/server/store"
)

type tencentLookupFactory func(json.RawMessage) (notifications.TencentSMSReceiptLookup, error)

// No HTTP or scheduler calls this capability yet. It enforces local
// original-attempt authority before and after the single provider read.
func (a *API) lookupNotificationTencent(ctx context.Context, actor int64, session, id string) notifications.TencentDeliveryEvidence {
	return a.lookupNotificationTencentWith(ctx, actor, session, id, notifications.NewTencentSMSReceiptLookup)
}

func (a *API) lookupNotificationTencentWith(ctx context.Context, actor int64, session, id string, factory tencentLookupFactory) notifications.TencentDeliveryEvidence {
	p := a.cfg.NotificationTests
	unknown := notifications.TencentDeliveryUnknown
	if !p.RecordTencentReceiptIdentity || a.box == nil || factory == nil || !notificationTestID.MatchString(id) {
		return unknown
	}
	row, ch, sealed, err := a.store.ReadTencentNotificationTestIdentity(ctx, p, actor, session, id)
	if err != nil || !notificationTestChannelMatches(ch, p) {
		return unknown
	}
	raw, err := a.box.DecryptBound(tencentIdentityBinding(row), sealed)
	if err != nil {
		return unknown
	}
	defer clear(raw)
	var w sealedTencentIdentityV1
	now := time.Now().Unix()
	if json.Unmarshal(raw, &w) != nil || w.Version != 1 || w.App != row.SMSSDKAppID || !tencentIdentitySerial.MatchString(w.Serial) ||
		!tencentIdentitySha.MatchString(w.RecipientSHA256) || w.RequestStartedAt < row.StartedAt || w.RequestStartedAt-row.StartedAt > 30 ||
		w.AcknowledgedAt < w.RequestStartedAt || w.AcknowledgedAt-w.RequestStartedAt > 10 || w.AcknowledgedAt > row.FinishedAt || w.AcknowledgedAt > now || now-w.RequestStartedAt >= 72*3600 {
		return unknown
	}
	plain, err := a.box.DecryptBound(notificationBinding(ch), ch.EncryptedConfig)
	if err != nil {
		return unknown
	}
	defer clear(plain)
	p.SMSRecipientHint = row.SMSRecipientHint
	if !notificationTestSMSEvidence(&p, plain) {
		return unknown
	}
	reader, err := factory(plain)
	if err != nil || reader == nil {
		return unknown
	}
	current := func() bool {
		if row.StartedAt <= time.Now().Add(-store.NotificationSMSReceiptLifetime(row.Provider)).Unix() {
			return false
		}
		newRow, newChannel, newSealed, err := a.store.ReadTencentNotificationTestIdentity(ctx, p, actor, session, id)
		return err == nil && *newRow == *row && *newChannel == *ch && newSealed == sealed
	}
	if !current() {
		return unknown
	}
	got := reader.Lookup(ctx, notifications.TencentAcceptedIdentity{App: w.App, Serial: w.Serial, RecipientSHA256: w.RecipientSHA256,
		RequestStartedAt: w.RequestStartedAt, AcknowledgedAt: w.AcknowledgedAt})
	if !current() {
		return unknown
	}
	switch got {
	case notifications.TencentDeliveryPending, notifications.TencentDeliverySuccess, notifications.TencentDeliveryFailure:
		return got
	default:
		return unknown
	}
}
