package api

import (
	"context"
	"encoding/json"
	"regexp"
	"time"

	"opshub/internal/server/notifications"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

var aliyunBizID = regexp.MustCompile(`^([A-Za-z0-9_-]{1,128}|[0-9]+\^[0-9]+)$`)
var aliyunOutID = regexp.MustCompile(`^[0-9a-f]{32}$`)

type sealedAliyunIdentityV1 struct {
	Version          int    `json:"version"`
	BizID            string `json:"biz_id"`
	OutID            string `json:"out_id"`
	RecipientSHA256  string `json:"recipient_sha256"`
	RequestStartedAt int64  `json:"request_started_at"`
	AcknowledgedAt   int64  `json:"acknowledged_at"`
}

func aliyunIdentityBinding(r *store.NotificationTestDelivery) secret.Binding {
	return secret.Binding{Purpose: "opshub.notification.aliyun-acceptance.v1", ServerID: r.ID + "-" + r.ChannelID, Revision: r.ChannelRevision}
}
func validAliyunIdentity(r *store.NotificationTestDelivery, v sealedAliyunIdentityV1, end int64) bool {
	return v.Version == 1 && len(v.BizID) <= 128 && aliyunBizID.MatchString(v.BizID) && aliyunOutID.MatchString(v.OutID) &&
		tencentIdentitySha.MatchString(v.RecipientSHA256) && r.StartedAt > 0 && v.RequestStartedAt >= r.StartedAt &&
		v.RequestStartedAt-r.StartedAt <= 30 && v.AcknowledgedAt >= v.RequestStartedAt && v.AcknowledgedAt-v.RequestStartedAt <= 10 && v.AcknowledgedAt <= end
}
func (a *API) sealAliyunAcceptedIdentity(r *store.NotificationTestDelivery, v *notifications.AliyunAcceptedIdentity) string {
	if a.box == nil || r == nil || r.Status != "sending" || r.Provider != "aliyun_sms" || !notificationTestID.MatchString(r.ID) || v == nil {
		return ""
	}
	payload := sealedAliyunIdentityV1{1, v.BizID, v.OutID, v.RecipientSHA256, v.RequestStartedAt, v.AcknowledgedAt}
	if !validAliyunIdentity(r, payload, time.Now().Unix()) {
		return ""
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	defer clear(raw)
	wire, err := a.box.EncryptBound(aliyunIdentityBinding(r), raw)
	if err != nil {
		return ""
	}
	return wire
}

type aliyunLookupFactory func(json.RawMessage) (notifications.AliyunSMSReceiptLookup, error)

// The internal method has no HTTP route, scheduler or enabled launch option.
func (a *API) lookupNotificationAliyun(ctx context.Context, actor int64, session, id string) notifications.SMSDeliveryEvidence {
	return a.lookupNotificationAliyunWith(ctx, actor, session, id, notifications.NewAliyunSMSReceiptLookup)
}

func (a *API) lookupNotificationAliyunWith(ctx context.Context, actor int64, session, id string, factory aliyunLookupFactory) notifications.SMSDeliveryEvidence {
	p := a.cfg.NotificationTests
	unknown := notifications.SMSDeliveryUnknown
	if !p.RecordAliyunReceiptIdentity || a.box == nil || factory == nil || !notificationTestID.MatchString(id) {
		return unknown
	}
	row, ch, sealed, err := a.store.ReadSMSNotificationTestIdentity(ctx, p, actor, session, id)
	if err != nil || !notificationTestChannelMatches(ch, p) {
		return unknown
	}
	raw, err := a.box.DecryptBound(aliyunIdentityBinding(row), sealed)
	if err != nil {
		return unknown
	}
	defer clear(raw)
	var w sealedAliyunIdentityV1
	now := time.Now().Unix()
	if json.Unmarshal(raw, &w) != nil || !validAliyunIdentity(row, w, row.FinishedAt) || w.AcknowledgedAt > now || now-w.RequestStartedAt >= 30*24*3600 {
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
		currentRow, currentChannel, currentSealed, err := a.store.ReadSMSNotificationTestIdentity(ctx, p, actor, session, id)
		return err == nil && *currentRow == *row && *currentChannel == *ch && currentSealed == sealed
	}
	if !current() {
		return unknown
	}
	got := reader.Lookup(ctx, notifications.AliyunAcceptedIdentity{BizID: w.BizID, OutID: w.OutID, RecipientSHA256: w.RecipientSHA256, RequestStartedAt: w.RequestStartedAt, AcknowledgedAt: w.AcknowledgedAt})
	if !current() {
		return unknown
	}
	switch got {
	case notifications.SMSDeliveryPending, notifications.SMSDeliverySuccess, notifications.SMSDeliveryFailure:
		return got
	default:
		return unknown
	}
}
