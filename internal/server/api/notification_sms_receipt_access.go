package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"opshub/internal/server/notifications"
	"opshub/internal/server/store"
)

func notificationSMSReceiptEnabled(p store.NotificationTestPolicy) bool {
	return p.Enabled && (p.RecordAliyunReceiptIdentity || p.RecordTencentReceiptIdentity) && store.ValidateNotificationTestPolicy(p) == nil
}

// POST exists for an explicit, audited, same-origin read of one existing
// attempt, not for replay, queuing, or changing delivery state.
func (a *API) querySMSNotificationReceipt(w http.ResponseWriter, r *http.Request) {
	p := a.cfg.NotificationTests
	actor, session, ok := a.notificationTestReadActor(w, r)
	if !ok {
		return
	}
	if !notificationSMSReceiptEnabled(p) || a.box == nil {
		writeErr(w, 404, "此通知测试未启用短信送达查询")
		return
	}
	origin := notificationTestOrigin(a.cfg.PublicURL)
	got := r.Header.Values("Origin")
	if origin == "" || len(got) != 1 || got[0] != origin || auditEntryID(r.Context()) <= 0 {
		writeErr(w, 403, "短信送达查询需要明确的同源 HTTPS 请求")
		return
	}
	if r.URL.ForceQuery {
		writeErr(w, 400, "无效的短信送达查询")
		return
	}
	body, ok := notificationTestBody(w, r, "ack")
	if !ok {
		return
	}
	var ack string
	id := r.PathValue("id")
	if json.Unmarshal(body["ack"], &ack) != nil || ack != "lookup-sms-receipt-v1" || !notificationTestID.MatchString(id) {
		writeErr(w, 400, "无效的短信送达查询")
		return
	}
	reply := func(state string) { writeJSON(w, 200, map[string]string{"state": state}) }
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	row, err := a.store.GetNotificationTest(ctx, p, actor, session, id)
	if err != nil || row.SessionHash != store.HashToken(session) {
		writeErr(w, 404, "此测试记录不支持本次查询")
		return
	}
	ttl := store.NotificationSMSReceiptLifetime(row.Provider)
	if ttl <= 0 || row.Provider != store.NotificationTestProvider(p) || row.ChannelID != p.ChannelID ||
		row.ChannelRevision != p.ChannelRevision || row.Status != "accepted" || row.Reason != "provider_accepted" {
		reply("unsupported")
		return
	}
	if row.StartedAt <= time.Now().Add(-ttl).Unix() {
		reply("expired")
		return
	}
	exact, _, _, err := a.store.ReadSMSNotificationTestIdentity(ctx, p, actor, session, id)
	if err != nil {
		reply("unconfirmed")
		return
	}
	p.SMSRecipientHint = exact.SMSRecipientHint
	if !a.notificationTest.receiptBusy.CompareAndSwap(false, true) {
		reply("limited")
		return
	}
	defer a.notificationTest.receiptBusy.Store(false)
	if err := a.store.ClaimSMSReceiptLookup(ctx, p, actor, session, id, auditEntryID(ctx)); err != nil {
		// A failed/ambiguous reservation never performs the provider read.
		reply("limited")
		return
	}
	state := notifications.SMSDeliveryUnknown
	if row.Provider == "tencent_sms" {
		factory := a.notificationTest.tencentLookup
		if factory == nil {
			factory = notifications.NewTencentSMSReceiptLookup
		}
		state = a.lookupNotificationTencentWith(ctx, actor, session, id, factory)
	} else {
		factory := a.notificationTest.aliyunLookup
		if factory == nil {
			factory = notifications.NewAliyunSMSReceiptLookup
		}
		state = a.lookupNotificationAliyunWith(ctx, actor, session, id, factory)
	}
	reply(string(state))
}
