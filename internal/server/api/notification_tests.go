package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"opshub/internal/server/notifications"
	"opshub/internal/server/store"
)

const notificationTestText = store.NotificationTestText
const notificationTestPageSize = 50

var notificationTestID = regexp.MustCompile(`^[0-9a-f]{32}$`)
var notificationTestToken = regexp.MustCompile(`^[0-9a-f]{64}$`)

type notificationTestState struct {
	once          sync.Once
	halted        atomic.Bool
	sender        func(json.RawMessage) (notifications.Sender, error)
	receiptBusy   atomic.Bool
	tencentLookup tencentLookupFactory
	aliyunLookup  aliyunLookupFactory
}

func (a *API) initNotificationTests() {
	if !a.cfg.NotificationTests.Enabled {
		return
	}
	a.notificationTest.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if a.store.RecoverNotificationTests(ctx) != nil {
			a.notificationTest.halted.Store(true)
		}
	})
}

type notificationTestCapability struct {
	Enabled           bool   `json:"enabled"`
	Authorized        bool   `json:"authorized"`
	Available         bool   `json:"available"`
	Halted            bool   `json:"halted"`
	Provider          string `json:"provider"`
	ChannelID         string `json:"channel_id"`
	ChannelRevision   int64  `json:"channel_revision"`
	TargetLabel       string `json:"target_label"`
	TargetHint        string `json:"target_hint"`
	FixedText         string `json:"fixed_text"`
	FixedSubject      string `json:"fixed_subject"`
	SMTPRecipientHint string `json:"smtp_recipient_hint"`
	SMSRecipientHint  string `json:"sms_recipient_hint"`
	SMSSignName       string `json:"sms_sign_name"`
	SMSTemplateCode   string `json:"sms_template_code"`
	SMSSDKAppID       string `json:"sms_sdk_app_id"`
	SMSRegion         string `json:"sms_region"`
	SMSParamsJSON     string `json:"sms_params_json"`
	SMSReceiptLookup  bool   `json:"sms_receipt_lookup,omitempty"`
}

func notificationTestOrigin(publicURL string) string {
	u, err := url.Parse(publicURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(u.Host, " \\%") {
		return ""
	}
	host := strings.ToLower(u.Host)
	if u.Port() == "443" {
		host = strings.TrimSuffix(host, ":443")
	}
	return "https://" + host
}

func (a *API) notificationTestCapability(w http.ResponseWriter, r *http.Request) {
	if !a.notificationRead(w, r) {
		return
	}
	p := a.cfg.NotificationTests
	c := notificationTestCapability{Enabled: p.Enabled, Provider: store.NotificationTestProvider(p), FixedText: notificationTestText}
	if notificationTestIsSMS(c.Provider) {
		c.FixedText = ""
	}
	if c.Provider == "smtp" {
		c.FixedSubject = store.NotificationTestSubject
	}
	if p.UserID > 0 && userFrom(r.Context()).ID == p.UserID && store.ValidateNotificationTestPolicy(p) == nil {
		c.Authorized = true
		c.SMSReceiptLookup = notificationSMSReceiptEnabled(p) && a.box != nil && notificationTestOrigin(a.cfg.PublicURL) != ""
		c.ChannelID, c.ChannelRevision, c.TargetLabel, c.TargetHint = p.ChannelID, p.ChannelRevision, p.TargetLabel, p.TargetHint
		c.Halted = a.notificationTest.halted.Load()
		if p.Enabled && !c.Halted {
			blocked, e := a.store.NotificationTestsBlocked(r.Context())
			if e != nil || blocked {
				c.Halted = true
			}

		}
		if p.Enabled && !c.Halted && a.box != nil && notificationTestOrigin(a.cfg.PublicURL) != "" && a.notificationTestSender(r.Context(), &p, false) != nil {
			c.Available = !c.Halted
			c.SMTPRecipientHint = p.SMTPRecipientHint
			c.SMSRecipientHint, c.SMSSignName, c.SMSTemplateCode, c.SMSParamsJSON = p.SMSRecipientHint, p.SMSApprovedSignName, p.SMSApprovedTemplateCode, p.SMSApprovedParamsJSON
			c.SMSSDKAppID, c.SMSRegion = p.SMSApprovedSDKAppID, p.SMSApprovedRegion
		}
	}
	writeJSON(w, 200, map[string]any{"capability": c})
}

func notificationTestChannelMatches(ch *store.NotificationChannel, p store.NotificationTestPolicy) bool {
	return ch != nil && ch.ID == p.ChannelID && ch.Revision == p.ChannelRevision && ch.Provider == store.NotificationTestProvider(p) && ch.SchemaVersion == 1 && !ch.Enabled && ch.EncryptedConfig != ""
}

func (a *API) notificationTestReadActor(w http.ResponseWriter, r *http.Request) (int64, string, bool) {
	w.Header().Set("Cache-Control", "no-store")
	p := a.cfg.NotificationTests
	u := userFrom(r.Context())
	cookie, e := r.Cookie(sessionCookie)
	if u == nil || e != nil || p.UserID <= 0 || p.UserID != u.ID || store.ValidateNotificationTestPolicy(p) != nil {
		writeErr(w, 403, "此账户未获通知测试授权")
		return 0, "", false
	}
	return u.ID, cookie.Value, true
}

func (a *API) notificationTestWriteActor(w http.ResponseWriter, r *http.Request) (int64, string, bool) {
	actor, session, ok := a.notificationTestReadActor(w, r)
	if !ok {
		return 0, "", false
	}
	origin := notificationTestOrigin(a.cfg.PublicURL)
	got := r.Header.Values("Origin")
	if origin == "" || len(got) != 1 || got[0] != origin {
		writeErr(w, 403, "通知测试需要明确的同源 HTTPS 请求")
		return 0, "", false
	}
	if !a.cfg.NotificationTests.Enabled || a.notificationTest.halted.Load() || a.box == nil || auditEntryID(r.Context()) <= 0 {
		writeErr(w, 503, "通知测试未启用或暂不可用")
		return 0, "", false
	}
	return actor, session, true
}

// Decode only the declared fields, rejecting duplicate keys, null, case aliases and trailing JSON.
func notificationTestBody(w http.ResponseWriter, r *http.Request, keys ...string) (map[string]json.RawMessage, bool) {
	mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	bad := func() (map[string]json.RawMessage, bool) {
		writeErr(w, 400, "无效的通知测试请求")
		return nil, false
	}
	if e != nil || mt != "application/json" || r.URL.RawQuery != "" {
		return bad()
	}
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	if e != nil {
		return bad()
	}
	d := json.NewDecoder(bytes.NewReader(b))
	first, e := d.Token()
	if e != nil || first != json.Delim('{') {
		return bad()
	}
	fields := make(map[string]json.RawMessage, len(keys))
	allowed := make(map[string]bool, len(keys))
	for _, key := range keys {
		allowed[key] = true
	}
	for d.More() {
		k, e := d.Token()
		key, ok := k.(string)
		if e != nil || !ok || !allowed[key] || fields[key] != nil {
			return bad()
		}
		var raw json.RawMessage
		if d.Decode(&raw) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return bad()
		}
		fields[key] = raw
	}
	last, e := d.Token()
	if e != nil || last != json.Delim('}') || len(fields) != len(keys) || d.Decode(new(any)) != io.EOF {
		return bad()
	}
	return fields, true
}

func (a *API) previewNotificationTest(w http.ResponseWriter, r *http.Request) {
	actor, session, ok := a.notificationTestWriteActor(w, r)
	if !ok {
		return
	}
	q, ok := notificationTestBody(w, r, "channel_id", "expected_revision", "ack")
	if !ok {
		return
	}
	var id, ack string
	var revision int64
	p := a.cfg.NotificationTests
	if json.Unmarshal(q["channel_id"], &id) != nil || json.Unmarshal(q["expected_revision"], &revision) != nil || json.Unmarshal(q["ack"], &ack) != nil || ack != "preview-"+store.NotificationTestProvider(p)+"-test-v1" || id != p.ChannelID || revision != p.ChannelRevision {
		writeErr(w, 400, "请确认已授权的通知测试渠道版本")
		return
	}
	blocked, e := a.store.NotificationTestsBlocked(r.Context())
	if e != nil || blocked {
		writeErr(w, 503, "通知测试暂停，不能建立新确认")
		return
	}
	if a.notificationTestSender(r.Context(), &p, false) == nil {
		writeErr(w, 503, "通知测试配置暂不可用")
		return
	}
	row, token, e := a.store.PrepareNotificationTest(r.Context(), p, actor, session, auditEntryID(r.Context()))
	if e != nil {
		notificationTestError(w, e)
		return
	}
	writeJSON(w, 200, map[string]any{"record": row, "confirmation_token": token, "expires_at": row.ExpiresAt})
}

func (a *API) executeNotificationTest(w http.ResponseWriter, r *http.Request) {
	actor, session, ok := a.notificationTestWriteActor(w, r)
	if !ok {
		return
	}
	q, ok := notificationTestBody(w, r, "confirmation_token", "ack")
	if !ok {
		return
	}
	var token, ack string
	id := r.PathValue("id")
	p := a.cfg.NotificationTests
	provider := store.NotificationTestProvider(p)
	if json.Unmarshal(q["confirmation_token"], &token) != nil || json.Unmarshal(q["ack"], &ack) != nil || ack != "send-"+provider+"-test-v1" || !notificationTestToken.MatchString(token) || !notificationTestID.MatchString(id) {
		writeErr(w, 400, "无效的通知测试确认")
		return
	}
	if (provider == "smtp" || notificationTestIsSMS(provider)) && a.notificationTestSender(r.Context(), &p, false) == nil {
		writeErr(w, 503, "通知测试配置暂不可用")
		return
	}
	row, claimed, e := a.store.ClaimNotificationTest(r.Context(), p, actor, session, id, token, auditEntryID(r.Context()))
	if e != nil {
		notificationTestError(w, e)
		return
	}
	if !claimed {
		writeJSON(w, 200, map[string]any{"record": row})
		return
	}
	// Only the unique durable claim enters this branch. There is no retry or queue.
	// A panic after the durable claim cannot prove that no request left.
	// Leave the sending row blocked for startup recovery and preserve panic semantics.
	defer func() {
		if failure := recover(); failure != nil {
			a.notificationTest.halted.Store(true)
			panic(failure)
		}
	}()
	state := notifications.NotAttempted
	var sealedIdentity string
	var acknowledgedAt int64
	if sender := a.notificationTestSender(r.Context(), &p, true); sender != nil && !a.notificationTest.halted.Load() {
		u, accessErr := a.store.UserBySession(r.Context(), session)
		ch, channelErr := a.store.GetNotificationChannel(r.Context(), p.ChannelID)
		if accessErr == nil && u.ID == actor && channelErr == nil && notificationTestChannelMatches(ch, p) && r.Context().Err() == nil {
			fields := map[string]string{"text": notificationTestText}
			if provider == "smtp" {
				fields["subject"] = store.NotificationTestSubject
			}
			var payload []byte
			if !notificationTestIsSMS(provider) {
				payload, _ = json.Marshal(fields)
			}
			message := notifications.Message{Provider: provider, Payload: payload}
			var result notifications.Result
			if p.RecordTencentReceiptIdentity {
				var evidence *notifications.TencentAcceptedIdentity
				result, evidence = notifications.OneTencentAttemptWithIdentity(r.Context(), sender, message, 10*time.Second)
				if result.State == notifications.Accepted {
					sealedIdentity = a.sealTencentAcceptedIdentity(row, evidence)
					if sealedIdentity == "" {
						// A submission may have occurred. Never degrade to
						// not-attempted or fall back to another send.
						result.State = notifications.Unknown
					} else {
						acknowledgedAt = evidence.AcknowledgedAt
					}
				}
			} else if p.RecordAliyunReceiptIdentity {
				var evidence *notifications.AliyunAcceptedIdentity
				result, evidence = notifications.OneAliyunAttemptWithIdentity(r.Context(), sender, message, 10*time.Second)
				if result.State == notifications.Accepted {
					sealedIdentity = a.sealAliyunAcceptedIdentity(row, evidence)
					if sealedIdentity == "" {
						result.State = notifications.Unknown
					} else {
						acknowledgedAt = evidence.AcknowledgedAt
					}
				}
			} else {
				result, _ = notifications.OneAttempt(r.Context(), sender, message, 10*time.Second)
			}
			switch result.State {
			case notifications.Accepted, notifications.Rejected, notifications.NotAttempted:
				state = result.State
			default:
				state = notifications.Unknown
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	var finishErr error
	if sealedIdentity != "" {
		finishErr = a.store.FinishSMSNotificationTestIdentity(ctx, row, p, sealedIdentity, acknowledgedAt)
	} else {
		finishErr = a.store.FinishNotificationTest(ctx, id, state)
	}
	if finishErr != nil {
		a.notificationTest.halted.Store(true)
		writeErr(w, 503, "通知测试结果未能确认；请只读查看记录，不要重发")
		return
	}
	row, e = a.store.GetNotificationTest(ctx, p, actor, session, id)
	if e != nil {
		notificationTestError(w, e)
		return
	}
	writeJSON(w, 200, map[string]any{"record": row})
}

func (a *API) notificationTestSender(ctx context.Context, p *store.NotificationTestPolicy, dispatch bool) notifications.Sender {
	ch, e := a.store.GetNotificationChannel(ctx, p.ChannelID)
	if e != nil || !notificationTestChannelMatches(ch, *p) {
		return nil
	}
	plain, e := a.box.DecryptBound(notificationBinding(ch), ch.EncryptedConfig)
	if e != nil {
		return nil
	}
	defer clear(plain)
	var factory func(json.RawMessage) (notifications.Sender, error)
	hint := ""
	switch store.NotificationTestProvider(*p) {
	case "wecom":
		factory = notifications.NewWeComBot
	case "feishu":
		factory = notifications.NewFeishuBot
	case "dingtalk":
		factory = notifications.NewDingTalkBot
	case "telegram":
		factory = notifications.NewTelegramBot
	case "aliyun_sms":
		factory = notifications.NewAliyunSMS
	case "tencent_sms":
		factory = notifications.NewTencentSMS
	case "smtp":
		var cfg struct {
			To []string `json:"to"`
		}
		if json.Unmarshal(plain, &cfg) != nil || len(cfg.To) != 1 {
			return nil
		}
		local, domain, ok := strings.Cut(cfg.To[0], "@")
		if !ok || local == "" || domain == "" {
			return nil
		}
		hint = string(notificationTestMaskInitial(local[0])) + "***@" + string(notificationTestMaskInitial(strings.ToLower(domain)[0])) + "***"
		factory = func(raw json.RawMessage) (notifications.Sender, error) {
			return notifications.NewSMTP(raw, notifications.SMTPPolicy{AllowedHosts: []string{p.SMTPAllowedHost}})
		}
	default:
		return nil
	}
	sender, e := factory(plain)
	if e == nil && notificationTestIsSMS(store.NotificationTestProvider(*p)) && !notificationTestSMSEvidence(p, plain) {
		return nil
	}
	if e == nil {
		if p.SMTPRecipientHint != "" && p.SMTPRecipientHint != hint {
			return nil
		}
		p.SMTPRecipientHint = hint
	}
	if e == nil && dispatch && a.notificationTest.sender != nil {
		sender, e = a.notificationTest.sender(plain)
	}
	if e != nil {
		return nil
	}
	return sender
}

// Only a validated, deployment-approved template and a single recipient can be dispatched.
func notificationTestIsSMS(provider string) bool {
	return provider == "aliyun_sms" || provider == "tencent_sms"
}

func notificationTestSMSEvidence(p *store.NotificationTestPolicy, plain []byte) bool {
	var cfg struct {
		Sign            string          `json:"sign_name"`
		Template        string          `json:"template_code"`
		TencentTemplate string          `json:"template_id"`
		SDKAppID        string          `json:"sdk_app_id"`
		Region          string          `json:"region"`
		Params          json.RawMessage `json:"template_params"`
		Phones          []string        `json:"phone_numbers"`
	}
	if json.Unmarshal(plain, &cfg) != nil || cfg.Sign != p.SMSApprovedSignName || len(cfg.Phones) != 1 || len(cfg.Phones[0]) != 11 {
		return false
	}
	normalize := store.NormalizeNotificationTestSMSParams
	if store.NotificationTestProvider(*p) == "tencent_sms" {
		if cfg.TencentTemplate != p.SMSApprovedTemplateCode || cfg.SDKAppID != p.SMSApprovedSDKAppID || cfg.Region != p.SMSApprovedRegion {
			return false
		}
		normalize = store.NormalizeNotificationTestTencentSMSParams
	} else if cfg.Template != p.SMSApprovedTemplateCode {
		return false
	}
	actual, e := normalize(string(cfg.Params))
	approved, policyErr := normalize(p.SMSApprovedParamsJSON)
	if e != nil || policyErr != nil || actual != approved {
		return false
	}
	phone := cfg.Phones[0]
	hint := phone[:3] + "****" + phone[7:]
	if p.SMSRecipientHint != "" && p.SMSRecipientHint != hint {
		return false
	}
	p.SMSRecipientHint, p.SMSApprovedParamsJSON = hint, approved
	return true
}

func notificationTestMaskInitial(c byte) byte {
	if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
		return c
	}
	return '*'
}

func (a *API) getNotificationTest(w http.ResponseWriter, r *http.Request) {
	actor, session, ok := a.notificationTestReadActor(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if r.URL.RawQuery != "" || !notificationTestID.MatchString(id) {
		writeErr(w, 400, "无效的通知测试记录请求")
		return
	}
	row, e := a.store.GetNotificationTest(r.Context(), a.cfg.NotificationTests, actor, session, id)
	if e != nil {
		notificationTestError(w, e)
		return
	}
	writeJSON(w, 200, map[string]any{"record": projectNotificationTestRead(row)})
}

func (a *API) listNotificationTests(w http.ResponseWriter, r *http.Request) {
	actor, session, ok := a.notificationTestReadActor(w, r)
	if !ok {
		return
	}
	q, e := url.ParseQuery(r.URL.RawQuery)
	var before int64
	if e == nil && r.URL.RawQuery != "" {
		if len(q) != 1 || len(q["before"]) != 1 {
			e = errors.New("invalid cursor")
		} else {
			before, e = strconv.ParseInt(q.Get("before"), 10, 64)
			if before <= 0 {
				e = errors.New("invalid cursor")
			}
		}
	}
	if e != nil {
		writeErr(w, 400, "无效的通知测试分页")
		return
	}
	rows, e := a.store.ListNotificationTests(r.Context(), a.cfg.NotificationTests, actor, session, before, notificationTestPageSize+1)
	if e != nil {
		notificationTestError(w, e)
		return
	}
	out := map[string]any{}
	if len(rows) > notificationTestPageSize {
		out["next_before"] = rows[notificationTestPageSize-1].Sequence
		rows = rows[:notificationTestPageSize]
	}
	records := make([]notificationTestReadRecord, 0, len(rows))
	for i := range rows {
		records = append(records, projectNotificationTestRead(&rows[i]))
	}
	out["records"] = records
	writeJSON(w, 200, out)
}

func notificationTestError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, store.ErrNotFound):
		writeErr(w, 404, "通知测试记录不存在")
	case errors.Is(e, store.ErrNotificationForbidden):
		writeErr(w, 403, "会话或通知测试授权已失效")
	case errors.Is(e, store.ErrNotificationConflict):
		writeErr(w, 409, "通知测试确认已变化或处于限制中")
	default:
		writeErr(w, 503, "通知测试暂不可用")
	}
}
