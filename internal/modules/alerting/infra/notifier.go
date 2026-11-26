package infra

import (
	"context"
	"fmt"
	"strings"

	"opshub/internal/modules/alerting/domain"
	"opshub/internal/server/notifications"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

// ChannelNotifier dispatches alert notifications through saved encrypted channels
// using the 7-channel notifications.DirectSender.
type ChannelNotifier struct {
	st     *store.Store
	box    *secret.Box
	sender *notifications.DirectSender
}

var _ domain.Notifier = (*ChannelNotifier)(nil)

// NewChannelNotifier builds a ChannelNotifier backed by store, secret box, and sender.
func NewChannelNotifier(st *store.Store, box *secret.Box, sender *notifications.DirectSender) *ChannelNotifier {
	if sender == nil {
		sender = notifications.NewDirectSender()
	}
	return &ChannelNotifier{
		st:     st,
		box:    box,
		sender: sender,
	}
}

func channelBinding(c *store.NotificationChannel) secret.Binding {
	return secret.Binding{
		Purpose:  "opshub.notification." + c.Provider + ".v1",
		ServerID: c.ID,
		Revision: c.Revision,
	}
}

func (n *ChannelNotifier) Dispatch(ctx context.Context, channelIDs []string, note domain.AlertNotification) domain.DeliveryResult {
	if len(channelIDs) == 0 {
		return domain.DeliveryResult{Status: domain.DeliveryNoChannel}
	}
	if n.st == nil || n.box == nil || n.sender == nil {
		return domain.DeliveryResult{
			Status: domain.DeliveryFailed,
			Error:  "notification channel encryption or dispatcher unavailable",
		}
	}

	sentCount := 0
	var errs []string
	for _, cid := range channelIDs {
		cid = strings.TrimSpace(cid)
		if cid == "" {
			continue
		}
		ch, err := n.st.GetNotificationChannel(ctx, cid)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: channel not found", cid))
			continue
		}
		ruleOrg := note.Rule.OrgID
		if ruleOrg == "" {
			ruleOrg = domain.DefaultOrgID
		}
		chOrg := ch.OrgID
		if chOrg == "" {
			chOrg = domain.DefaultOrgID
		}
		if chOrg != ruleOrg {
			errs = append(errs, fmt.Sprintf("%s: channel belongs to another organization", cid))
			continue
		}
		plain, err := n.box.DecryptBound(channelBinding(ch), ch.EncryptedConfig)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: decrypt failed", ch.Name))
			continue
		}
		sendErr := n.sender.Send(ctx, ch.Provider, plain, notifications.DirectMessage{
			Subject: note.Subject,
			Text:    note.Text,
		})
		clear(plain)
		if sendErr != nil {
			errs = append(errs, fmt.Sprintf("%s (%s): %s", ch.Name, ch.Provider, sendErr.Error()))
			continue
		}
		sentCount++
	}

	if sentCount == 0 && len(errs) == 0 {
		return domain.DeliveryResult{Status: domain.DeliveryNoChannel}
	}
	if len(errs) > 0 && sentCount == 0 {
		return domain.DeliveryResult{
			Status: domain.DeliveryFailed,
			Error:  truncateErr(strings.Join(errs, "; ")),
		}
	}
	if len(errs) > 0 {
		// At least one channel succeeded; record partial error summary while marking sent.
		return domain.DeliveryResult{
			Status: domain.DeliverySent,
			Error:  truncateErr("partial failure: " + strings.Join(errs, "; ")),
		}
	}
	return domain.DeliveryResult{Status: domain.DeliverySent}
}

func truncateErr(s string) string {
	if len(s) > 512 {
		return s[:512]
	}
	return s
}
