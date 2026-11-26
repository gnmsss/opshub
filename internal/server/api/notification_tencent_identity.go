package api

import (
	"encoding/json"
	"regexp"
	"time"

	"opshub/internal/server/notifications"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

var tencentIdentitySerial = regexp.MustCompile(`^[A-Za-z0-9_:-]{1,128}$`)
var tencentIdentitySha = regexp.MustCompile(`^[a-f0-9]{64}$`)

type sealedTencentIdentityV1 struct {
	Version          int    `json:"version"`
	App              string `json:"app"`
	Serial           string `json:"serial"`
	RecipientSHA256  string `json:"recipient_sha256"`
	RequestStartedAt int64  `json:"request_started_at"`
	AcknowledgedAt   int64  `json:"acknowledged_at"`
}

// Attempt and channel IDs are fixed-form internal IDs, not public handles
// for this ciphertext. Revision is monotonic, even after editing back.
func tencentIdentityBinding(claimed *store.NotificationTestDelivery) secret.Binding {
	return secret.Binding{Purpose: "opshub.notification.tencent-acceptance.v1",
		ServerID: claimed.ID + "-" + claimed.ChannelID, Revision: claimed.ChannelRevision}
}

func (a *API) sealTencentAcceptedIdentity(claimed *store.NotificationTestDelivery, identity *notifications.TencentAcceptedIdentity) string {
	if a.box == nil || claimed == nil || claimed.Status != "sending" || claimed.Provider != "tencent_sms" ||
		!notificationTestID.MatchString(claimed.ID) || identity == nil || claimed.StartedAt <= 0 ||
		identity.App == "" || identity.App != claimed.SMSSDKAppID ||
		!tencentIdentitySerial.MatchString(identity.Serial) || !tencentIdentitySha.MatchString(identity.RecipientSHA256) ||
		identity.RequestStartedAt < claimed.StartedAt || identity.RequestStartedAt-claimed.StartedAt > 30 ||
		identity.AcknowledgedAt < identity.RequestStartedAt || identity.AcknowledgedAt-identity.RequestStartedAt > 10 ||
		identity.AcknowledgedAt > time.Now().Unix() {
		return ""
	}
	raw, err := json.Marshal(sealedTencentIdentityV1{1, identity.App, identity.Serial, identity.RecipientSHA256,
		identity.RequestStartedAt, identity.AcknowledgedAt})
	if err != nil {
		return ""
	}
	defer clear(raw)
	sealed, err := a.box.EncryptBound(tencentIdentityBinding(claimed), raw)
	if err != nil {
		return ""
	}
	return sealed
}
