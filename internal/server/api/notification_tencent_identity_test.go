package api

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/notifications"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func TestTencentIdentityAEADScopeAndPrivacy(t *testing.T) {
	box, err := secret.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	api := API{box: box}
	now := time.Now().Unix()
	claim := &store.NotificationTestDelivery{ID: strings.Repeat("1", 32), ChannelID: strings.Repeat("2", 32), ChannelRevision: 3,
		Status: "sending", Provider: "tencent_sms", SMSSDKAppID: "456", StartedAt: now - 3}
	original := &notifications.TencentAcceptedIdentity{App: "456", Serial: "synthetic-sequence:123", RecipientSHA256: strings.Repeat("e", 64),
		RequestStartedAt: now - 2, AcknowledgedAt: now - 1}
	data, err := json.Marshal(original)
	if err != nil || string(data) != "{}" {
		t.Fatal("generic JSON exposed private evidence")
	}
	wire := api.sealTencentAcceptedIdentity(claim, original)
	if !strings.HasPrefix(wire, "enc:bound:v1:") || strings.Contains(wire, original.Serial) || strings.Contains(wire, original.RecipientSHA256) {
		t.Fatal("not sealed or leaked")
	}
	raw, err := box.DecryptBound(tencentIdentityBinding(claim), wire)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	var candidate sealedTencentIdentityV1
	if json.Unmarshal(raw, &candidate) != nil || candidate.Version != 1 || candidate.Serial != original.Serial ||
		candidate.RecipientSHA256 != original.RecipientSHA256 || candidate.RequestStartedAt != original.RequestStartedAt || candidate.AcknowledgedAt != original.AcknowledgedAt {
		t.Fatal("sealed identity is not exact")
	}
	for _, mutate := range []func(*store.NotificationTestDelivery){
		func(r *store.NotificationTestDelivery) { r.ID = strings.Repeat("3", 32) },
		func(r *store.NotificationTestDelivery) { r.ChannelID = strings.Repeat("4", 32) },
		func(r *store.NotificationTestDelivery) { r.ChannelRevision += 2 },
	} {
		other := *claim
		mutate(&other)
		if _, err := box.DecryptBound(tencentIdentityBinding(&other), wire); err == nil {
			t.Fatal("cross attempt/target/revision ciphertext accepted")
		}
	}
	old := *original
	old.RequestStartedAt = claim.StartedAt - 1
	if api.sealTencentAcceptedIdentity(claim, &old) != "" {
		t.Fatal("timestamp outside attempt accepted")
	}
	wrong := *original
	wrong.App = "987"
	if api.sealTencentAcceptedIdentity(claim, &wrong) != "" {
		t.Fatal("wrong original application accepted")
	}
}
