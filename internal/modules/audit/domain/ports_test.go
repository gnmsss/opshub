package domain

import (
	"context"
	"testing"
)

func TestNoopChangeGateAlwaysAllows(t *testing.T) {
	var gate ChangeGate = NoopChangeGate{}
	dec, err := gate.Evaluate(context.Background(), ChangeProposal{
		OrgID:        "default",
		ActorID:      "1",
		Action:       "site.nginx.reload",
		ResourceType: "site",
		ResourceID:   "site-1",
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if dec.Action != GateAllow {
		t.Fatalf("action=%q want %q", dec.Action, GateAllow)
	}
}
