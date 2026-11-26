package api

import "opshub/internal/server/store"

// Only GET projections use this additive field. Keep the finite evidence
// separate from the pre-existing record fields and write responses.
type notificationTestAttemptEvidence struct {
	Dispatch        string `json:"dispatch"`
	ProviderOutcome string `json:"provider_outcome"`
	Delivery        string `json:"delivery"`
}

type notificationTestReadRecord struct {
	*store.NotificationTestDelivery
	AttemptEvidence notificationTestAttemptEvidence `json:"attempt_evidence"`
}

func projectNotificationTestRead(row *store.NotificationTestDelivery) notificationTestReadRecord {
	evidence := notificationTestAttemptEvidence{"not_recorded", "not_recorded", "not_recorded"}
	// ClaimNotificationTest commits the local slot and audit link before
	// preflight and the one sender call. A claim is not evidence of a socket,
	// vendor request, or any transfer across the network.
	if row.CreatedAt > 0 && row.StartedAt >= row.CreatedAt && row.DispatchAuditID > 0 {
		evidence.Dispatch = "local_claim_recorded"
		if row.FinishedAt >= row.StartedAt {
			switch {
			case row.Status == "accepted" && row.Reason == "provider_accepted":
				evidence.ProviderOutcome = "accepted"
			case row.Status == "rejected" && row.Reason == "provider_rejected":
				evidence.ProviderOutcome = "rejected"
			case row.Status == "unknown" && (row.Reason == "outcome_unknown" || row.Reason == "process_interrupted"):
				evidence.ProviderOutcome = "unknown"
			}
		}
	}
	// No production adapter here records recipient delivery.
	return notificationTestReadRecord{row, evidence}
}
