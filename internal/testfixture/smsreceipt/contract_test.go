// Package smsreceipt models normalized, synthetic receipt observations only.
// All files are tests: no provider client, parser, persistence, logging, or
// importable production API. None of the selectors can carry real identifiers.
package smsreceipt

import "time"

type fixtureProvider uint8

const (
	aliyun fixtureProvider = iota + 1
	tencent
)

// An opaque, finite fixture slot, not a phone, credential, or provider ID.
type fixtureSlot uint8

func (s fixtureSlot) valid() bool { return s == 1 || s == 2 }

type fixtureScope struct {
	provider                                   fixtureProvider
	account, app, region, recipient, reference fixtureSlot
}

func (s fixtureScope) valid() bool {
	return s.account.valid() && s.recipient.valid() && s.reference.valid() &&
		(s.provider == aliyun && s.app == 0 && s.region == 0 || s.provider == tencent && s.app.valid() && s.region.valid())
}

type priorSubmission uint8

const (
	neverSubmitted priorSubmission = iota
	confirmedAccepted
	confirmedRejected
	acceptanceUnknown
)

// Use a compact fictional calendar with half-open scope bounds, independent
// of the machine clock. Local days are a fixture convention, not inference of
// a vendor timezone or a live query window.
const fixtureStart = int64(1893456000) // 2030-01-01T00:00:00Z
const fixtureEnd = fixtureStart + 3*24*60*60
const maxReceiptLag = 900 // synthetic matching bound, not a provider SLA

var fixtureDateZone = time.FixedZone("fixture-utc-plus-8", 8*60*60)

func fixtureDate(s int64) int {
	t := time.Unix(s, 0).In(fixtureDateZone)
	y, m, d := t.Date()
	return y*10000 + int(m)*100 + d
}

type fixtureAttempt struct {
	scope          fixtureScope
	prior          priorSubmission
	sent, accepted int64
}

func (a fixtureAttempt) valid() bool {
	return a.scope.valid() && a.prior == confirmedAccepted && a.sent >= fixtureStart+30 && a.sent < fixtureEnd-30 &&
		a.accepted >= a.sent && a.accepted < fixtureEnd && a.accepted-a.sent <= maxReceiptLag
}

type fixtureQuery struct {
	scope      fixtureScope
	date       int   // Aliyun normalized SendDate (the original filtered request)
	begin, end int64 // Tencent normalized send-time bounds, inclusive
}

func receiptQuery(a fixtureAttempt, observed int64) (fixtureQuery, bool) {
	if !a.valid() || observed < a.accepted || observed >= fixtureEnd || observed-a.sent > maxReceiptLag {
		return fixtureQuery{}, false
	}
	q := fixtureQuery{scope: a.scope}
	if a.scope.provider == aliyun {
		q.date = fixtureDate(a.sent)
	} else {
		// Tencent does not accept SerialNo as a query parameter.
		q.scope.reference = 0
		q.begin, q.end = a.sent-30, a.sent+30
		// Never claim a search past its observation time.
		if q.end > observed {
			q.end = observed
		}
	}
	return q, true
}

type carrierFact uint8

const (
	carrierAbsent carrierFact = iota
	carrierFailure
	carrierSuccess
)

type fixtureRow struct {
	recipient, reference fixtureSlot
	sent, received       int64
	code                 uint8
	requestAccepted      bool        // Tencent normalized RequestCode "Ok"; absent for Aliyun
	carrier              carrierFact // normalized known delivery code; no raw text
}

type fixturePage struct {
	query                       fixtureQuery
	ok                          bool // the strict normalizer established successful query response
	number, offset, size, total int
	rows                        []fixtureRow
}

const maxPages = 4
const maxPageRows = 5
const maxScanRows = maxPages * maxPageRows

type fixtureDelivery uint8

const (
	noConfirmation fixtureDelivery = iota
	pending
	failed
	delivered
)

func (s fixtureDelivery) terminal() bool { return s == failed || s == delivered }

type receiptAssessment struct {
	observation fixtureDelivery
	effective   fixtureDelivery
}

func receiptStatus(p fixtureProvider, row fixtureRow, observed int64) fixtureDelivery {
	hasReceiveTime := row.received >= row.sent && row.received <= observed
	if p == aliyun && !row.requestAccepted {
		switch row.code {
		case 1:
			if row.carrier == carrierAbsent && row.received == 0 {
				return pending
			}
		case 2:
			if row.carrier == carrierFailure && (row.received == 0 || hasReceiveTime) {
				return failed
			}
		case 3:
			if row.carrier == carrierSuccess && hasReceiveTime {
				return delivered
			}
		}
	} else if p == tencent && row.requestAccepted {
		switch row.code {
		case 2:
			if row.carrier == carrierSuccess && hasReceiveTime {
				return delivered
			}
		case 3:
			if row.carrier == carrierAbsent && row.received == 0 {
				return pending
			}
		case 4:
			if row.carrier == carrierFailure && row.received == 0 {
				return failed
			}
		}
		// 1 is submission failure; it is not compatible with prior acceptance.
	}
	return noConfirmation
}

// The two official response TotalCounts have different wire types (Aliyun
// string, Tencent integer). The typed subset starts after a trusted fixture
// normalization and requires stable totals and exact full traversal for both.
// Tencent's 1000-row provider truncation limit is outside our stricter cap.
func receiptComplete(q fixtureQuery, pages []fixturePage) bool {
	if len(pages) == 0 || len(pages) > maxPages {
		return false
	}
	size, total := pages[0].size, pages[0].total
	if size < 1 || size > maxPageRows || total < 0 || total > maxScanRows {
		return false
	}
	pageCount := (total + size - 1) / size
	if pageCount == 0 {
		pageCount = 1
	}
	if len(pages) != pageCount {
		return false
	}
	for i, p := range pages {
		if !p.ok || p.query != q || p.size != size || p.total != total {
			return false
		}
		offset := i * size
		expected := min(size, total-offset)
		if len(p.rows) != expected {
			return false
		}
		if q.scope.provider == aliyun {
			if p.number != i+1 || p.offset != 0 {
				return false
			}
		} else if p.number != 0 || p.offset != offset {
			return false
		}
	}
	return true
}

type fixturePrior struct {
	attempt fixtureAttempt
	state   fixtureDelivery
}

func assessFixtureReceipt(a fixtureAttempt, observed int64, previous fixturePrior, pages []fixturePage) receiptAssessment {
	if !a.valid() || previous.state == noConfirmation && previous != (fixturePrior{}) ||
		previous.state != noConfirmation && (previous.attempt != a || previous.state != pending && !previous.state.terminal()) {
		return receiptAssessment{}
	}
	prior := previous.state
	fallback := receiptAssessment{noConfirmation, prior}
	q, ok := receiptQuery(a, observed)
	if !ok || !receiptComplete(q, pages) {
		return fallback
	}

	seen := make(map[fixtureSlot]bool)
	outcome := noConfirmation
	lastSent := fixtureEnd
	for _, p := range pages {
		for _, r := range p.rows {
			if r.recipient != q.scope.recipient || r.sent < fixtureStart || r.sent >= fixtureEnd || r.sent > observed {
				return fallback
			}
			ref := r.reference
			if q.scope.provider == aliyun {
				// The official response row has no BizId. It must be
				// absent; all rows derive selection only from the exact
				// filtered query, which can yield at most one exact fact.
				if ref != 0 || fixtureDate(r.sent) != q.date {
					return fallback
				}
				ref = q.scope.reference
			} else {
				if !ref.valid() || r.sent < q.begin || r.sent > q.end || r.sent > lastSent {
					return fallback
				}
				lastSent = r.sent
			}
			if seen[ref] {
				return fallback
			}
			seen[ref] = true
			if ref != a.scope.reference {
				// An unrelated SerialNo with a correctly shaped Tencent
				// submission failure says nothing about this attempt.
				if r.code == 1 && !r.requestAccepted && r.carrier == carrierAbsent && r.received == 0 {
					continue
				}
				// Other distractors must still pass the normalized
				// fact shape; unknown or contradictory scan rows block.
				if receiptStatus(q.scope.provider, r, observed) == noConfirmation {
					return fallback
				}
				continue
			}
			// Same reference with a different send time is contradictory,
			// not a second accepted candidate or a row safe to ignore.
			if r.sent != a.sent || outcome != noConfirmation {
				return fallback
			}
			outcome = receiptStatus(q.scope.provider, r, observed)
			if outcome == noConfirmation {
				return fallback
			}
		}
	}
	if outcome == noConfirmation || prior.terminal() && outcome != prior {
		return fallback
	}
	return receiptAssessment{outcome, outcome}
}
