package smsreceipt

import "testing"

func sampleAttempt(p fixtureProvider) fixtureAttempt {
	a := fixtureAttempt{scope: fixtureScope{provider: p, account: 1, recipient: 1, reference: 1}, prior: confirmedAccepted, sent: fixtureStart + 16*60*60 - 1}
	a.accepted = a.sent + 1
	if p == tencent {
		a.scope.app = 1
		a.scope.region = 1
	}
	return a
}
func sampleRow(a fixtureAttempt, state fixtureDelivery) fixtureRow {
	r := fixtureRow{recipient: a.scope.recipient, sent: a.sent}
	if a.scope.provider == aliyun {
		switch state {
		case pending:
			r.code = 1
		case failed:
			r.code, r.carrier = 2, carrierFailure
		case delivered:
			r.code, r.carrier, r.received = 3, carrierSuccess, a.sent+40
		}
	} else {
		r.reference = a.scope.reference
		r.requestAccepted = true
		switch state {
		case pending:
			r.code = 3
		case failed:
			r.code, r.carrier = 4, carrierFailure
		case delivered:
			r.code, r.carrier, r.received = 2, carrierSuccess, a.sent+40
		}
	}
	return r
}
func samplePages(a fixtureAttempt, observed int64, size int, rows ...fixtureRow) []fixturePage {
	q, ok := receiptQuery(a, observed)
	if !ok {
		return nil
	}
	n := (len(rows) + size - 1) / size
	if n == 0 {
		n = 1
	}
	out := make([]fixturePage, n)
	for i := range out {
		start := i * size
		p := fixturePage{query: q, ok: true, size: size, total: len(rows), rows: append([]fixtureRow(nil), rows[start:min(start+size, len(rows))]...)}
		if a.scope.provider == aliyun {
			p.number = i + 1
		} else {
			p.offset = start
		}
		out[i] = p
	}
	return out
}

func TestReceiptStatusAndCompatibility(t *testing.T) {
	for _, p := range []fixtureProvider{aliyun, tencent} {
		a := sampleAttempt(p)
		at := a.sent + 60
		for _, state := range []fixtureDelivery{pending, failed, delivered} {
			r := sampleRow(a, state)
			want := receiptAssessment{state, state}
			if got := assessFixtureReceipt(a, at, fixturePrior{}, samplePages(a, at, 5, r)); got != want {
				t.Fatalf("provider %d expected mapped state %d, got %+v", p, state, got)
			}
			if state == delivered && r.received <= a.sent+30 {
				t.Fatal("fixture should receive after Tencent send range")
			}
		}
		for _, change := range []func(*fixtureRow){
			func(r *fixtureRow) { r.code = 255 },
			func(r *fixtureRow) { r.carrier = carrierAbsent },
			func(r *fixtureRow) { r.carrier = carrierFailure },
			func(r *fixtureRow) { r.received = 0 },
			func(r *fixtureRow) { r.received = r.sent - 1 },
			func(r *fixtureRow) { r.received = at + 1 },
			func(r *fixtureRow) { r.requestAccepted = !r.requestAccepted },
		} {
			r := sampleRow(a, delivered)
			change(&r)
			if got := assessFixtureReceipt(a, at, fixturePrior{}, samplePages(a, at, 5, r)); got != (receiptAssessment{}) {
				t.Fatal("incompatible terminal fact confirmed")
			}
		}
	}
	a := sampleAttempt(tencent)
	at := a.sent + 60
	for _, bad := range []fixtureRow{
		{recipient: 1, reference: 1, sent: a.sent, code: 1, requestAccepted: false},
		{recipient: 1, reference: 1, sent: a.sent, code: 1, requestAccepted: true, carrier: carrierFailure},
		{recipient: 1, reference: 1, sent: a.sent, code: 3, requestAccepted: true, carrier: carrierFailure},
		{recipient: 1, reference: 1, sent: a.sent, code: 4, requestAccepted: true, carrier: carrierFailure, received: a.sent + 1},
		{recipient: 1, reference: 1, sent: a.sent, code: 4, requestAccepted: true, carrier: carrierAbsent},
	} {
		if got := assessFixtureReceipt(a, at, fixturePrior{}, samplePages(a, at, 5, bad)); got != (receiptAssessment{}) {
			t.Fatal("Tencent contradictory result confirmed")
		}
	}
}

func TestReceiptPriorAcceptanceAndExactScope(t *testing.T) {
	for _, p := range []fixtureProvider{aliyun, tencent} {
		a := sampleAttempt(p)
		at := a.sent + 60
		r := sampleRow(a, delivered)
		pages := samplePages(a, at, 5, r)
		for _, f := range []func(*fixtureAttempt){
			func(x *fixtureAttempt) { x.prior = neverSubmitted },
			func(x *fixtureAttempt) { x.prior = acceptanceUnknown },
			func(x *fixtureAttempt) { x.prior = confirmedRejected },
			func(x *fixtureAttempt) { x.prior = 255 },
			func(x *fixtureAttempt) { x.scope.account = 2 },
			func(x *fixtureAttempt) { x.scope.recipient = 2 },
			func(x *fixtureAttempt) { x.scope.reference = 2 },
			func(x *fixtureAttempt) { x.scope.account = 255 },
			func(x *fixtureAttempt) { x.scope.provider = 255 },
			func(x *fixtureAttempt) { x.sent-- },
			func(x *fixtureAttempt) { x.accepted = x.sent - 1 },
			func(x *fixtureAttempt) { x.accepted = at + 1 },
		} {
			bad := a
			f(&bad)
			if got := assessFixtureReceipt(bad, at, fixturePrior{}, pages); got != (receiptAssessment{}) {
				t.Fatal("prior/narrow scope bypass")
			}
		}
		for _, f := range []func(*fixturePage){
			func(page *fixturePage) { page.query.scope.account = 2 },
			func(page *fixturePage) { page.query.scope.recipient = 2 },
			func(page *fixturePage) { page.query.scope.provider = 255 },
			func(page *fixturePage) { page.ok = false },
			func(page *fixturePage) { page.rows[0].recipient = 2 },
		} {
			bad := samplePages(a, at, 5, r)
			f(&bad[0])
			if got := assessFixtureReceipt(a, at, fixturePrior{}, bad); got != (receiptAssessment{}) {
				t.Fatal("query scope or row recipient bypass")
			}
		}
		if got := assessFixtureReceipt(a, a.sent+maxReceiptLag+1, fixturePrior{}, pages); got != (receiptAssessment{}) {
			t.Fatal("stale evidence confirmed")
		}
		if got := assessFixtureReceipt(a, a.sent, fixturePrior{}, pages); got != (receiptAssessment{}) {
			t.Fatal("observation precedes acceptance")
		}
	}
	a := sampleAttempt(aliyun)
	at := a.sent + 60
	r := sampleRow(a, delivered)
	if fixtureDate(a.sent) != 20300101 || fixtureDate(a.sent+1) != 20300102 {
		t.Fatal("fixture date boundary")
	}
	for _, f := range []func(*fixturePage){
		func(page *fixturePage) { page.query.date++ },
		func(page *fixturePage) { page.query.scope.reference = 2 },
		func(page *fixturePage) { page.rows[0].sent++ },
		func(page *fixturePage) { page.rows[0].reference = 1 },
	} {
		bad := samplePages(a, at, 5, r)
		f(&bad[0])
		if got := assessFixtureReceipt(a, at, fixturePrior{}, bad); got != (receiptAssessment{}) {
			t.Fatal("Aliyun date/BizId confusion")
		}
	}
	a = sampleAttempt(tencent)
	at = a.sent + 60
	r = sampleRow(a, delivered)
	for _, f := range []func(*fixturePage){
		func(page *fixturePage) { page.query.scope.app = 2 },
		func(page *fixturePage) { page.query.scope.region = 2 },
		func(page *fixturePage) { page.query.scope.reference = 1 },
		func(page *fixturePage) { page.query.begin++ },
		func(page *fixturePage) { page.query.end-- },
		func(page *fixturePage) { page.rows[0].reference = 2 },
		func(page *fixturePage) { page.rows[0].sent += 31 },
	} {
		bad := samplePages(a, at, 5, r)
		f(&bad[0])
		if got := assessFixtureReceipt(a, at, fixturePrior{}, bad); got != (receiptAssessment{}) {
			t.Fatal("Tencent app/region/time/SerialNo confusion")
		}
	}
}

func TestReceiptPaginationAndCrossPageAmbiguity(t *testing.T) {
	a := sampleAttempt(tencent)
	at := a.sent + 60
	r := sampleRow(a, delivered)
	other := sampleRow(a, pending)
	other.reference, other.sent = 2, a.sent+10
	pages := samplePages(a, at, 1, other, r)
	if got := assessFixtureReceipt(a, at, fixturePrior{}, pages); got != (receiptAssessment{delivered, delivered}) {
		t.Fatal("exact multiple of complete Tencent pages")
	}
	if got := assessFixtureReceipt(a, at, fixturePrior{}, pages[:1]); got != (receiptAssessment{}) {
		t.Fatal("truncated Tencent scan confirmed")
	}
	failedOther := other
	failedOther.code, failedOther.requestAccepted = 1, false
	if got := assessFixtureReceipt(a, at, fixturePrior{}, samplePages(a, at, 1, failedOther, r)); got != (receiptAssessment{delivered, delivered}) {
		t.Fatal("known unrelated submission failure contradicted this attempt")
	}
	changedOther := other
	changedOther.sent--
	if got := assessFixtureReceipt(a, at, fixturePrior{}, samplePages(a, at, 1, other, changedOther, r)); got != (receiptAssessment{}) {
		t.Fatal("same unrelated SerialNo repeated at a different send time")
	}

	for _, rows := range [][]fixtureRow{
		{},
		{r, r},
		{r, sampleRow(a, failed)},
		{r, other}, // reverse send ordering across pages
		{other, other, r},
		{r, {recipient: 1, reference: 2, sent: r.sent - 1, code: 255, requestAccepted: true}},
	} {
		if got := assessFixtureReceipt(a, at, fixturePrior{}, samplePages(a, at, 1, rows...)); got != (receiptAssessment{}) {
			t.Fatal("empty/duplicate/conflict/unknown/out-of-order Tencent scan confirmed")
		}
	}
	for _, change := range []func([]fixturePage){
		func(p []fixturePage) { p[1].total++ },
		func(p []fixturePage) { p[1].offset = 0 },
		func(p []fixturePage) { p[1].rows = nil },
		func(p []fixturePage) { p[1].size = 2 },
		func(p []fixturePage) { p[1].query.scope.region = 2 },
		func(p []fixturePage) { p[0].total = 1000; p[1].total = 1000 },
		func(p []fixturePage) { p[0].size = maxPageRows + 1; p[1].size = maxPageRows + 1 },
	} {
		bad := samplePages(a, at, 1, other, r)
		change(bad)
		if got := assessFixtureReceipt(a, at, fixturePrior{}, bad); got != (receiptAssessment{}) {
			t.Fatal("invalid Tencent page confirmed")
		}
	}
	tooMany := samplePages(a, at, 1, other, other, other, other, r)
	if got := assessFixtureReceipt(a, at, fixturePrior{}, tooMany); got != (receiptAssessment{}) {
		t.Fatal("page cap bypass")
	}
	a = sampleAttempt(aliyun)
	at = a.sent + 60
	r = sampleRow(a, delivered)
	for _, rows := range [][]fixtureRow{{}, {r, r}, {r, sampleRow(a, failed)}} {
		if got := assessFixtureReceipt(a, at, fixturePrior{}, samplePages(a, at, 1, rows...)); got != (receiptAssessment{}) {
			t.Fatal("ambiguous Aliyun rows confirmed")
		}
	}
	bad := samplePages(a, at, 1, r)
	bad[0].number = 2
	if got := assessFixtureReceipt(a, at, fixturePrior{}, bad); got != (receiptAssessment{}) {
		t.Fatal("noninitial Aliyun page confirmed")
	}
	bad = samplePages(a, at, 1, r)
	bad[0].total = 2
	if got := assessFixtureReceipt(a, at, fixturePrior{}, bad); got != (receiptAssessment{}) {
		t.Fatal("unfulfilled Aliyun total confirmed")
	}
}

func TestReceiptKnownTerminalImmutable(t *testing.T) {
	for _, p := range []fixtureProvider{aliyun, tencent} {
		a := sampleAttempt(p)
		at := a.sent + 60
		for _, known := range []fixtureDelivery{failed, delivered} {
			for _, incoming := range []fixtureDelivery{noConfirmation, pending, failed, delivered} {
				pages := samplePages(a, at, 5, sampleRow(a, incoming))
				if incoming == noConfirmation {
					pages = samplePages(a, at, 5)
				}
				want := receiptAssessment{noConfirmation, known}
				if incoming == known {
					want.observation = known
				}
				if got := assessFixtureReceipt(a, at, fixturePrior{a, known}, pages); got != want {
					t.Fatal("known terminal changed or contradictory observation confirmed")
				}
			}
		}
		if got := assessFixtureReceipt(a, at, fixturePrior{a, pending}, samplePages(a, at, 5, sampleRow(a, delivered))); got != (receiptAssessment{delivered, delivered}) {
			t.Fatal("pending cannot resolve")
		}
	}
}

func TestReceiptPriorTerminalMustBelongToExactAttempt(t *testing.T) {
	a := sampleAttempt(tencent)
	at := a.sent + 60
	old := fixturePrior{a, delivered}
	for _, f := range []func(*fixtureAttempt){
		func(x *fixtureAttempt) { *x = sampleAttempt(aliyun) },
		func(x *fixtureAttempt) { x.scope.reference = 2 },
		func(x *fixtureAttempt) { x.scope.account = 2 },
		func(x *fixtureAttempt) { x.scope.app = 2 },
		func(x *fixtureAttempt) { x.scope.region = 2 },
		func(x *fixtureAttempt) { x.scope.recipient = 2 },
		func(x *fixtureAttempt) { x.sent--; x.accepted-- },
		func(x *fixtureAttempt) { x.accepted++ },
		func(x *fixtureAttempt) { x.prior = acceptanceUnknown },
	} {
		changed := a
		f(&changed)
		if got := assessFixtureReceipt(changed, at, old, samplePages(changed, at, 1, sampleRow(changed, delivered))); got != (receiptAssessment{}) {
			t.Fatal("a historical terminal was used for a different attempt")
		}
	}
	unaccepted := a
	unaccepted.prior = acceptanceUnknown
	if got := assessFixtureReceipt(unaccepted, at, fixturePrior{unaccepted, delivered}, nil); got != (receiptAssessment{}) {
		t.Fatal("unaccepted attempt cannot have prior delivery")
	}
	if got := assessFixtureReceipt(a, a.sent+maxReceiptLag+1, old, nil); got != (receiptAssessment{noConfirmation, delivered}) {
		t.Fatal("aged known terminal of same exact attempt was lost")
	}
}
