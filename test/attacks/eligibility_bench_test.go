package attacks

import (
	"fmt"
	"testing"
	"time"

	"authpq-redac/internal/protocol/phase3"
)

// TestEligibilityScanCost times the coordinator's eligibility scan (CheckCandidate on every
// held request) on the in-memory ledger, per request, to separate its own cost from CPU
// contention in the multi-process pilot (plan §9.1 M8).
func TestEligibilityScanCost(t *testing.T) {
	const batches, perBatch = 10, 64
	f := newFixture(t, testCfg(4, 3, 0), batches, perBatch)
	for b := range batches {
		for i := range perBatch {
			f.submit(i%2, f.tids[b][i], fmt.Sprintf("new %d %d", b, i))
		}
	}
	self := f.c.Members[0]
	l := f.c.L
	pending := self.Pending()
	start := time.Now()
	_, ok, bad := phase3.ProposeSnapshot(l, self.VPSPK, l.Epoch().E, 0, l.Height(), pending, len(pending))
	d := time.Since(start)
	t.Logf("%d held, %d eligible, %d not: %v total, %v per request", len(pending), len(ok), len(bad), d, d/time.Duration(len(pending)))
}
