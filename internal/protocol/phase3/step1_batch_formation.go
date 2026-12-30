// Phase 3, Step 1 — Workload-Adaptive Batch Formation.
//
// Paper: eq:batchtarget, eq:batchsize

package phase3

import (
	"errors"
	"math"
	"slices"
	"time"

	"authpq-redac/internal/config"
	"authpq-redac/internal/protocol/wire"
)

// ErrCensorship is a member's refusal under the anti-censorship rule.
var ErrCensorship = errors.New("phase3: snapshot violates the overdue rule")

// CoordinatorForRound is C_{(r mod n)+1}.
func CoordinatorForRound(r uint64, n int) uint64 { return r%uint64(n) + 1 }

// ArrivalRate is λ̂_r: arrivals in the window (now − W_λ, now], per second.
func ArrivalRate(arrivals []time.Time, now time.Time, w time.Duration) float64 {
	c := 0
	for _, a := range arrivals {
		if a.After(now.Add(-w)) && !a.After(now) {
			c++
		}
	}
	return float64(c) / w.Seconds()
}

// BatchTarget is m̂_r = min{B_max, max(B_min, ⌈λ̂_r · T_max⌉)} (eq:batchtarget).
func BatchTarget(rate float64, cfg config.Protocol) int {
	return min(cfg.BMax, max(cfg.BMin, int(math.Ceil(rate*cfg.TMax.D().Seconds()))))
}

// BatchSize is eq:batchsize. q is the number of eligible queued requests, overdue the number
// of eligible overdue ones, oldestAge the queueing delay of the oldest. ready is false while
// the coordinator should keep waiting (q < B_min and the oldest is younger than T_max).
func BatchSize(q, overdue int, rate float64, oldestAge time.Duration, cfg config.Protocol) (m int, ready bool) {
	switch {
	case q == 0:
		return 0, false
	case q >= cfg.BMin:
		m = min(q, BatchTarget(rate, cfg))
	case oldestAge >= cfg.TMax.D():
		m = q
	default:
		return 0, false
	}
	if overdue > 0 {
		m = max(m, min(cfg.BMax, overdue, q))
	}
	return m, true
}

// Overdue reports whether a request with timestamp ts is overdue at a block with time blockTS:
// ts(h_r) − ts_i^R > T_max.
func Overdue(ts int64, blockTS time.Time, cfg config.Protocol) bool {
	return blockTS.Sub(time.Unix(0, ts)) > cfg.TMax.D()
}

// Forwarded is an overdue request a member forwarded to the round's coordinator.
type Forwarded struct {
	V  wire.Validated
	At time.Time // when the coordinator had it: acknowledged as held, or sent by the member
}

// CensorshipView is what one member knows when it checks a proposal for the overdue rule.
type CensorshipView struct {
	// ProposedAt is a time the proposal cannot precede. The member takes ts(h_r): the
	// coordinator fixes h_r, the latest finalized block, before it collects its queue, so what
	// it held δ_net before ts(h_r) it could propose. The time the proposal arrived would not
	// do: the coordinator's eligibility scan lies between its queue and the arrival, and a
	// request forwarded during the scan would be held against an honest coordinator.
	ProposedAt time.Time
	BlockTS    time.Time                 // ts(h_r)
	Forwarded  []Forwarded               // requests forwarded to this coordinator and open to a proposal
	Eligible   func(wire.Validated) bool // the per-request check at h_r (CheckCandidate)
}

// CheckCensorship is the anti-censorship rule of Step 1, for a snapshot of the requests items.
// A member refuses a snapshot that (a) includes a non-overdue request while omitting an overdue
// eligible request it forwarded at least δ_net before the proposal, or (b) holds fewer than
// min(B_max, o_r) requests while o_r such requests are eligible. Eligibility is determined after
// the per-TID selection of Step 2, so of several requests on one transaction only the earliest
// eligible one counts. Eligible is called only for requests that can still decide the outcome:
// none for a snapshot of B_max overdue requests, however long the queue.
func CheckCensorship(items []wire.Validated, v CensorshipView, cfg config.Protocol) error {
	in := make(map[wire.Digest]bool, len(items))
	nonOverdue := false
	for _, it := range items {
		in[it.VR.RID] = true
		if !Overdue(it.VE.SR.R.TS, v.BlockTS, cfg) {
			nonOverdue = true
		}
	}
	var due []wire.Validated
	for _, f := range v.Forwarded {
		if Overdue(f.V.VE.SR.R.TS, v.BlockTS, cfg) && !f.At.After(v.ProposedAt.Add(-cfg.DeltaNet.D())) {
			due = append(due, f.V)
		}
	}
	if !nonOverdue && len(items) >= min(cfg.BMax, len(due)) {
		return nil
	}
	slices.SortFunc(due, older)
	seen := map[string]bool{} // TIDs whose selected request is known; at the end, o_r of them
	for _, r := range due {
		tid := r.VE.SR.R.TID
		if seen[tid] {
			continue
		}
		if in[r.VR.RID] { // the snapshot's requests have passed CheckCandidate
			seen[tid] = true
			continue
		}
		if supersededBy(r, items) || !v.Eligible(r) {
			continue
		}
		if nonOverdue {
			return ErrCensorship // (a)
		}
		seen[tid] = true
	}
	if len(items) < min(cfg.BMax, len(seen)) {
		return ErrCensorship // (b)
	}
	return nil
}

// supersededBy reports whether items holds an earlier request on r's transaction: the per-TID
// selection then leaves r queued.
func supersededBy(r wire.Validated, items []wire.Validated) bool {
	for _, it := range items {
		if it.VE.SR.R.TID == r.VE.SR.R.TID && older(it, r) < 0 {
			return true
		}
	}
	return false
}
