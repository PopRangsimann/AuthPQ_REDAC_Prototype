// Phase 3, Step 1 — Workload-Adaptive Batch Formation.
//
// Paper: eq:batchtarget, eq:batchsize

package phase3

import (
	"errors"
	"math"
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

// CensorshipView is what one member knows when it checks a proposal for the overdue rule.
type CensorshipView struct {
	ProposedAt      time.Time
	BlockTS         time.Time                 // ts(h_r)
	TS              func(wire.Digest) int64   // ts_i^R of a held request
	OverdueEligible []wire.Digest             // eligible overdue requests this member holds
	ForwardedAt     map[wire.Digest]time.Time // when this member forwarded them to the coordinator
}

// CheckCensorship is the anti-censorship rule of Step 1. A member refuses a snapshot that
// (a) includes a non-overdue request while omitting an overdue eligible request it forwarded at
// least δ_net before the proposal, or (b) holds fewer than min(B_max, o_r) requests while o_r
// overdue requests are eligible.
func CheckCensorship(snap wire.Snapshot, v CensorshipView, cfg config.Protocol) error {
	in := make(map[wire.Digest]bool, len(snap.Items))
	nonOverdue := false
	for _, it := range snap.Items {
		in[it.RID] = true
		if !Overdue(v.TS(it.RID), v.BlockTS, cfg) {
			nonOverdue = true
		}
	}
	if nonOverdue {
		for _, rid := range v.OverdueEligible {
			fwd, ok := v.ForwardedAt[rid]
			if !in[rid] && ok && !fwd.After(v.ProposedAt.Add(-cfg.DeltaNet.D())) {
				return ErrCensorship
			}
		}
	}
	if len(snap.Items) < min(cfg.BMax, len(v.OverdueEligible)) {
		return ErrCensorship
	}
	return nil
}
