// Phase 4, Step 4 — Locked Atomic Finalization.
//
// Paper: eq:new-batch-state, eq:execution-binding, eq:adapt-count

package phase4

import (
	"errors"

	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase3"
	"authpq-redac/internal/protocol/wire"
)

var ErrFinalize = errors.New("phase4: finalization check failed")

// Lock records (b, v_b, C^T) on the ledger before any share is requested.
func Lock(l ledger.Ledger, t wire.Transition, holder string) (ledger.Lock, error) {
	return l.Lock(t.B, t.V, t.CT, t.MRNew, holder)
}

// Rebase is used when the lock is taken or the version has moved on: it re-checks the items
// against the latest state, drops requests whose own leaf changed (they go back for
// revalidation), and recomputes MR_b', Δ and C^T. No new BAC is needed.
func Rebase(l ledger.Ledger, bac wire.BAC, b uint64, items []wire.Validated, staged payload.Store) (wire.Transition, []wire.Validated, []Rejection, error) {
	var keep []wire.Validated
	var rej []Rejection
	for _, v := range items {
		if err := CheckExecutable(l, v, staged); err != nil {
			rej = append(rej, Rejection{v.VR.RID, err})
			continue
		}
		keep = append(keep, v)
	}
	if len(keep) == 0 {
		return wire.Transition{}, nil, rej, nil
	}
	t, err := BuildTransition(l, bac, b, keep)
	return t, keep, rej, err
}

// CheckFinalize is what the ledger (its validator sidecars, plan §2.1) checks before writing
// S_b': BAC_r is valid and bound to the transition, Δ and C^T recompute, the lock matches,
// eq:pqch-correct holds for r_b', and every staged payload opens its D'.
func CheckFinalize(s *pqch.Scheme, ep ledger.Epoch, lk ledger.Lock, st wire.BatchState, req ledger.FinalizeRequest, staged payload.Store) error {
	t := req.T
	if err := phase3.VerifyBAC(ep, req.BAC); err != nil {
		return err
	}
	if req.BAC.BID != t.BID || req.BAC.RA != t.RA {
		return ErrFinalize
	}
	if wire.ChangeSet(t.BID, t.B, t.Tuples) != t.Delta ||
		wire.TransitionCommit(t.BID, t.B, t.V, t.MR, t.MRNew, t.RA, t.Delta) != t.CT {
		return ErrFinalize
	}
	if lk.CT != t.CT || lk.V != t.V || lk.MRNew != t.MRNew || st.V != t.V || st.MR != t.MR {
		return ErrFinalize
	}
	m1 := NewMessage(t)
	ch, err := s.Hash(ep.PK, m1[:], req.RNew)
	if err != nil || !ch.Equal(st.CH) {
		return ErrFinalize
	}
	for _, c := range t.Tuples {
		p, ok := staged.Staged(c.RID)
		if !ok || p.Commit() != c.DNew {
			return ErrStaged
		}
	}
	return nil
}

// Finalize submits the transition with r_b' (anyone may submit). On success the ledger writes
// S_b' = (b, MR_b', CH_b, r_b', v_b + 1, e) (eq:new-batch-state).
func Finalize(l ledger.Ledger, t wire.Transition, bac wire.BAC, rNew pqch.Randomness) error {
	return l.Finalize(ledger.FinalizeRequest{T: t, BAC: bac, RNew: rNew})
}

// Expire releases a lock after its timeout, accepted only if fewer than t verified shares
// were recorded.
func Expire(l ledger.Ledger, b uint64) error { return l.Expire(b) }

// ExecutionBinding is EB_i (eq:execution-binding).
func ExecutionBinding(vr wire.VR, t wire.Transition) wire.Digest {
	return wire.ExecutionBinding(vr.RID, vr.AVC, t.BID, t.CT, t.V)
}

// ReplacePayload returns the handler a node runs on a finalized transition: it replaces
// (m_i, ρ_i) by the staged (m_i', ρ_i') and deletes the old content and randomness.
func ReplacePayload(store payload.Store) func(ledger.Finalized) error {
	return func(f ledger.Finalized) error {
		for i, c := range f.Tuples {
			if err := store.Replace(f.TIDs[i], c.RID, c.DNew); err != nil {
				return err
			}
		}
		return nil
	}
}
