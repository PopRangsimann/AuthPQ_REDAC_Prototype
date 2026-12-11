// Phase 4, Step 1 — Execution Admission.
//
// Paper: eq:batch-membership, eq:freshness-gate

package phase4

import (
	"errors"

	"authpq-redac/internal/ledger"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase3"
	"authpq-redac/internal/protocol/wire"
)

var (
	ErrMembership = errors.New("phase4: request is not a member of the authorized set")
	ErrUnheld     = errors.New("phase4: validation evidence not held for request")
	ErrStaged     = errors.New("phase4: staged payload missing or does not open D'")
	ErrBinding    = errors.New("phase4: BAC does not bind this snapshot")
)

// Held returns the (VR_i, VE_i) a member holds for a RID.
type Held func(wire.Digest) (wire.Validated, bool)

// Rejection is a request removed from execution, with the reason. Stale requests go back for
// revalidation.
type Rejection struct {
	RID wire.Digest
	Err error
}

// CheckBinding checks that BAC_r is valid (eq:threshold-condition) and binds the snapshot it
// came with (same BID, size and root).
func CheckBinding(ep ledger.Epoch, out wire.AuthOutput) error {
	if err := phase3.VerifyBAC(ep, out.BAC); err != nil {
		return err
	}
	c, err := phase3.CommitAuthorization(out.Snapshot)
	if err != nil || c.BID != out.BAC.BID || c.RA != out.BAC.RA || c.M != out.BAC.M || len(out.Proofs) != len(out.Snapshot.Items) {
		return ErrBinding
	}
	return nil
}

// CheckExecutable is the per-request test of Step 1 against the latest finalized state: leaf
// freshness (eq:freshness-gate), e = e_cur, ID_AU ∉ RL, and the staged payload H(m' ‖ ρ') = D'.
func CheckExecutable(l ledger.Ledger, v wire.Validated, staged payload.Store) error {
	h := l.Height()
	if err := phase3.Fresh(l, v, h); err != nil {
		return err
	}
	if v.VR.E != l.Epoch().E {
		return phase3.ErrEpoch
	}
	if l.RevokedAt(v.VE.SR.R.AU, h) {
		return phase3.ErrRevoked
	}
	c, ok := staged.Staged(v.VR.RID)
	if !ok || c.Commit() != v.VE.SR.R.DNew {
		return ErrStaged
	}
	return nil
}

// Admit verifies BAC_r and each membership proof (eq:batch-membership) and keeps the requests
// that pass CheckExecutable: the executable set X_r.
func Admit(l ledger.Ledger, ep ledger.Epoch, out wire.AuthOutput, held Held, staged payload.Store) ([]wire.Validated, []Rejection, error) {
	if err := CheckBinding(ep, out); err != nil {
		return nil, nil, err
	}
	var x []wire.Validated
	var rej []Rejection
	for i, vr := range out.Snapshot.Items {
		if !phase3.VerifyMembership(out.BAC, vr, out.Proofs[i]) {
			rej = append(rej, Rejection{vr.RID, ErrMembership})
			continue
		}
		v, ok := held(vr.RID)
		if !ok || v.VR.AVC != vr.AVC {
			rej = append(rej, Rejection{vr.RID, ErrUnheld})
			continue
		}
		if err := CheckExecutable(l, v, staged); err != nil {
			rej = append(rej, Rejection{vr.RID, err})
			continue
		}
		x = append(x, v)
	}
	return x, rej, nil
}
