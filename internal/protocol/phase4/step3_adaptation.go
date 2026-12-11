// Phase 4, Step 3 — BAC-Bound PQCH Adaptation.
//
// Paper: eq:transition-commit, eq:partadapt, eq:share-sign, eq:combine, eq:pqch-correct

package phase4

import (
	"cmp"
	"errors"
	"slices"

	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase3"
	"authpq-redac/internal/protocol/wire"
)

var (
	ErrTransition = errors.New("phase4: transition does not verify")
	ErrShare      = errors.New("phase4: share invalid")
	ErrShares     = errors.New("phase4: fewer than t accepted shares")
)

// BuildTransition computes MR_b' (via Coalesce), Δ_{r,b} and C_{r,b}^T (eq:transition-commit)
// for batch b against the latest finalized state.
func BuildTransition(l ledger.Ledger, bac wire.BAC, b uint64, items []wire.Validated) (wire.Transition, error) {
	h := l.Height()
	st, err := l.BatchAt(b, h)
	if err != nil {
		return wire.Transition{}, err
	}
	items = slices.Clone(items) // eq:changeset orders the tuples by pos_i
	slices.SortFunc(items, func(a, c wire.Validated) int { return cmp.Compare(a.VR.Pos, c.VR.Pos) })
	tuples := Tuples(items)
	mr, mrNew, err := Coalesce(l, b, h, tuples, Is(items))
	if err != nil {
		return wire.Transition{}, err
	}
	delta := ChangeSet(bac.BID, b, tuples)
	return wire.Transition{BID: bac.BID, RA: bac.RA, B: b, V: st.V, MR: mr, MRNew: mrNew, Tuples: tuples,
		Delta: delta, CT: wire.TransitionCommit(bac.BID, b, st.V, mr, mrNew, bac.RA, delta)}, nil
}

// NewMessage is M_b' = H(ST ‖ b ‖ MR_b' ‖ v_b + 1).
func NewMessage(t wire.Transition) wire.Digest { return wire.StateMessage(t.B, t.MRNew, t.V+1) }

// VerifyTransition is a member's independent check before it contributes a share:
// (i) BAC_r is valid and binds the snapshot; (ii) every tuple belongs to a request with a
// valid membership proof, matches that request's evidence and passes the Step 1 checks;
// (iii) recomputing the Merkle update gives MR_b'. It also checks Δ, C^T and the lock.
func VerifyTransition(l ledger.Ledger, ep ledger.Epoch, out wire.AuthOutput, t wire.Transition, held Held, staged payload.Store) error {
	if err := CheckBinding(ep, out); err != nil {
		return err
	}
	if t.BID != out.BAC.BID || t.RA != out.BAC.RA || len(t.Tuples) == 0 {
		return ErrTransition
	}
	index := make(map[wire.Digest]int, len(out.Snapshot.Items))
	for i, vr := range out.Snapshot.Items {
		index[vr.RID] = i
	}
	items := make([]wire.Validated, len(t.Tuples))
	for j, c := range t.Tuples {
		i, ok := index[c.RID]
		if !ok || !phase3.VerifyMembership(out.BAC, out.Snapshot.Items[i], out.Proofs[i]) {
			return ErrMembership
		}
		v, ok := held(c.RID)
		if !ok || v.VR.AVC != out.Snapshot.Items[i].AVC {
			return ErrUnheld
		}
		if v.VR.B != t.B || v.VR.Pos != c.Pos || v.VE.D != c.D || v.VE.SR.R.DNew != c.DNew {
			return ErrTransition
		}
		if err := CheckExecutable(l, v, staged); err != nil {
			return err
		}
		items[j] = v
	}
	h := l.Height()
	st, err := l.BatchAt(t.B, h)
	if err != nil || st.V != t.V {
		return ErrTransition
	}
	mr, mrNew, err := Coalesce(l, t.B, h, t.Tuples, Is(items))
	if err != nil || mr != t.MR || mrNew != t.MRNew {
		return ErrTransition
	}
	if ChangeSet(t.BID, t.B, t.Tuples) != t.Delta ||
		wire.TransitionCommit(t.BID, t.B, t.V, t.MR, t.MRNew, t.RA, t.Delta) != t.CT {
		return ErrTransition
	}
	lk, ok := l.ActiveLock(t.B)
	if !ok || lk.CT != t.CT || lk.V != t.V || lk.MRNew != t.MRNew {
		return ErrTransition
	}
	return nil
}

// PartAdapt is eq:partadapt, from the anchored opening (plan §1.1) to M_b'.
func PartAdapt(s *pqch.Scheme, share pqch.Share, anc wire.Anchored, t wire.Transition) pqch.Partial {
	m1 := NewMessage(t)
	return s.PartAdapt(share, anc.M0[:], m1[:])
}

// SignShare is τ = Sign_{sk_Ck}(H(SHARE ‖ C^T ‖ δ)) (eq:share-sign).
func SignShare(s *pqch.Scheme, sk sig.PrivateKey, k uint64, ct wire.Digest, p pqch.Partial) (wire.Share, error) {
	m := wire.ShareMessage(ct, s.EncodePartial(p))
	tau, err := sig.Sign(sk, m[:])
	return wire.Share{K: k, Partial: p, Tau: tau}, err
}

// CheckShare is the share-acceptance test: τ is valid from current member K, the partial
// belongs to member K in the current epoch, and it passes PQCH share verification (property iv).
func CheckShare(s *pqch.Scheme, ep ledger.Epoch, lk ledger.Lock, anc wire.Anchored, sh wire.Share) error {
	if sh.K < 1 || sh.K > uint64(ep.N) || sh.Partial.Epoch != ep.E || sh.Partial.X != sh.K {
		return ErrShare
	}
	m := wire.ShareMessage(lk.CT, s.EncodePartial(sh.Partial))
	if !sig.Verify(ep.Members[sh.K-1], m[:], sh.Tau) {
		return ErrShare
	}
	m1 := wire.StateMessage(lk.B, lk.MRNew, lk.V+1)
	if !s.VerifyShare(ep.PK, ep.VD[sh.K-1], anc.M0[:], m1[:], sh.Partial) {
		return ErrShare
	}
	return nil
}

// Combine is eq:combine with the check eq:pqch-correct (done inside pqch.Combine): it uses t
// accepted shares.
func Combine(s *pqch.Scheme, ep ledger.Epoch, anc wire.Anchored, t wire.Transition, shares []wire.Share) (pqch.Randomness, error) {
	if len(shares) < ep.T {
		return nil, ErrShares
	}
	parts := make([]pqch.Partial, ep.T)
	for i := range parts {
		parts[i] = shares[i].Partial
	}
	m1 := NewMessage(t)
	return s.Combine(ep.PK, parts, anc.M0[:], anc.R0, m1[:])
}
