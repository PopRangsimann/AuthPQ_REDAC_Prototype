// Phase 4, Step 2 — Target-Local Coalescing.
//
// Paper: eq:partition, eq:newleaf, eq:coalesced, eq:changeset

package phase4

import (
	"cmp"
	"errors"
	"slices"

	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/protocol/wire"
)

var ErrCoalesce = errors.New("phase4: change set does not match the batch state")

// Partition is eq:partition: X_{r,b} for every b ∈ Ω_r, each ordered by pos_i. The batches
// are returned in increasing order of b.
func Partition(x []wire.Validated) ([]uint64, map[uint64][]wire.Validated) {
	parts := map[uint64][]wire.Validated{}
	for _, v := range x {
		parts[v.VR.B] = append(parts[v.VR.B], v)
	}
	bs := make([]uint64, 0, len(parts))
	for b, p := range parts {
		slices.SortFunc(p, func(a, c wire.Validated) int { return cmp.Compare(a.VR.Pos, c.VR.Pos) })
		bs = append(bs, b)
	}
	slices.Sort(bs)
	return bs, parts
}

// Tuples returns the change tuples (RID_i, pos_i, D_i, D_i') of X_{r,b}, ordered by pos_i.
func Tuples(items []wire.Validated) []wire.ChangeTuple {
	out := make([]wire.ChangeTuple, len(items))
	for i, v := range items {
		out[i] = wire.ChangeTuple{RID: v.VR.RID, Pos: v.VR.Pos, D: v.VE.D, DNew: v.VE.SR.R.DNew}
	}
	return out
}

// Coalesce is eq:newleaf and eq:coalesced: one multi-leaf update of MR_b at height h for all
// changes to batch b. is[i] is I of the transaction at tuples[i].Pos.
func Coalesce(l ledger.Ledger, b uint64, h uint64, tuples []wire.ChangeTuple, is []wire.Digest) (mr, mrNew wire.Digest, err error) {
	st, err := l.BatchAt(b, h)
	if err != nil {
		return mr, mrNew, err
	}
	idx := make([]int, len(tuples))
	oldL := make([]wire.Digest, len(tuples))
	newL := make([]wire.Digest, len(tuples))
	for i, t := range tuples {
		if i > 0 && t.Pos <= tuples[i-1].Pos {
			return mr, mrNew, ErrCoalesce
		}
		idx[i] = int(t.Pos)
		oldL[i] = wire.Leaf(is[i], t.D)
		newL[i] = wire.Leaf(is[i], t.DNew)
	}
	p, leaves, err := l.Prove(b, idx, h)
	if err != nil {
		return mr, mrNew, err
	}
	if !slices.Equal(leaves, oldL) {
		return mr, mrNew, ErrCoalesce
	}
	mrNew, err = merkle.Update(st.MR, p, oldL, newL)
	return st.MR, mrNew, err
}

// ChangeSet is Δ_{r,b} (eq:changeset).
func ChangeSet(bid wire.Digest, b uint64, tuples []wire.ChangeTuple) wire.Digest {
	return wire.ChangeSet(bid, b, tuples)
}

// Is returns I_i for each item (from the validation evidence).
func Is(items []wire.Validated) []wire.Digest {
	out := make([]wire.Digest, len(items))
	for i, v := range items {
		out[i] = v.VE.I
	}
	return out
}
