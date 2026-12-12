// Phase 1, Step 4 — Batch Commitment and Blockchain Anchoring.
//
// Paper: eq:merkle-root, eq:pqch-commit, eq:batch-state

package phase1

import (
	"errors"
	"io"
	"sync"

	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/wire"
)

// CommitBatch computes MR_b (eq:merkle-root), CH_b = PQCH.Hash(pk_CH, M_b, r_b) with v_b = 0
// (eq:pqch-commit) and the state S_b (eq:batch-state). The anchored opening (M_b⁰, r_b⁰) is
// returned for the ledger (prototype, plan §1.1).
func CommitBatch(s *pqch.Scheme, ep ledger.Epoch, b uint64, txs []Committed, rnd io.Reader) (wire.BatchState, wire.Anchored, error) {
	leaves := make([]wire.Digest, len(txs))
	for i, t := range txs {
		leaves[i] = wire.Leaf(t.Ctx.I(), t.D)
	}
	mr, err := merkle.Root(leaves)
	if err != nil {
		return wire.BatchState{}, wire.Anchored{}, err
	}
	r, err := s.SampleRandomness(rnd)
	if err != nil {
		return wire.BatchState{}, wire.Anchored{}, err
	}
	m0 := wire.StateMessage(b, mr, 0)
	ch, err := s.Hash(ep.PK, m0[:], r)
	if err != nil {
		return wire.BatchState{}, wire.Anchored{}, err
	}
	return wire.BatchState{B: b, MR: mr, CH: ch, R: r, V: 0, E: ep.E}, wire.Anchored{M0: m0, R0: r}, nil
}

// Anchor has the ledger finalize S_b with the TID → (b, pos) index, and puts every payload
// (m_i, ρ_i) into every node's payload store.
func Anchor(l ledger.Ledger, st wire.BatchState, anc wire.Anchored, txs []Committed, stores []payload.Store) error {
	ctxs := make([]wire.TxContext, len(txs))
	ds := make([]wire.Digest, len(txs))
	for i, t := range txs {
		ctxs[i], ds[i] = t.Ctx, t.D
	}
	if err := l.Anchor(st, anc, ctxs, ds); err != nil {
		return err
	}
	// The data owner delivers the batch's contents to every store at once, in parallel (setup:
	// one write per store instead of one per transaction; plan §9.1 M8).
	items := make([]payload.Item, len(txs))
	for i, t := range txs {
		items[i] = payload.Item{TID: t.Ctx.TID, C: t.Content}
	}
	errs := make([]error, len(stores))
	var wg sync.WaitGroup
	for i, s := range stores {
		wg.Go(func() { errs[i] = s.PutAll(items) })
	}
	wg.Wait()
	return errors.Join(errs...)
}
