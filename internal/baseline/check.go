package baseline

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"

	"authpq-redac/internal/ledger/memory"

	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase4"
	"authpq-redac/internal/protocol/wire"
)

// ErrUpdate is a baseline redaction that fails a validator's check.
var ErrUpdate = errors.New("baseline: update does not verify")

// TxHashes caches each transaction's chameleon hash value h_tx = Hash(pk, M_tx⁰, r⁰) for the
// per-transaction schemes. A node of B-Liu or B-Xue holds h_tx as the transaction's Merkle
// leaf; the prototype's ledger does not, so a validator computes it once (Prepare, before the
// measurement) instead of on every check, which would add a hash the schemes do not pay.
type TxHashes struct{ m sync.Map } // txKey → pqch.Poly

type txKey struct{ b, pos uint64 }

// Get returns h_tx, computing and keeping it if it is not cached yet.
func (c *TxHashes) Get(s *pqch.Scheme, us ledger.UpdateState) (pqch.Poly, error) {
	k := txKey{us.Tx.B, us.Tx.Pos}
	if v, ok := c.m.Load(k); ok {
		return v.(pqch.Poly), nil
	}
	m0 := TxMessage0(us.Tx.Ctx.I(), us.D0)
	h, err := s.Hash(us.Ep.PK, m0[:], us.Anc.R0)
	if err != nil {
		return nil, err
	}
	c.m.Store(k, h)
	return h, nil
}

// Fill computes h_tx for every transaction of every anchored batch (b = 0, 1, … while the
// ledger has it), on all cores. A validator of a per-transaction scheme calls it once, before
// the measurement (Prepare).
func (c *TxHashes) Fill(s *pqch.Scheme, l *memory.Ledger) error {
	ep := l.Epoch()
	var jobs []ledger.UpdateState
	for b := uint64(0); ; b++ {
		st, anc, err := l.Batch(b)
		if err != nil {
			break
		}
		txs, d0, err := l.AnchoredTxs(b)
		if err != nil {
			return err
		}
		for i := range txs {
			jobs = append(jobs, ledger.UpdateState{Ep: ep, St: st, Anc: anc, Tx: txs[i], D0: d0[i]})
		}
	}
	errs := make([]error, len(jobs))
	var next atomic.Int64
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for i := int(next.Add(1)) - 1; i < len(jobs); i = int(next.Add(1)) - 1 {
				_, errs[i] = c.Get(s, jobs[i])
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// TxMessage0 is a transaction's anchored message M_tx⁰ = H(TX-ST ‖ I_i ‖ D_i⁰ ‖ 0).
func TxMessage0(i, d0 wire.Digest) wire.Digest { return wire.TxStateMessage(i, d0, wire.Digest{}) }

// TxMessage is the message after redaction c: H(TX-ST ‖ I_i ‖ D_i' ‖ RID).
func TxMessage(i wire.Digest, c wire.ChangeTuple) wire.Digest {
	return wire.TxStateMessage(i, c.DNew, c.RID)
}

// CheckUpdate is what every validator sidecar checks before attesting a baseline redaction
// (docs/baselines.md: B-Li step 5, B-Liu step 3, B-Xue step 3); the ledger has already checked
// the state (version, tuple, MR_b'). The new randomness must open the chameleon hash — the
// batch's CH_b at M_b' for UpdateBatch, the transaction's h_tx for UpdateTx — and the staged
// payload must open D_i'. If the request carries the initiator's signed request (B-Liu), its
// ML-DSA signature is verified and it must name this change. Shares are never checked: none
// of the three schemes checks them.
func CheckUpdate(s *pqch.Scheme, cache *TxHashes, us ledger.UpdateState, req ledger.UpdateRequest, staged payload.Store) error {
	c := req.Tuple
	if us.Tx.B != req.B || us.Tx.Pos != c.Pos {
		return ErrUpdate
	}
	switch req.Mode {
	case ledger.UpdateBatch:
		m1 := wire.StateMessage(req.B, req.MRNew, req.V+1)
		ch, err := s.Hash(us.Ep.PK, m1[:], req.RNew)
		if err != nil || !ch.Equal(us.St.CH) {
			return ErrUpdate
		}
	case ledger.UpdateTx:
		if cache == nil {
			cache = &TxHashes{}
		}
		h, err := cache.Get(s, us)
		if err != nil {
			return err
		}
		m1 := TxMessage(us.Tx.Ctx.I(), c)
		ch, err := s.Hash(us.Ep.PK, m1[:], req.RNew)
		if err != nil || !ch.Equal(h) {
			return ErrUpdate
		}
	default:
		return ErrUpdate
	}
	if sr := req.SR; sr != nil {
		h := sr.R.Hash()
		if !us.AUKnown || !sig.Verify(us.AUKey, h[:], sr.Sig) || sr.R.TID != us.Tx.Ctx.TID ||
			sr.R.DNew != c.DNew || sr.R.RID() != c.RID {
			return ErrUpdate
		}
	}
	if p, ok := staged.Staged(c.RID); !ok || p.Commit() != c.DNew {
		return phase4.ErrStaged
	}
	return nil
}
