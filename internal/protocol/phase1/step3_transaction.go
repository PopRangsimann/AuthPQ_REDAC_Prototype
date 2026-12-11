// Phase 1, Step 3 — Redaction-Aware Transaction Commitment.
//
// Paper: eq:tag, eq:immutable, eq:content-commit, eq:radc

package phase1

import (
	"io"

	"authpq-redac/internal/crypto/hash"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/wire"
)

// RandSize is the length of the fresh random values ρ_i, n_i, ρ_i' and n_i^R.
// Source: plan §1 — λ-bit randomness with λ = 256, the SHA3-256 output length.
const RandSize = hash.Size

// Fresh returns RandSize fresh random bytes.
func Fresh(rnd io.Reader) ([]byte, error) {
	b := make([]byte, RandSize)
	_, err := io.ReadFull(rnd, b)
	return b, err
}

// Committed is a transaction as its owner commits it.
type Committed struct {
	Ctx     wire.TxContext
	Content payload.Content // (m_i, ρ_i), sent to every node's payload store
	D       wire.Digest     // D_i
	OwnerN  []byte          // n_i, kept by the owner to prove ownership
}

// CommitTransaction computes Tag_i, I_i, D_i (eq:tag, eq:immutable, eq:content-commit). The
// leaf L_i = H(I_i ‖ D_i) (eq:radc) is wire.Leaf(c.Ctx.I(), c.D).
func CommitTransaction(tid, owner, dataType string, pol wire.Policy, ts int64, m []byte, rnd io.Reader) (Committed, error) {
	n, err := Fresh(rnd)
	if err != nil {
		return Committed{}, err
	}
	rho, err := Fresh(rnd)
	if err != nil {
		return Committed{}, err
	}
	ctx := wire.TxContext{TID: tid, Owner: owner, DataType: dataType, PID: pol.PID, PV: pol.Version,
		CP: pol.Commit(), TS: ts, Tag: wire.TagOf(tid, n, ts)}
	c := payload.Content{M: m, Rho: rho}
	return Committed{Ctx: ctx, Content: c, D: c.Commit(), OwnerN: n}, nil
}
