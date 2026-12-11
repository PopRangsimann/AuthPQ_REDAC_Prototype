// Phase 3, Step 3 — Exact-Membership Batch Commitment.
//
// Paper: eq:batchleaf, eq:authroot, eq:bid, eq:batchcommit

package phase3

import (
	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/protocol/wire"
)

// Commitment holds R_r^A, BID_r and C_r^A for a snapshot, with the tree for membership proofs.
type Commitment struct {
	Tree *merkle.Tree
	RA   wire.Digest
	BID  wire.Digest
	CA   wire.Digest
	M    uint64
}

// CommitAuthorization computes η_i (eq:batchleaf), R_r^A (eq:authroot), BID_r (eq:bid) and
// C_r^A (eq:batchcommit).
func CommitAuthorization(snap wire.Snapshot) (Commitment, error) {
	leaves := make([]wire.Digest, len(snap.Items))
	for i, v := range snap.Items {
		leaves[i] = wire.BatchLeaf(v)
	}
	t, err := merkle.New(leaves)
	if err != nil {
		return Commitment{}, err
	}
	m := uint64(len(leaves))
	ra := t.Root()
	bid := wire.BIDOf(snap.E, snap.Round, snap.H, m, ra)
	return Commitment{Tree: t, RA: ra, BID: bid, CA: wire.AuthCommit(bid, snap.E, m, ra), M: m}, nil
}
