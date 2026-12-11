// Phase 3, Step 5 — Authorization-to-Execution Handoff.
//
// Paper: eq:auth-output

package phase3

import (
	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/protocol/wire"
)

// Output is A_r = (B_r, BAC_r, {μ_{i,r}^A}) (eq:auth-output). A BAC does not by itself make a
// request executable: Phase 4 re-checks every request against the latest state.
func Output(snap wire.Snapshot, bac wire.BAC, c Commitment) (wire.AuthOutput, error) {
	proofs := make([]merkle.Proof, len(snap.Items))
	for i := range snap.Items {
		p, err := MembershipProof(c, i)
		if err != nil {
			return wire.AuthOutput{}, err
		}
		proofs[i] = p
	}
	return wire.AuthOutput{Snapshot: snap, BAC: bac, Proofs: proofs}, nil
}
