// Phase 3, Step 4 — t-of-n Batch Authorization.
//
// Paper: eq:committee-sign, eq:threshold-condition, eq:bac, eq:batch-membership

package phase3

import (
	"cmp"
	"errors"
	"slices"

	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/protocol/wire"
)

var ErrBAC = errors.New("phase3: fewer than t valid approvals from distinct current members")

// Approve is σ_{r,k}^A = Sign_{sk_Ck}(C_r^A) (eq:committee-sign). The caller signs only after
// its checks passed and the spot-check window Δ_S closed without valid evidence.
func Approve(sk sig.PrivateKey, k uint64, ca wire.Digest) (wire.Approval, error) {
	s, err := sig.Sign(sk, ca[:])
	return wire.Approval{K: k, Sig: s}, err
}

func validApproval(ep ledger.Epoch, ca wire.Digest, a wire.Approval) bool {
	return a.K >= 1 && a.K <= uint64(ep.N) && sig.Verify(ep.Members[a.K-1], ca[:], a.Sig)
}

// BuildBAC keeps the valid approvals from distinct members and forms BAC_r (eq:bac) if there are
// at least t of them (eq:threshold-condition).
func BuildBAC(ep ledger.Epoch, c Commitment, approvals []wire.Approval) (wire.BAC, error) {
	seen := map[uint64]bool{}
	var keep []wire.Approval
	for _, a := range approvals {
		if !seen[a.K] && validApproval(ep, c.CA, a) {
			seen[a.K] = true
			keep = append(keep, a)
		}
	}
	if len(keep) < ep.T {
		return wire.BAC{}, ErrBAC
	}
	slices.SortFunc(keep, func(a, b wire.Approval) int { return cmp.Compare(a.K, b.K) })
	return wire.BAC{BID: c.BID, E: ep.E, M: c.M, RA: c.RA, Sigs: keep[:ep.T]}, nil
}

// VerifyBAC checks eq:threshold-condition for a BAC against the current epoch.
func VerifyBAC(ep ledger.Epoch, bac wire.BAC) error {
	if bac.E != ep.E {
		return ErrBAC
	}
	ca := wire.AuthCommit(bac.BID, bac.E, bac.M, bac.RA)
	seen := map[uint64]bool{}
	for _, a := range bac.Sigs {
		if !seen[a.K] && validApproval(ep, ca, a) {
			seen[a.K] = true
		}
	}
	if len(seen) < ep.T {
		return ErrBAC
	}
	return nil
}

// MembershipProof is μ_{i,r}^A for item i under R_r^A (eq:batch-membership).
func MembershipProof(c Commitment, i int) (merkle.Proof, error) { return c.Tree.Prove([]int{i}) }

// VerifyMembership checks eq:batch-membership: VR_i is a member of the authorized set.
func VerifyMembership(bac wire.BAC, vr wire.VR, p merkle.Proof) bool {
	return uint64(p.N) == bac.M && merkle.Verify(bac.RA, p, []wire.Digest{wire.BatchLeaf(vr)})
}
