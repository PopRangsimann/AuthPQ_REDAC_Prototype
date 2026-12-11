// Phase 2, Step 2 — Authenticated State and Policy Validation.
//
// Paper: eq:tx-state, eq:state-check, eq:policy-check, eq:zk-statement and eq:zk-verify (not used, D2)

package phase2

import (
	"errors"

	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/protocol/wire"
)

var (
	ErrState      = errors.New("phase2: transaction state does not verify against MR_b")
	ErrContext    = errors.New("phase2: recorded fields do not hash to I_i")
	ErrPolicy     = errors.New("phase2: policy commitment mismatch")
	ErrNotPermit  = errors.New("phase2: operation not permitted by the policy")
	ErrCredential = errors.New("phase2: credential invalid")
)

// TxState is S_i = (I_i, D_i, b, pos_i, MR_b, v_b, e_i) (eq:tx-state) at height H, with the
// Merkle proof of L_i.
type TxState struct {
	Rec   ledger.TxRecord
	I     wire.Digest
	St    wire.BatchState
	Proof merkle.Proof
	H     uint64
}

// ResolveState resolves TID_i against the finalized state at height h and checks
// eq:state-check.
func ResolveState(l ledger.Ledger, tid string, h uint64) (TxState, error) {
	rec, err := l.TxAt(tid, h)
	if err != nil {
		return TxState{}, err
	}
	st, err := l.BatchAt(rec.B, h)
	if err != nil {
		return TxState{}, err
	}
	p, leaves, err := l.Prove(rec.B, []int{int(rec.Pos)}, h)
	if err != nil {
		return TxState{}, err
	}
	i := rec.Ctx.I()
	leaf := wire.Leaf(i, rec.D)
	if leaves[0] != leaf || !merkle.Verify(st.MR, p, []wire.Digest{leaf}) {
		return TxState{}, ErrState
	}
	return TxState{Rec: rec, I: i, St: st, Proof: p, H: h}, nil
}

// Policies looks up a policy document P by (PID, pv).
type Policies func(pid string, pv uint64) (wire.Policy, bool)

// CheckPolicy checks that the recorded fields hash to I_i, the policy commitment
// (eq:policy-check, CP_i from the ledger registry), the requester's credential, and that op_i
// is permitted. Policies are evaluated directly (decision D2).
func CheckPolicy(l ledger.Ledger, ctx wire.TxContext, i wire.Digest, pols Policies, r wire.Request, cred wire.Credential) (wire.Digest, error) {
	if ctx.I() != i {
		return wire.Digest{}, ErrContext
	}
	cp, ok := l.PolicyCommit(ctx.PID, ctx.PV)
	if !ok || cp != ctx.CP {
		return wire.Digest{}, ErrPolicy
	}
	pol, ok := pols(ctx.PID, ctx.PV)
	if !ok || pol.PID != ctx.PID || pol.Version != ctx.PV || pol.Commit() != cp {
		return wire.Digest{}, ErrPolicy
	}
	ipk, ok := l.Key(cred.Issuer)
	if cred.Subject != r.AU || !ok {
		return wire.Digest{}, ErrCredential
	}
	cd := cred.Digest()
	if !sig.Verify(ipk, cd[:], cred.Sig) {
		return wire.Digest{}, ErrCredential
	}
	if !pol.Permits(r.Op, cred.Attrs) {
		return wire.Digest{}, ErrNotPermit
	}
	return cp, nil
}
