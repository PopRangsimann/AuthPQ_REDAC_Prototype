package roles

import (
	"authpq-redac/internal/protocol/wire"
)

// Peer is a committee member as the VPS and a round's coordinator reach it: in this process
// (LocalPeer) or over the network (rpc.RemotePeer).
type Peer interface {
	// Receive delivers (VR_i, VE_i) (Phase 2 Step 4).
	Receive(v wire.Validated) error
	// Review checks a proposal (Phase 3 Step 2 and the spot checks) and returns C_r^A. If a
	// spot check finds valid evidence it returns the evidence and ErrEvidence.
	Review(snap wire.Snapshot) (wire.Digest, *Evidence, error)
	// Approve signs C_r^A once Δ_S has passed (Phase 3 Step 4).
	Approve(ca wire.Digest) (wire.Approval, error)
	// Contribute verifies the transition, computes the adaptation share and submits it to the
	// ledger from the member's own account (Phase 4 Step 3).
	Contribute(out wire.AuthOutput, t wire.Transition) error
	// Claim marks requests covered by a BAC as in flight, so later rounds do not propose them.
	Claim(rids []wire.Digest) error
	// Release returns in-flight requests that their round did not finalize to the pending set.
	Release(rids []wire.Digest) error
	// Forget drops finalized requests and requests sent back for revalidation.
	Forget(rids []wire.Digest) error
	// Exclude drops a request for which valid evidence was seen.
	Exclude(rid wire.Digest) error
}

// LocalPeer is a member in this process.
type LocalPeer struct{ M *Member }

func (p LocalPeer) Receive(v wire.Validated) error { p.M.Receive(v); return nil }

func (p LocalPeer) Review(snap wire.Snapshot) (wire.Digest, *Evidence, error) {
	c, ev, err := p.M.Review(snap, nil)
	return c.CA, ev, err
}

func (p LocalPeer) Approve(ca wire.Digest) (wire.Approval, error) { return p.M.ApproveCA(ca) }

func (p LocalPeer) Contribute(out wire.AuthOutput, t wire.Transition) error {
	sh, err := p.M.Contribute(out, t)
	if err != nil {
		return err
	}
	return p.M.L.SubmitShare(t.B, t.CT, sh) // a rejected share is kept on the ledger as evidence
}

func (p LocalPeer) Claim(rids []wire.Digest) error { p.M.Claim(rids); return nil }

func (p LocalPeer) Release(rids []wire.Digest) error { p.M.Release(rids); return nil }

func (p LocalPeer) Forget(rids []wire.Digest) error { p.M.Forget(rids); return nil }

func (p LocalPeer) Exclude(rid wire.Digest) error { p.M.Exclude(rid); return nil }

var _ Peer = LocalPeer{}
