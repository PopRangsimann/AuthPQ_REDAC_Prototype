// Package rpc puts the protocol's roles behind the transport (milestone M5): a server side that
// serves a local object, and a client side that implements the same interface for callers in
// other processes. Members (roles.Peer) and payload stores (payload.Store) are served here;
// the sidecars and the VPS follow the same pattern.
package rpc

import (
	"context"
	"sync"
	"time"

	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/ledger/besu"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase2"
	"authpq-redac/internal/protocol/phase3"
	"authpq-redac/internal/protocol/phase4"
	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/roles"
	"authpq-redac/internal/transport"
)

// Every sentinel error a remote call can return, so callers test them with errors.Is as they
// would in one process.
func init() {
	transport.RegisterErrors(
		ledger.ErrUnknown, ledger.ErrExists, ledger.ErrVersion, ledger.ErrLocked, ledger.ErrNoLock,
		ledger.ErrNotExpired, ledger.ErrQuorumShares, ledger.ErrNotMember, ledger.ErrDuplicate, ledger.ErrState,
		besu.ErrDiverged, besu.ErrData, pqch.ErrEncoding,
		merkle.ErrEmpty, merkle.ErrIndex, merkle.ErrProof, merkle.ErrMismatch,
		payload.ErrMissing, payload.ErrMismatch,
		roles.ErrNotReviewed, roles.ErrWindow, roles.ErrEvidence, roles.ErrInFlight,
		phase2.ErrSignature, phase2.ErrEpoch, phase2.ErrWindow, phase2.ErrReplay, phase2.ErrPayload,
		phase2.ErrUnknownAU, phase2.ErrState, phase2.ErrContext, phase2.ErrPolicy, phase2.ErrNotPermit,
		phase2.ErrCredential, phase2.ErrAVC,
		phase3.ErrCensorship, phase3.ErrAttestation, phase3.ErrAVC, phase3.ErrStale, phase3.ErrEpoch,
		phase3.ErrRevoked, phase3.ErrSnapshot, phase3.ErrReference, phase3.ErrUnheld, phase3.ErrBAC,
		phase4.ErrMembership, phase4.ErrUnheld, phase4.ErrStaged, phase4.ErrBinding, phase4.ErrCoalesce,
		phase4.ErrTransition, phase4.ErrShare, phase4.ErrShares, phase4.ErrFinalize,
	)
}

// Method names.
const (
	mReceive    = "member.receive"
	mOffer      = "member.offer"
	mSupply     = "member.supply"
	mReview     = "member.review"
	mApprove    = "member.approve"
	mContribute = "member.contribute"
	mForget     = "member.forget"
	mExclude    = "member.exclude"
	mClaim      = "member.claim"
	mRelease    = "member.release"

	sPut     = "store.put"
	sPutAll  = "store.put_all"
	sGet     = "store.get"
	sStage   = "store.stage"
	sStaged  = "store.staged"
	sUnstage = "store.unstage"
	sReplace = "store.replace"
)

// MethodReceive is the member method the VPS delivers validated requests to; a member
// process may serve it itself to react to arrivals.
const MethodReceive = mReceive

type none struct{}

// ---------------------------------------------------------------- members

type reviewResp struct {
	CA       wire.Digest
	Evidence *evidence
}

// evidence carries roles.Evidence; its error travels by name.
type evidence struct {
	V          wire.Validated
	Code, Text string
}

type contributeReq struct {
	Out wire.AuthOutput
	T   wire.Transition
}

// ServeMember registers member m's methods on s.
func ServeMember(s *transport.Server, m *roles.Member) {
	p := roles.LocalPeer{M: m}
	transport.Handle(s, mReceive, func(_ context.Context, v wire.Validated) (none, error) { return none{}, p.Receive(v) })
	transport.Handle(s, mOffer, func(_ context.Context, rids []wire.Digest) ([]wire.Digest, error) { return p.Offer(rids) })
	transport.Handle(s, mSupply, func(_ context.Context, v wire.Validated) (none, error) { return none{}, p.Supply(v) })
	transport.Handle(s, mReview, func(_ context.Context, snap wire.Snapshot) (reviewResp, error) {
		ca, ev, err := p.Review(snap)
		if ev != nil { // evidence is an answer, not a failure of the call
			return reviewResp{Evidence: &evidence{V: ev.V, Code: transport.ErrorCode(ev.Err), Text: ev.Err.Error()}}, nil
		}
		return reviewResp{CA: ca}, err
	})
	transport.Handle(s, mApprove, func(_ context.Context, ca wire.Digest) (wire.Approval, error) { return p.Approve(ca) })
	transport.Handle(s, mContribute, func(_ context.Context, r contributeReq) (none, error) {
		return none{}, p.Contribute(r.Out, r.T)
	})
	transport.Handle(s, mForget, func(_ context.Context, rids []wire.Digest) (none, error) { return none{}, p.Forget(rids) })
	transport.Handle(s, mExclude, func(_ context.Context, rid wire.Digest) (none, error) { return none{}, p.Exclude(rid) })
	transport.Handle(s, mClaim, func(_ context.Context, rids []wire.Digest) (none, error) { return none{}, p.Claim(rids) })
	transport.Handle(s, mRelease, func(_ context.Context, rids []wire.Digest) (none, error) { return none{}, p.Release(rids) })
}

// RemotePeer reaches a member served by ServeMember. Each call is bounded by Timeout.
type RemotePeer struct {
	C       *transport.Client
	Timeout time.Duration
}

func (p RemotePeer) call(method string, req, resp any) error {
	ctx, cancel := context.WithTimeout(context.Background(), p.Timeout)
	defer cancel()
	return p.C.Call(ctx, method, req, resp)
}

func (p RemotePeer) Receive(v wire.Validated) error { return p.call(mReceive, v, nil) }

func (p RemotePeer) Offer(rids []wire.Digest) ([]wire.Digest, error) {
	var missing []wire.Digest
	err := p.call(mOffer, rids, &missing)
	return missing, err
}

func (p RemotePeer) Supply(v wire.Validated) error { return p.call(mSupply, v, nil) }

func (p RemotePeer) Review(snap wire.Snapshot) (wire.Digest, *roles.Evidence, error) {
	var r reviewResp
	if err := p.call(mReview, snap, &r); err != nil {
		return wire.Digest{}, nil, err
	}
	if r.Evidence != nil {
		ev := &roles.Evidence{V: r.Evidence.V, Err: transport.RebuildError(mReview, r.Evidence.Code, r.Evidence.Text)}
		return wire.Digest{}, ev, roles.ErrEvidence
	}
	return r.CA, nil, nil
}

func (p RemotePeer) Approve(ca wire.Digest) (wire.Approval, error) {
	var a wire.Approval
	err := p.call(mApprove, ca, &a)
	return a, err
}

func (p RemotePeer) Contribute(out wire.AuthOutput, t wire.Transition) error {
	return p.call(mContribute, contributeReq{out, t}, nil)
}

func (p RemotePeer) Forget(rids []wire.Digest) error  { return p.call(mForget, rids, nil) }
func (p RemotePeer) Exclude(rid wire.Digest) error    { return p.call(mExclude, rid, nil) }
func (p RemotePeer) Claim(rids []wire.Digest) error   { return p.call(mClaim, rids, nil) }
func (p RemotePeer) Release(rids []wire.Digest) error { return p.call(mRelease, rids, nil) }

var _ roles.Peer = RemotePeer{}

// ---------------------------------------------------------------- payload stores

type putReq struct {
	TID string
	C   payload.Content
}

type stageReq struct {
	RID wire.Digest
	C   payload.Content
}

type found struct {
	C  payload.Content
	OK bool
}

type replaceReq struct {
	TID       string
	RID, DNew wire.Digest
}

// ServeStore registers store st's methods on s.
func ServeStore(s *transport.Server, st payload.Store) {
	transport.Handle(s, sPut, func(_ context.Context, r putReq) (none, error) { return none{}, st.Put(r.TID, r.C) })
	transport.Handle(s, sPutAll, func(_ context.Context, r []payload.Item) (none, error) { return none{}, st.PutAll(r) })
	transport.Handle(s, sGet, func(_ context.Context, tid string) (found, error) {
		c, ok := st.Get(tid)
		return found{c, ok}, nil
	})
	transport.Handle(s, sStage, func(_ context.Context, r stageReq) (none, error) { return none{}, st.Stage(r.RID, r.C) })
	transport.Handle(s, sStaged, func(_ context.Context, rid wire.Digest) (found, error) {
		c, ok := st.Staged(rid)
		return found{c, ok}, nil
	})
	transport.Handle(s, sUnstage, func(_ context.Context, rids []wire.Digest) (none, error) { st.Unstage(rids...); return none{}, nil })
	transport.Handle(s, sReplace, func(_ context.Context, r replaceReq) (none, error) {
		return none{}, st.Replace(r.TID, r.RID, r.DNew)
	})
}

// RemoteStore reaches a store served by ServeStore. Get, Staged and Unstage have no error
// result in payload.Store; a failed call is reported as "absent" and kept in Err.
type RemoteStore struct {
	C       *transport.Client
	Timeout time.Duration

	mu  sync.Mutex
	err error
}

func (r *RemoteStore) call(method string, req, resp any) error {
	ctx, cancel := context.WithTimeout(context.Background(), r.Timeout)
	defer cancel()
	return r.C.Call(ctx, method, req, resp)
}

func (r *RemoteStore) keep(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err == nil {
		r.err = err
	}
}

// Err returns the first failed call of a method without an error result.
func (r *RemoteStore) Err() error { r.mu.Lock(); defer r.mu.Unlock(); return r.err }

func (r *RemoteStore) Put(tid string, c payload.Content) error {
	return r.call(sPut, putReq{tid, c}, nil)
}

func (r *RemoteStore) PutAll(items []payload.Item) error { return r.call(sPutAll, items, nil) }

func (r *RemoteStore) Get(tid string) (payload.Content, bool) {
	var f found
	err := r.call(sGet, tid, &f)
	r.keep(err)
	return f.C, err == nil && f.OK
}

func (r *RemoteStore) Stage(rid wire.Digest, c payload.Content) error {
	return r.call(sStage, stageReq{rid, c}, nil)
}

func (r *RemoteStore) Staged(rid wire.Digest) (payload.Content, bool) {
	var f found
	err := r.call(sStaged, rid, &f)
	r.keep(err)
	return f.C, err == nil && f.OK
}

func (r *RemoteStore) Unstage(rids ...wire.Digest) {
	if len(rids) > 0 {
		r.keep(r.call(sUnstage, rids, nil))
	}
}

func (r *RemoteStore) Replace(tid string, rid, dNew wire.Digest) error {
	return r.call(sReplace, replaceReq{tid, rid, dNew}, nil)
}

var _ payload.Store = (*RemoteStore)(nil)
