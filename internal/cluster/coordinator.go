package cluster

import (
	"authpq-redac/internal/metrics"
	"errors"
	"fmt"
	"sync"
	"time"

	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase3"
	"authpq-redac/internal/protocol/phase4"
	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/roles"
)

// Timings of one round's phases (wall clock, at the coordinator).
type Timings struct {
	// Eligibility is the coordinator's work on its queue before any snapshot exists: the check
	// of every held request (CheckCandidate), which yields the eligible queue the batch-size
	// rule needs, and sending the ineligible ones back. It grows with the queue, not with m.
	// The paper's authorization latency starts after it, at the eligible snapshot (plan §6 E2).
	Eligibility time.Duration
	Queued      int           // requests held when the round started (the scan's input)
	Propose     time.Duration // coordinator: batch size, selection and its own commitment
	Review      time.Duration // slowest member: snapshot checks and spot checks (call included)
	// SpotWait is the Δ_S spot-check window the coordinator waits before collecting approvals
	// (members refuse to approve earlier). Reported apart from computation (plan §6 E2a).
	SpotWait time.Duration
	BAC      time.Duration // approvals and BAC formation
	Execute  time.Duration // Phase 4 for all batches
	// Phase 4 stages, the slowest batch of the round for each (batches run in parallel).
	Lock     time.Duration // lock transaction, mined
	Shares   time.Duration // t shares requested, computed and recorded on the chain
	Finalize time.Duration // Combine, attestations and the finalize transaction, mined
}

// RoundResult reports one round.
type RoundResult struct {
	Round       uint64
	Coordinator uint64
	Out         wire.AuthOutput
	Evidence    []roles.Evidence
	Executed    []wire.Digest // finalized RIDs
	Bindings    map[wire.Digest]wire.Digest
	Rejected    []phase4.Rejection
	Deferred    []wire.Digest // batch locked by someone else: retried in a later round
	Dropped     []wire.Digest // ineligible at the proposal (stale, revoked, …): sent back for revalidation
	Batches     int           // |Ω_r|
	Adaptations int           // PQCH Combine calls this round (eq:adapt-count)
	T           Timings
}

// ErrNotReady means the coordinator keeps waiting (eq:batchsize with q < B_min).
var ErrNotReady = errors.New("cluster: batch not ready")

// syncer is a ledger client whose reads can lag other writers (a chain replica): before
// reading what other members wrote, the coordinator brings it up to the chain's head.
type syncer interface{ Sync() error }

// waiter: see roles.Member; a replica that can wait for a condition on its own state.
type waiter interface{ WaitFor(cond func() bool) error }

// Coordinator is the round logic run by the round's coordinator C_{(r mod n)+1}, which is
// also the round's executor. It holds its own member state and reaches every member,
// itself included, through a Peer: the same code runs in one process or across processes.
type Coordinator struct {
	Self   *roles.Member
	Peers  []roles.Peer    // Peers[k-1] is member k
	Stores []payload.Store // every node's store, for unstaging requests sent back
	Scheme *pqch.Scheme
	Cfg    config.Protocol
	Wait   func(time.Duration) // lets Δ_S pass
}

func (co *Coordinator) l() ledger.Ledger { return co.Self.L }

// each runs f for every peer in parallel, as the members would on their own machines.
func (co *Coordinator) each(f func(i int, p roles.Peer)) {
	var wg sync.WaitGroup
	for i, p := range co.Peers {
		wg.Go(func() { f(i, p) })
	}
	wg.Wait()
}

// sendBack tells every member to forget requests and every node to drop their staged payloads.
func (co *Coordinator) sendBack(rids []wire.Digest, keep map[wire.Digest]bool) {
	if len(rids) == 0 {
		return
	}
	co.each(func(_ int, p roles.Peer) { _ = p.Forget(rids) })
	var drop []wire.Digest
	for _, rid := range rids {
		if !keep[rid] {
			drop = append(drop, rid)
		}
	}
	if len(drop) == 0 {
		return
	}
	// One call per store, all stores at once: sequentially, one call per request per store,
	// this took ~140 ms per sent-back request on the pilot (plan §9.1 M8).
	var wg sync.WaitGroup
	for _, st := range co.Stores {
		wg.Go(func() { st.Unstage(drop...) })
	}
	wg.Wait()
}

// keepStaged returns the sent-back requests whose staged payload must stay: those whose new
// commitment D' is already the transaction's current one (finalized; the store's Replace may
// not have run yet), and those whose batch is under an active lock (a finalize whose outcome
// the executor did not see may still land). Unstaging these would delete the only copy of
// the redacted content (plan §9.1 M8, finding 29). A payload kept for a request that is never
// finalized stays staged; the requester resubmits under a new RID.
func keepStaged(l ledger.Ledger, pending []wire.Validated, bad []wire.Digest) map[wire.Digest]bool {
	isBad := make(map[wire.Digest]bool, len(bad))
	for _, rid := range bad {
		isBad[rid] = true
	}
	keep := map[wire.Digest]bool{}
	for _, v := range pending {
		if !isBad[v.VR.RID] {
			continue
		}
		if rec, err := l.Tx(v.VE.SR.R.TID); err == nil && rec.D == v.VE.SR.R.DNew {
			keep[v.VR.RID] = true
			continue
		}
		if _, locked := l.ActiveLock(v.VR.B); locked {
			keep[v.VR.RID] = true
		}
	}
	return keep
}

// Authorize runs Phase 3 for round r: the proposal, review and spot checks by every member in
// parallel, the window Δ_S, approvals and the BAC.
func (co *Coordinator) Authorize(r uint64) (RoundResult, error) {
	l, self := co.l(), co.Self
	res := RoundResult{Round: r, Coordinator: self.K, Bindings: map[wire.Digest]wire.Digest{}}

	start := time.Now()
	h := l.Height()
	now := self.Clk.Now()
	e := l.Epoch().E
	pending := self.Pending()
	_, eligible, bad := phase3.ProposeSnapshot(l, self.VPSPK, e, r, h, pending, len(pending))
	if len(bad) > 0 { // stale, revoked or otherwise ineligible: back to the requester for revalidation
		res.Dropped = bad
		co.sendBack(bad, keepStaged(l, pending, bad))
	}
	// Up to here the coordinator works on the queue, before any snapshot exists.
	res.T.Eligibility, res.T.Queued = time.Since(start), len(pending)
	start = time.Now()
	overdue := 0
	var oldest time.Duration
	blockTS := l.BlockTime(h)
	for _, v := range phase3.Select(eligible, len(eligible)) { // o_r counts after the per-TID selection
		if phase3.Overdue(v.VE.SR.R.TS, blockTS, co.Cfg) {
			overdue++
		}
	}
	for _, v := range eligible {
		oldest = max(oldest, now.Sub(time.Unix(0, v.VE.SR.R.TS)))
	}
	m, ready := phase3.BatchSize(len(eligible), overdue, self.Rate(now, co.Cfg.WLambda.D()), oldest, co.Cfg)
	if !ready {
		return res, ErrNotReady
	}
	sel := phase3.Select(eligible, m)
	snap := wire.Snapshot{E: e, Round: r, H: h, Items: make([]wire.VR, len(sel))}
	for i, v := range sel {
		snap.Items[i] = v.VR
	}
	com, err := phase3.CommitAuthorization(snap)
	if err != nil {
		return res, err
	}
	res.T.Propose = time.Since(start)

	cas := make([]wire.Digest, len(co.Peers))
	errs := make([]error, len(co.Peers))
	evs := make([]*roles.Evidence, len(co.Peers))
	durs := make([]time.Duration, len(co.Peers))
	co.each(func(i int, p roles.Peer) {
		t0 := time.Now()
		cas[i], evs[i], errs[i] = p.Review(snap)
		if errors.Is(errs[i], phase3.ErrUnheld) { // the member obtains it from the coordinator (Step 2)
			if _, err := roles.SupplyMissing(p, sel, self.Clk); err != nil {
				errs[i] = errors.Join(errs[i], err)
			} else {
				cas[i], evs[i], errs[i] = p.Review(snap)
			}
		}
		durs[i] = time.Since(t0)
	})
	for i := range co.Peers {
		res.T.Review = max(res.T.Review, durs[i])
		if evs[i] != nil {
			res.Evidence = append(res.Evidence, *evs[i])
		}
	}
	if len(res.Evidence) > 0 { // evidence is broadcast: nobody approves, the request is dropped
		for _, ev := range res.Evidence {
			co.each(func(_ int, p roles.Peer) { _ = p.Exclude(ev.V.VR.RID) })
		}
		return res, roles.ErrEvidence
	}

	waitStart := time.Now()
	co.Wait(co.Cfg.DeltaS.D())
	res.T.SpotWait = time.Since(waitStart)

	start = time.Now()
	as := make([]wire.Approval, len(co.Peers))
	aerr := make([]error, len(co.Peers))
	co.each(func(i int, p roles.Peer) {
		switch {
		case errs[i] != nil:
			aerr[i] = errs[i]
		case cas[i] != com.CA: // the member committed to a different set: its signature would not count
			aerr[i] = phase3.ErrSnapshot
		default:
			as[i], aerr[i] = p.Approve(com.CA)
		}
	})
	var approvals []wire.Approval
	for i := range co.Peers {
		if aerr[i] == nil {
			approvals = append(approvals, as[i])
		}
	}
	bac, err := phase3.BuildBAC(l.Epoch(), com, approvals)
	if err != nil { // with the members' reasons (a censored request, a stale one, …)
		return res, errors.Join(append([]error{err}, aerr...)...)
	}
	res.Out, err = phase3.Output(snap, bac, com)
	res.T.BAC = time.Since(start)
	if err != nil {
		return res, err
	}
	// The BAC covers these requests: every member holds them back from later proposals until
	// this round's execution ends (Execute releases what it did not finalize).
	co.each(func(_ int, p roles.Peer) { _ = p.Claim(snapRIDs(snap)) })
	return res, nil
}

func snapRIDs(snap wire.Snapshot) []wire.Digest {
	out := make([]wire.Digest, len(snap.Items))
	for i, it := range snap.Items {
		out[i] = it.RID
	}
	return out
}

// release returns the snapshot's requests that this round neither finalized nor sent back to
// the pending set of every member, so a later round proposes them again.
func (co *Coordinator) release(res *RoundResult) {
	done := make(map[wire.Digest]bool, len(res.Executed)+len(res.Rejected))
	for _, rid := range res.Executed {
		done[rid] = true
	}
	for _, rj := range res.Rejected {
		done[rj.RID] = true
	}
	var back []wire.Digest
	for _, rid := range snapRIDs(res.Out.Snapshot) {
		if !done[rid] {
			back = append(back, rid)
		}
	}
	if len(back) > 0 {
		co.each(func(_ int, p roles.Peer) { _ = p.Release(back) })
	}
}

// Execute runs Phase 4 for an authorization output, with this coordinator as executor. When it
// ends, every request of the snapshot it did not finalize or reject is released to the queue.
func (co *Coordinator) Execute(res *RoundResult) error {
	start := time.Now()
	defer func() { res.T.Execute = time.Since(start) }()
	l, exec := co.l(), co.Self
	ep := l.Epoch()
	defer co.release(res)
	x, rej, err := phase4.Admit(l, ep, res.Out, exec.Held, exec.Store)
	if err != nil {
		return err
	}
	res.Rejected = append(res.Rejected, rej...)
	bs, parts := phase4.Partition(x)
	res.Batches = len(bs)
	// Batches are independent (one lock each), so the executor handles them in parallel; on
	// a blockchain this is what keeps a round from taking |Ω_r| sequential block intervals.
	outs := make([]RoundResult, len(bs))
	errs := make([]error, len(bs))
	var wg sync.WaitGroup
	for i, b := range bs {
		outs[i].Out, outs[i].Bindings = res.Out, map[wire.Digest]wire.Digest{}
		wg.Go(func() { errs[i] = co.executeTransitions(&outs[i], ep, b, parts[b]) })
	}
	wg.Wait()
	// Merged in batch order, so results do not depend on scheduling. A batch that failed does
	// not discard the others: their transitions are final on the ledger. The failed batch's
	// requests stay held and are proposed again in a later round.
	var failed []error
	for i, b := range bs {
		if errs[i] != nil {
			failed = append(failed, fmt.Errorf("batch %d: %w", b, errs[i]))
			continue
		}
		o := outs[i]
		res.T.Lock, res.T.Shares, res.T.Finalize = max(res.T.Lock, o.T.Lock), max(res.T.Shares, o.T.Shares),
			max(res.T.Finalize, o.T.Finalize)
		res.Executed = append(res.Executed, o.Executed...)
		res.Rejected = append(res.Rejected, o.Rejected...)
		res.Deferred = append(res.Deferred, o.Deferred...)
		res.Adaptations += o.Adaptations
		for k, v := range o.Bindings {
			res.Bindings[k] = v
		}
	}
	var drop []wire.Digest
	for _, rj := range res.Rejected {
		drop = append(drop, rj.RID)
	}
	co.sendBack(drop, nil) // rejected at execution: never part of a finalized transition
	if len(res.Executed) > 0 {
		co.each(func(_ int, p roles.Peer) { _ = p.Forget(res.Executed) })
	}
	return errors.Join(failed...)
}

// executeTransitions runs batch b's requests of the round: as one coalesced transition (the
// paper), or, in the A-NoCoalesce ablation, as one transition per request, one after another
// (each needs the batch's lock and the version the previous one produced).
func (co *Coordinator) executeTransitions(res *RoundResult, ep ledger.Epoch, b uint64, items []wire.Validated) error {
	if co.Cfg.Transitions != config.TransitionsPerRequest {
		return co.executeBatch(res, ep, b, items)
	}
	for _, v := range items {
		if err := co.executeBatch(res, ep, b, []wire.Validated{v}); err != nil {
			return err
		}
	}
	return nil
}

func (co *Coordinator) executeBatch(res *RoundResult, ep ledger.Epoch, b uint64, items []wire.Validated) error {
	l, exec := co.l(), co.Self
	holder := fmt.Sprintf("member-%d", exec.K)
	t, err := phase4.BuildTransition(l, res.Out.BAC, b, items)
	if err != nil {
		return fmt.Errorf("build transition: %w", err)
	}
	stage := time.Now()
	// Rounds overlap, so the batch may be locked by the transition of an earlier round that is
	// still collecting shares, or its version may have moved on. The executor waits for the
	// other transition to end and rebases onto the version it produced (the lock and version
	// check of Phase 4 Step 4), as often as needed within the lock timeout, the time the
	// protocol allows one transition; past it, the requests are deferred to a later round.
	deadline := time.Now().Add(co.Cfg.LockTimeout.D())
	w, canWait := l.(waiter)
	for {
		_, err = phase4.Lock(l, t, holder)
		if err == nil {
			break
		}
		switch {
		case errors.Is(err, ledger.ErrVersion):
		case errors.Is(err, ledger.ErrLocked):
			// A lock left by an executor that failed before recording t shares is released after
			// its timeout (Phase 4 Step 4), and the batch is locked again. Before the timeout, or
			// with t shares recorded, the lock stands.
			xerr := phase4.Expire(l, b)
			if xerr == nil {
				metrics.Expiries.Add(1)
				continue
			}
			if errors.Is(xerr, ledger.ErrQuorumShares) {
				metrics.StuckLocks.Add(1)
			}
			if !canWait || time.Now().After(deadline) {
				for _, v := range items { // lock still held: retry in a later round
					res.Deferred = append(res.Deferred, v.VR.RID)
				}
				return nil
			}
			metrics.LockWaits.Add(1)
			_ = w.WaitFor(func() bool { _, locked := l.ActiveLock(b); return !locked })
			if _, locked := l.ActiveLock(b); locked {
				continue // still held (the wait timed out): try to expire it, or wait again
			}
			// The other transition finalized (new version) or was expired (same version): rebase.
		default:
			return fmt.Errorf("lock: %w", err)
		}
		if errors.Is(err, ledger.ErrVersion) {
			// The chain holds a newer version than this replica built on: wait until the
			// replica has applied it, or the rebase repeats the stale state (plan §9.1 M8,
			// finding 31).
			if canWait {
				_ = w.WaitFor(func() bool {
					st, _, err := l.Batch(b)
					return err == nil && st.V != t.V
				})
			}
		}
		if time.Now().After(deadline) {
			for _, v := range items { // other rounds kept taking the batch first: a later round retries
				res.Deferred = append(res.Deferred, v.VR.RID)
			}
			return nil
		}
		metrics.Rebases.Add(1)
		var rej []phase4.Rejection
		t, items, rej, err = phase4.Rebase(l, res.Out.BAC, b, items, exec.Store)
		res.Rejected = append(res.Rejected, rej...)
		if err != nil || len(items) == 0 {
			return err
		}
	}
	res.T.Lock = time.Since(stage)
	stage = time.Now()
	if err := co.collectShares(l, res.Out, t, b); err != nil {
		return fmt.Errorf("shares: %w", err)
	}
	res.T.Shares = time.Since(stage)
	stage = time.Now()
	_, anc, err := l.Batch(b)
	if err != nil {
		return fmt.Errorf("read batch: %w", err)
	}
	rNew, err := phase4.Combine(co.Scheme, ep, anc, t, l.Shares(b, t.CT))
	if err != nil {
		return fmt.Errorf("combine: %w", err)
	}
	res.Adaptations++
	if err := co.finalize(l, t, res.Out.BAC, rNew); err != nil {
		return fmt.Errorf("finalize: %w", err)
	}
	res.T.Finalize = time.Since(stage)
	for _, v := range items {
		res.Executed = append(res.Executed, v.VR.RID)
		res.Bindings[v.VR.RID] = phase4.ExecutionBinding(v.VR, t)
	}
	return nil
}

// collectShares asks members for adaptation shares until t are accepted on the ledger (Phase
// 4 Step 3; decision of 2026-12-11: members stop at t, since t suffice to combine). It asks t
// members at a time, in member order starting with the coordinator itself, so the load
// rotates with the coordinator; a missing or rejected share is replaced by asking the next
// member. It fails only when every member has been asked.
func (co *Coordinator) collectShares(l ledger.Ledger, out wire.AuthOutput, t wire.Transition, b uint64) error {
	n, need := len(co.Peers), co.Cfg.T
	next := 0 // members asked so far, in order from the coordinator
	var refusals []error
	for {
		have := len(l.Shares(b, t.CT))
		if have >= need {
			return nil
		}
		ask := need - have
		if next+ask > n {
			return fmt.Errorf("cluster: %d of %d shares accepted after asking every member: %w", have, need,
				errors.Join(refusals...))
		}
		var wg sync.WaitGroup
		errs := make([]error, ask)
		for i := range ask {
			k := (int(co.Self.K)-1+next+i)%n + 1
			p := co.Peers[k-1]
			wg.Go(func() { // a failure shows as a missing share; its reason is kept for the error
				if err := p.Contribute(out, t); err != nil {
					errs[i] = fmt.Errorf("member %d: %w", k, err)
				}
			})
		}
		wg.Wait()
		refusals = append(refusals, errs...)
		next += ask
		if err := catchUp(l); err != nil {
			return err
		}
	}
}

// catchUp brings a replica up to its node's head. A node that is briefly behind the others can
// answer "not found" for a block or log it has (plan §9.1, finding 36), so a failed query is
// asked once more after the replica has applied the next block from its subscription.
func catchUp(l ledger.Ledger) error {
	s, ok := l.(syncer)
	if !ok {
		return nil
	}
	err := s.Sync()
	if err == nil {
		return nil
	}
	w, ok := l.(waiter)
	if !ok {
		return err
	}
	metrics.CatchUpRetries.Add(1)
	h := l.Height()
	if werr := w.WaitFor(func() bool { return l.Height() > h }); werr != nil {
		return errors.Join(err, werr)
	}
	return s.Sync()
}

// finalize submits the finalization, and submits it again after each new block while it fails
// for a reason other than the ledger's state (a lagging node answering "not found", a sidecar
// that has not yet applied the lock). Once t shares are recorded the lock stands until the
// transition is finalized (Phase 4 Step 4), so giving up would leave the batch locked for good.
// Finalization is permissionless and checked against the chain's state, so a repeat cannot
// finalize twice. Bound: the lock timeout, the time the protocol allows one transition to
// complete.
func (co *Coordinator) finalize(l ledger.Ledger, t wire.Transition, bac wire.BAC, rNew pqch.Randomness) error {
	deadline := time.Now().Add(co.Cfg.LockTimeout.D())
	for {
		err := phase4.Finalize(l, t, bac, rNew)
		if err == nil || errors.Is(err, ledger.ErrVersion) || errors.Is(err, ledger.ErrNoLock) ||
			errors.Is(err, ledger.ErrUnknown) || time.Now().After(deadline) {
			return err
		}
		w, ok := l.(waiter)
		if !ok {
			return err
		}
		metrics.FinalizeRetries.Add(1)
		h := l.Height()
		if werr := w.WaitFor(func() bool { return l.Height() > h }); werr != nil {
			return errors.Join(err, werr)
		}
	}
}
