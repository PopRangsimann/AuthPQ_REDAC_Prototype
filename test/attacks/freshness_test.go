package attacks

import (
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"authpq-redac/internal/cluster"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase2"
	"authpq-redac/internal/protocol/phase3"
	"authpq-redac/internal/protocol/phase4"
	"authpq-redac/internal/protocol/wire"
)

// Freshness, replay and deletion.

func TestReplayAndWindow(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 4)
	sr, c := f.request(0, f.tids[0][0], "x")
	if _, _, err := f.c.Submit(sr, c, f.rq[0].cred); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.c.Submit(sr, c, f.rq[0].cred); !errors.Is(err, phase2.ErrReplay) {
		t.Fatalf("replayed request: %v", err)
	}
	old, c2 := f.request(0, f.tids[0][1], "x")
	f.clk.Advance(f.c.O.Cfg.WR.D() + time.Nanosecond)
	if _, _, err := f.c.Submit(old, c2, f.rq[0].cred); !errors.Is(err, phase2.ErrWindow) {
		t.Fatalf("request older than W_R: %v", err)
	}
	future, c3 := f.request(0, f.tids[0][2], "x")
	f.clk.Advance(-f.c.O.Cfg.DeltaClk.D() - time.Nanosecond) // the request now lies beyond ts_cur + δ_clk
	if _, _, err := f.c.Submit(future, c3, f.rq[0].cred); !errors.Is(err, phase2.ErrWindow) {
		t.Fatalf("request from the future: %v", err)
	}
	wrong, c4 := f.request(0, f.tids[0][3], "x")
	if _, _, err := f.c.Submit(wrong, c4, f.rq[1].cred); !errors.Is(err, phase2.ErrCredential) {
		t.Fatalf("another requester's credential: %v", err)
	}
}

func TestPolicyDeniesRequester(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 4)
	sr, c := f.request(0, f.tids[0][0], "x")
	guest, _ := f.c.Issuer.Issue(sr.R.AU, []wire.Attr{{Key: "role", Value: "guest"}})
	if _, _, err := f.c.Submit(sr, c, guest); !errors.Is(err, phase2.ErrNotPermit) {
		t.Fatalf("requester without the required attribute: %v", err)
	}
	c.M = []byte("not what D' commits to")
	sr2, _ := f.request(0, f.tids[0][1], "x")
	if _, _, err := f.c.Submit(sr2, c, f.rq[0].cred); !errors.Is(err, phase2.ErrPayload) {
		t.Fatalf("payload that does not open D': %v", err)
	}
}

func TestConflictingRequestsAndStaleAtPhase3(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 4)
	first, _ := f.submit(0, f.tids[0][0], "first")
	f.clk.Advance(time.Millisecond)
	second, _ := f.submit(1, f.tids[0][0], "second, same TID")
	res, err := f.c.Round()
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Executed) != 1 || res.Executed[0] != first.VR.RID {
		t.Fatalf("one request per TID, earliest first: executed %v", res.Executed)
	}
	// The second request was validated against the old content: the freshness gate stops it.
	if err := phase3.CheckCandidate(f.c.L, f.c.VPS.PK, second, f.c.L.Height()); !errors.Is(err, phase3.ErrStale) {
		t.Fatalf("stale request at Phase 3: %v", err)
	}
	if _, err := f.c.Authorize(); !errors.Is(err, cluster.ErrNotReady) {
		t.Fatalf("stale request proposed: %v", err)
	}
}

// TestRequestAheadOfReplicaStaysQueued: a member whose replica is behind the VPS's sees a
// request validated after a finalization it has not seen yet. The request is not stale: it
// is neither proposed nor sent back, and it is proposed once the replica has caught up
// (finding 49: dropping it lost the request, since no later finalization made the requester
// resubmit it).
func TestRequestAheadOfReplicaStaysQueued(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 4)
	f.submit(0, f.tids[0][0], "first")
	before := f.c.L.Height()
	if res, err := f.c.Round(); err != nil || len(res.Executed) != 1 {
		t.Fatalf("round 1: %v %v", err, res.Executed)
	}
	f.clk.Advance(time.Millisecond)
	next, _ := f.submit(1, f.tids[0][0], "second, validated after the first was finalized")
	pending := []wire.Validated{next}
	_, ok, bad := phase3.ProposeSnapshot(f.c.L, f.c.VPS.PK, next.VR.E, 2, before, pending, 1)
	if len(ok) != 0 || len(bad) != 0 {
		t.Fatalf("request ahead of the view at height %d: eligible %d, sent back %d; want neither", before, len(ok), len(bad))
	}
	if err := phase3.CheckCandidate(f.c.L, f.c.VPS.PK, next, before); !errors.Is(err, phase3.ErrAhead) {
		t.Fatalf("CheckCandidate at the old height: %v, want ErrAhead", err)
	}
	if _, ok, bad := phase3.ProposeSnapshot(f.c.L, f.c.VPS.PK, next.VR.E, 2, f.c.L.Height(), pending, 1); len(ok) != 1 || len(bad) != 0 {
		t.Fatalf("at the current height: eligible %d, sent back %d; want 1, 0", len(ok), len(bad))
	}
}

func TestStaleAtPhase4OtherLeavesStillExecute(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 8)
	a, _ := f.submit(0, f.tids[0][0], "A on X")
	b, _ := f.submit(0, f.tids[0][1], "B on Y, same batch")
	res1 := f.authorize()
	for _, m := range f.c.Members { // let a later round touch X first
		m.Forget([]wire.Digest{a.VR.RID, b.VR.RID})
	}
	f.submit(1, f.tids[0][0], "C on X")
	res2 := f.authorize()
	if err := f.c.Execute(&res2); err != nil || len(res2.Executed) != 1 {
		t.Fatalf("round 2: %v %v", err, res2.Executed)
	}
	for _, m := range f.c.Members {
		m.Receive(a)
		m.Receive(b)
	}
	if err := f.c.Execute(&res1); err != nil {
		t.Fatal(err)
	}
	if len(res1.Rejected) != 1 || res1.Rejected[0].RID != a.VR.RID || !errors.Is(res1.Rejected[0].Err, phase3.ErrStale) {
		t.Fatalf("stale request at Phase 4 not rejected: %+v", res1.Rejected)
	}
	if len(res1.Executed) != 1 || res1.Executed[0] != b.VR.RID {
		t.Fatalf("request on another leaf of the updated batch did not execute: %v", res1.Executed)
	}
}

func TestRevokedRequester(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 4)
	f.submit(0, f.tids[0][0], "x")
	if err := f.c.L.Revoke(f.rq[0].id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.c.Authorize(); !errors.Is(err, cluster.ErrNotReady) {
		t.Fatalf("revoked requester at Phase 3: %v", err)
	}

	g := newFixture(t, testCfg(4, 3, 0), 1, 4)
	g.submit(1, g.tids[0][0], "x")
	res := g.authorize()
	if err := g.c.L.Revoke(g.rq[1].id); err != nil {
		t.Fatal(err)
	}
	if err := g.c.Execute(&res); err != nil {
		t.Fatal(err)
	}
	if len(res.Executed) != 0 || len(res.Rejected) != 1 || !errors.Is(res.Rejected[0].Err, phase3.ErrRevoked) {
		t.Fatalf("revoked requester at Phase 4: executed %v rejected %+v", res.Executed, res.Rejected)
	}
}

func TestCensoringCoordinator(t *testing.T) {
	cfg := testCfg(4, 3, 0)
	now := time.Unix(1_700_000_000, 0)
	overdueRID, freshRID := wire.Digest{1}, wire.Digest{2}
	ts := map[wire.Digest]int64{
		overdueRID: now.Add(-cfg.TMax.D() - time.Second).UnixNano(),
		freshRID:   now.UnixNano(),
	}
	view := phase3.CensorshipView{
		ProposedAt: now, BlockTS: now, TS: func(r wire.Digest) int64 { return ts[r] },
		OverdueEligible: []wire.Digest{overdueRID},
		ForwardedAt:     map[wire.Digest]time.Time{overdueRID: now.Add(-cfg.DeltaNet.D())},
	}
	omits := wire.Snapshot{Items: []wire.VR{{RID: freshRID}}}
	if err := phase3.CheckCensorship(omits, view, cfg); !errors.Is(err, phase3.ErrCensorship) {
		t.Fatalf("snapshot omitting a forwarded overdue request: %v", err)
	}
	includes := wire.Snapshot{Items: []wire.VR{{RID: overdueRID}, {RID: freshRID}}}
	if err := phase3.CheckCensorship(includes, view, cfg); err != nil {
		t.Fatalf("fair snapshot refused: %v", err)
	}
	view.ForwardedAt[overdueRID] = now // forwarded too late to be required
	if err := phase3.CheckCensorship(omits, view, cfg); err != nil {
		t.Fatalf("request forwarded less than δ_net before the proposal must not be required: %v", err)
	}
	view.OverdueEligible = []wire.Digest{overdueRID, {3}, {4}}
	if err := phase3.CheckCensorship(wire.Snapshot{Items: []wire.VR{{RID: overdueRID}}}, view, cfg); !errors.Is(err, phase3.ErrCensorship) {
		t.Fatal("snapshot smaller than min(B_max, o_r) accepted")
	}
}

func TestStagedPayloadMissingOrMismatched(t *testing.T) {
	for _, mode := range []string{"missing", "mismatched"} {
		f := newFixture(t, testCfg(4, 3, 0), 1, 4)
		v, _ := f.submit(0, f.tids[0][0], "x")
		res := f.authorize()
		exec := f.c.Members[res.Coordinator-1]
		exec.Store.Unstage(v.VR.RID)
		if mode == "mismatched" {
			_ = exec.Store.Stage(v.VR.RID, payload.Content{M: []byte("other"), Rho: []byte("r")})
		}
		if err := f.c.Execute(&res); err != nil {
			t.Fatal(err)
		}
		if len(res.Executed) != 0 || len(res.Rejected) != 1 || !errors.Is(res.Rejected[0].Err, phase4.ErrStaged) {
			t.Fatalf("%s staged payload: executed %v rejected %+v", mode, res.Executed, res.Rejected)
		}
	}
}

func TestConcurrentTransitionsLockAndRebase(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 8)
	_, tr, _ := lockedTransition(t, f, 0)
	if _, err := f.c.Members[0].L.Lock(tr.B, tr.V, tr.CT, tr.MRNew, "second executor"); !errors.Is(err, ledger.ErrLocked) {
		t.Fatalf("second lock on a locked batch: %v", err)
	}
	// A round whose batch is locked by someone else does not execute on top of that lock. On a
	// ledger it cannot wait on (in memory) it defers its requests at once; on a chain it waits
	// up to the lock timeout, and since this lock is abandoned (fewer than t shares) it
	// expires it and executes, as Phase 4 Step 4 allows after the timeout.
	for _, m := range f.c.Members {
		m.Forget([]wire.Digest{tr.Tuples[0].RID})
	}
	f.submit(1, f.tids[0][3], "y")
	res := f.authorize()
	if err := f.c.Execute(&res); err != nil {
		t.Fatal(err)
	}
	switch {
	case len(res.Deferred) == 1 && len(res.Executed) == 0:
	case len(res.Executed) == 1 && len(res.Deferred) == 0:
		if st, _, _ := f.c.L.Batch(tr.B); st.V != tr.V+1 {
			t.Fatalf("executed after the abandoned lock, but batch version %d, want %d", st.V, tr.V+1)
		}
	default:
		t.Fatalf("locked batch: deferred %v executed %v", res.Deferred, res.Executed)
	}

	// Version moved on: the lock is refused with ErrVersion and the executor rebases.
	g := newFixture(t, testCfg(4, 3, 0), 1, 8)
	a, _ := g.submit(0, g.tids[0][0], "A")
	b, _ := g.submit(0, g.tids[0][1], "B")
	res1 := g.authorize()
	exec := g.c.Members[res1.Coordinator-1]
	x, _, _ := phase4.Admit(g.c.L, g.c.L.Epoch(), res1.Out, exec.Held, exec.Store)
	stale, _ := phase4.BuildTransition(g.c.L, res1.Out.BAC, 0, x)
	for _, m := range g.c.Members {
		m.Forget([]wire.Digest{a.VR.RID, b.VR.RID})
	}
	g.submit(1, g.tids[0][5], "C moves the batch version")
	res2 := g.authorize()
	if err := g.c.Execute(&res2); err != nil || len(res2.Executed) != 1 {
		t.Fatal(err)
	}
	if _, err := phase4.Lock(exec.L, stale, "executor"); !errors.Is(err, ledger.ErrVersion) {
		t.Fatalf("lock on an old version: %v", err)
	}
	tr2, keep, rej, err := phase4.Rebase(g.c.L, res1.Out.BAC, 0, x, exec.Store)
	if err != nil || len(keep) != 2 || len(rej) != 0 || tr2.V != stale.V+1 || tr2.CT == stale.CT {
		t.Fatalf("rebase: %v keep=%d rej=%d v=%d", err, len(keep), len(rej), tr2.V)
	}
	for _, m := range g.c.Members {
		m.Receive(a)
		m.Receive(b)
	}
	if err := g.c.Execute(&res1); err != nil || len(res1.Executed) != 2 {
		t.Fatalf("rebased execution: %v executed %v", err, res1.Executed)
	}
}

func TestLockExpiry(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 8)
	out, tr, _ := lockedTransition(t, f, 0)
	if err := f.c.L.Expire(tr.B); !errors.Is(err, ledger.ErrNotExpired) {
		t.Fatalf("expiry before the timeout: %v", err)
	}
	for _, m := range f.c.Members[:f.c.L.Epoch().T] {
		sh, _ := m.Contribute(out, tr)
		if err := m.L.SubmitShare(tr.B, tr.CT, sh); err != nil {
			t.Fatal(err)
		}
	}
	f.elapse(f.c.O.Cfg.LockTimeout.D())
	if err := f.c.L.Expire(tr.B); !errors.Is(err, ledger.ErrQuorumShares) {
		t.Fatalf("expiry with t verified shares: %v", err)
	}

	g := newFixture(t, testCfg(4, 3, 0), 1, 8)
	out, tr, _ = lockedTransition(t, g, 0)
	for _, m := range g.c.Members[:g.c.L.Epoch().T-1] {
		sh, _ := m.Contribute(out, tr)
		_ = m.L.SubmitShare(tr.B, tr.CT, sh)
	}
	g.elapse(g.c.O.Cfg.LockTimeout.D())
	if err := g.c.L.Expire(tr.B); err != nil {
		t.Fatalf("expiry with fewer than t shares: %v", err)
	}
	if _, err := phase4.Lock(g.c.Members[0].L, tr, "retry"); err != nil {
		t.Fatalf("lock after expiry: %v", err)
	}
}

func TestOldPayloadDeletedEverywhere(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 4)
	tid := f.tids[0][2]
	var olds []payload.Content
	for _, s := range f.localStores() {
		c, _ := s.Get(tid)
		olds = append(olds, c)
	}
	v, newC := f.submit(0, tid, "replacement")
	if _, err := f.c.Round(); err != nil {
		t.Fatal(err)
	}
	f.sync()
	for i, s := range f.localStores() {
		cur, _ := s.Get(tid)
		if string(cur.M) != string(newC.M) {
			t.Fatalf("store %d: not replaced", i)
		}
		for _, b := range append(olds[i].M, olds[i].Rho...) {
			if b != 0 {
				t.Fatalf("store %d: old content or randomness not erased", i)
			}
		}
		if _, ok := s.Staged(v.VR.RID); ok {
			t.Fatalf("store %d: staged copy kept after finalization", i)
		}
	}
}

// TestAbandonedLockReleased: an executor locks a batch and fails before recording t shares.
// Before the lock timeout the batch's requests stay claimed by its round (in flight) and are
// not proposed again; after it, the claim lapses, the next round's executor releases the lock
// (expire, Phase 4 Step 4) and finalizes the requests, and a round in which one batch fails
// still reports the batches that were finalized.
func TestAbandonedLockReleased(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 2, 8)
	_, tr, x := lockedTransition(t, f, 0) // batch 0 locked; its executor then "fails"
	f.submit(1, f.tids[1][2], "other batch")
	res := f.authorize()
	if err := f.c.Execute(&res); err != nil {
		t.Fatal(err)
	}
	if len(res.Executed) != 1 || res.Executed[0] == x[0].VR.RID {
		t.Fatalf("before the timeout: deferred %v executed %v", res.Deferred, res.Executed)
	}
	for _, it := range res.Out.Snapshot.Items {
		if it.RID == x[0].VR.RID {
			t.Fatal("a request claimed by a round still in flight was proposed again")
		}
	}
	f.elapse(f.c.O.Cfg.LockTimeout.D())
	res = f.authorize()
	if err := f.c.Execute(&res); err != nil {
		t.Fatal(err)
	}
	if len(res.Executed) != 1 || res.Executed[0] != x[0].VR.RID {
		t.Fatalf("after the timeout: executed %v deferred %v", res.Executed, res.Deferred)
	}
	if st, _, _ := f.c.L.Batch(tr.B); st.V != tr.V+1 {
		t.Fatalf("batch version %d, want %d", st.V, tr.V+1)
	}
}

// TestSendBackKeepsFinalizedPayload: a request whose transition landed on the ledger after
// its executor stopped waiting stays in the members' queues; the next coordinator finds it
// stale and sends it back. Its staged payload must not be deleted, since a store whose
// Replace has not yet run still needs it (plan §9.1 M8, finding 29). A request that is stale
// because another one changed the transaction is unstaged as before.
func TestSendBackKeepsFinalizedPayload(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 4)
	applied, ca := f.submit(0, f.tids[0][0], "applied")
	f.clk.Advance(time.Millisecond)
	loser, cl := f.submit(1, f.tids[0][0], "stale, same TID")
	if res, err := f.c.Round(); err != nil || len(res.Executed) != 1 || res.Executed[0] != applied.VR.RID {
		t.Fatalf("round: %v %v", err, res.Executed)
	}
	f.sync()
	// As if the finalize had not been seen: still queued, and one store's Replace still to run.
	st := f.localStores()[0]
	if err := st.Stage(applied.VR.RID, ca); err != nil {
		t.Fatal(err)
	}
	if err := st.Stage(loser.VR.RID, cl); err != nil {
		t.Fatal(err)
	}
	for _, m := range f.c.Members {
		m.Receive(applied)
	}
	if _, err := f.c.Authorize(); !errors.Is(err, cluster.ErrNotReady) {
		t.Fatalf("authorize: %v", err)
	}
	if _, ok := st.Staged(applied.VR.RID); !ok {
		t.Error("payload of a finalized request was unstaged when it was sent back")
	}
	if _, ok := st.Staged(loser.VR.RID); ok {
		t.Error("payload of a stale, never-finalized request was kept")
	}
}

// laggingReplica is a member's ledger replica that has not yet applied the newest lock: a
// lock appears only once the replica has applied the next block, which happens while a
// caller waits on it (WaitFor), as on a Besu replica one block behind the executor.
type laggingReplica struct {
	ledger.Ledger
	mu   sync.Mutex
	seen map[wire.Digest]bool // C^T of locks applied so far
	nb   uint64
}

func (r *laggingReplica) ActiveLock(b uint64) (ledger.Lock, bool) {
	lk, ok := r.Ledger.ActiveLock(b)
	r.mu.Lock()
	defer r.mu.Unlock()
	if !ok || !r.seen[lk.CT] {
		return ledger.Lock{}, false
	}
	return lk, true
}

func (r *laggingReplica) WaitFor(cond func() bool) error {
	r.mu.Lock()
	for b := range r.nb { // the next block arrives
		if lk, ok := r.Ledger.ActiveLock(b); ok {
			r.seen[lk.CT] = true
		}
	}
	r.mu.Unlock()
	if !cond() {
		return errors.New("laggingReplica: condition not reached")
	}
	return nil
}

// TestMemberCatchesUpBeforeContributing: a member whose replica has not yet applied the
// executor's lock must wait for it before checking the transition, not refuse its share
// (plan §9.1 M8, finding 30: refusals left batches locked until the lock timeout).
func TestMemberCatchesUpBeforeContributing(t *testing.T) {
	if os.Getenv(besuEnv) != "" {
		t.Skip("in-memory only: wraps the members' ledger to simulate a lagging replica")
	}
	const nBatches = 2
	f := newFixture(t, testCfg(4, 3, 0), nBatches, 4)
	for _, m := range f.c.Members {
		m.L = &laggingReplica{Ledger: m.L, seen: map[wire.Digest]bool{}, nb: nBatches}
	}
	f.submit(0, f.tids[0][0], "x")
	f.submit(1, f.tids[1][0], "y")
	res, err := f.c.Round()
	if err != nil || len(res.Executed) != 2 {
		t.Fatalf("round with lagging member replicas: %v, executed %v", err, res.Executed)
	}
}

// flakyNode is a ledger whose node answers "not found" to the first finalization, as a Besu
// node that is briefly behind the others does for a block it has (plan §9.1, finding 36). The
// next block (WaitFor) brings it back.
type flakyNode struct {
	ledger.Ledger
	mu    sync.Mutex
	fails int // finalizations still to fail
}

var errNodeBehind = errors.New("not found")

func (f *flakyNode) Finalize(req ledger.FinalizeRequest) error {
	f.mu.Lock()
	fail := f.fails > 0
	if fail {
		f.fails--
	}
	f.mu.Unlock()
	if fail {
		return errNodeBehind
	}
	return f.Ledger.Finalize(req)
}

func (f *flakyNode) WaitFor(func() bool) error { return nil } // the next block arrives

// TestFinalizeSurvivesNodeBehind: once t shares are recorded the lock stands until the
// transition is finalized (Phase 4 Step 4), so an executor that gave up on a transient node
// error left the batch locked for good and every later request on it deferred (pilot E3, 234
// stuck-lock events in one run). The executor must submit the finalization again.
func TestFinalizeSurvivesNodeBehind(t *testing.T) {
	if os.Getenv(besuEnv) != "" {
		t.Skip("in-memory only: wraps the members' ledger to simulate a node that is behind")
	}
	f := newFixture(t, testCfg(4, 3, 0), 1, 4)
	for _, m := range f.c.Members {
		m.L = &flakyNode{Ledger: m.L, fails: 1}
	}
	f.submit(0, f.tids[0][0], "x")
	res, err := f.c.Round()
	if err != nil || len(res.Executed) != 1 {
		t.Fatalf("round with a node behind at finalization: %v, executed %v", err, res.Executed)
	}
	if _, locked := f.c.Members[0].L.ActiveLock(0); locked {
		t.Fatal("batch still locked after the round")
	}
}
