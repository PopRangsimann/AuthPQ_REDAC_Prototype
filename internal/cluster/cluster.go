// Package cluster runs every AuthPQ-REDAC role in one process (milestone M3), over the
// in-memory ledger or, through a Backend, over the Besu network (M4). It is used by the
// protocol and attack tests and for the first pilot measurements; M5 replaces the direct
// calls with network transport between processes.
package cluster

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"sync"
	"time"

	"authpq-redac/internal/clock"
	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/ledger/memory"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase1"
	"authpq-redac/internal/protocol/phase3"
	"authpq-redac/internal/protocol/phase4"
	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/roles"
	"authpq-redac/internal/sidecar"
)

// Options configure a cluster. Every value comes from the caller's configuration.
type Options struct {
	Cfg    config.Protocol
	Scheme *pqch.Scheme
	Clk    clock.Clock
	Wait   func(time.Duration) // lets Δ_S pass: time.Sleep, or a manual clock's Advance
	Rnd    io.Reader           // randomness source (seeded for reproducible runs)
	Epoch  uint64

	// Backend opens the ledger the cluster runs on; nil means the in-memory ledger (Memory).
	Backend func(Options) (Backend, error)
}

// Backend is the ledger a cluster runs on.
type Backend struct {
	L        ledger.Ledger   // consortium client: registrations, anchoring, and reads
	Members  []ledger.Ledger // Members[k-1] sends member k's transactions (locks, shares)
	Sidecars []payload.Store // payload stores of the ledger's verification sidecars, kept current by the backend

	Publish       func(ep ledger.Epoch) error // publishes the dealer output before the epoch is registered (may be nil)
	PayloadErrors func() []error              // payload replacement errors inside the backend (may be nil)
	Close         func()                      // releases the backend (may be nil)
}

// Memory is the in-memory backend: one ledger that every role writes to directly, with one
// verification sidecar store.
func Memory(o Options) (Backend, error) {
	store := payload.NewMemory()
	l := memory.New(o.Clk, sidecar.Verifier{S: o.Scheme, Staged: store}, o.Scheme, o.Cfg.LockTimeout.D())
	var mu sync.Mutex
	var errs []error
	h := phase4.ReplacePayload(store)
	l.Subscribe(func(f ledger.Finalized) {
		if err := h(f); err != nil {
			mu.Lock()
			errs = append(errs, err)
			mu.Unlock()
		}
	})
	members := make([]ledger.Ledger, o.Cfg.N)
	for i := range members {
		members[i] = l
	}
	return Backend{L: l, Members: members, Sidecars: []payload.Store{store},
		PayloadErrors: func() []error { mu.Lock(); defer mu.Unlock(); return append([]error(nil), errs...) }}, nil
}

// Cluster is one in-process deployment.
type Cluster struct {
	O       Options
	B       Backend
	L       ledger.Ledger // B.L
	Ep      ledger.Epoch
	VPS     *roles.VPS
	Issuer  roles.Issuer
	Members []*roles.Member
	Stores  []payload.Store // Stores[k-1] is member k's; the rest are the ledger sidecars'

	mu       sync.Mutex
	policies map[string]wire.Policy
	round    uint64
	arrivals []time.Time
	nextB    uint64
	payErrs  []error
}

func polKey(pid string, pv uint64) string { return fmt.Sprintf("%s\x00%d", pid, pv) }

// New sets up the committee (Phase 1 Step 1), the ledger, the VPS and the issuer.
func New(o Options) (*Cluster, error) {
	if err := o.Cfg.Validate(); err != nil {
		return nil, err
	}
	c := &Cluster{O: o, policies: map[string]wire.Policy{}}
	open := o.Backend
	if open == nil {
		open = Memory
	}
	be, err := open(o)
	if err != nil {
		return nil, err
	}
	if len(be.Members) != o.Cfg.N {
		return nil, fmt.Errorf("cluster: backend has %d member clients, want %d", len(be.Members), o.Cfg.N)
	}
	c.B, c.L = be, be.L
	for range o.Cfg.N {
		c.Stores = append(c.Stores, payload.NewMemory())
	}
	c.Stores = append(c.Stores, be.Sidecars...)

	pks := make([]sig.PublicKey, o.Cfg.N)
	sks := make([]sig.PrivateKey, o.Cfg.N)
	for i := range pks {
		pk, sk, err := phase1.KeyGen(o.Rnd)
		if err != nil {
			return nil, err
		}
		pks[i], sks[i] = pk, sk
	}
	ep, shares, err := phase1.DistSetup(o.Scheme, pks, o.Cfg.T, o.Epoch, o.Rnd)
	if err != nil {
		return nil, err
	}
	if be.Publish != nil {
		if err := be.Publish(ep); err != nil {
			return nil, err
		}
	}
	if err := c.L.RegisterEpoch(ep); err != nil {
		return nil, err
	}
	c.Ep = ep

	vpk, vsk, err := phase1.KeyGen(o.Rnd)
	if err != nil {
		return nil, err
	}
	ipk, isk, err := phase1.KeyGen(o.Rnd)
	if err != nil {
		return nil, err
	}
	c.Issuer = roles.Issuer{ID: "issuer", SK: isk}
	if err := c.L.RegisterKey("vps", vpk); err != nil {
		return nil, err
	}
	if err := c.L.RegisterKey(c.Issuer.ID, ipk); err != nil {
		return nil, err
	}
	c.VPS = roles.NewVPS("vps", vsk, vpk, c.L, o.Cfg, c.Policy, c.Stores, o.Clk)
	for i := range o.Cfg.N {
		rnd, err := subStream(o.Rnd)
		if err != nil {
			return nil, err
		}
		c.Members = append(c.Members, &roles.Member{
			K: uint64(i + 1), SK: sks[i], Share: shares[i], S: o.Scheme, L: be.Members[i], VPSPK: vpk,
			Pols: c.Policy, Cfg: o.Cfg, Store: c.Stores[i], Rnd: rnd, Clk: o.Clk,
		})
	}
	for _, s := range c.Stores[:o.Cfg.N] { // the backend keeps its sidecars' stores current
		h := phase4.ReplacePayload(s)
		c.L.Subscribe(func(f ledger.Finalized) {
			if err := h(f); err != nil {
				c.mu.Lock()
				c.payErrs = append(c.payErrs, err)
				c.mu.Unlock()
			}
		})
	}
	return c, nil
}

// RegisterEpoch publishes and registers a new epoch (after resharing) and makes it the
// cluster's current one.
func (c *Cluster) RegisterEpoch(ep ledger.Epoch) error {
	if c.B.Publish != nil {
		if err := c.B.Publish(ep); err != nil {
			return err
		}
	}
	if err := c.L.RegisterEpoch(ep); err != nil {
		return err
	}
	c.mu.Lock()
	c.Ep = ep
	c.mu.Unlock()
	return nil
}

// Policy is the policy directory (phase2.Policies).
func (c *Cluster) Policy(pid string, pv uint64) (wire.Policy, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.policies[polKey(pid, pv)]
	return p, ok
}

// AddPolicy registers a policy (Phase 1 Step 2).
func (c *Cluster) AddPolicy(p wire.Policy) error {
	if err := phase1.RegisterPolicy(c.L, p); err != nil {
		return err
	}
	c.mu.Lock()
	c.policies[polKey(p.PID, p.Version)] = p
	c.mu.Unlock()
	return nil
}

// AddRequester registers a requester key and issues its credential.
func (c *Cluster) AddRequester(id string, attrs []wire.Attr) (sig.PrivateKey, wire.Credential, error) {
	pk, sk, err := phase1.KeyGen(c.O.Rnd)
	if err != nil {
		return sig.PrivateKey{}, wire.Credential{}, err
	}
	if err := c.L.RegisterKey(id, pk); err != nil {
		return sig.PrivateKey{}, wire.Credential{}, err
	}
	cred, err := c.Issuer.Issue(id, attrs)
	return sk, cred, err
}

// AddBatch commits and anchors one batch of transactions (Phase 1 Steps 3-4).
func (c *Cluster) AddBatch(txs []phase1.Committed) (uint64, error) {
	c.mu.Lock()
	b := c.nextB
	c.nextB++
	c.mu.Unlock()
	st, anc, err := phase1.CommitBatch(c.O.Scheme, c.Ep, b, txs, c.O.Rnd)
	if err != nil {
		return 0, err
	}
	return b, phase1.Anchor(c.L, st, anc, txs, c.Stores)
}

// Submit runs Phase 2 for one request and broadcasts (VR_i, VE_i) to every member.
func (c *Cluster) Submit(sr wire.SignedRequest, content payload.Content, cred wire.Credential) (wire.Validated, time.Duration, error) {
	v, d, err := c.VPS.Handle(sr, content, cred)
	if err != nil {
		return v, d, err
	}
	c.Broadcast(v)
	return v, d, nil
}

// Broadcast delivers (VR_i, VE_i) to every member and records the arrival.
func (c *Cluster) Broadcast(v wire.Validated) {
	for _, m := range c.Members {
		m.Receive(v)
	}
	c.mu.Lock()
	c.arrivals = append(c.arrivals, c.O.Clk.Now())
	c.mu.Unlock()
}

// PayloadErrors returns errors from payload replacement after finalization.
func (c *Cluster) PayloadErrors() []error {
	c.mu.Lock()
	out := append([]error(nil), c.payErrs...)
	c.mu.Unlock()
	if c.B.PayloadErrors != nil {
		out = append(out, c.B.PayloadErrors()...)
	}
	return out
}

// Close releases the backend.
func (c *Cluster) Close() {
	if c.B.Close != nil {
		c.B.Close()
	}
}

// Timings of one round's phases (wall clock, in this process).
type Timings struct {
	Propose time.Duration // coordinator: candidate checks and selection
	Review  time.Duration // slowest member: snapshot checks and spot checks
	BAC     time.Duration // approvals and BAC formation
	Execute time.Duration // Phase 4 for all batches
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

func (c *Cluster) nextRound() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.round
	c.round++
	return r
}

func (c *Cluster) rate(now time.Time) float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return phase3.ArrivalRate(c.arrivals, now, c.O.Cfg.WLambda.D())
}

// Authorize runs Phase 3 for one round: proposal by the round's coordinator, review and spot
// checks by every member in parallel, the window Δ_S, approvals and the BAC.
func (c *Cluster) Authorize() (RoundResult, error) {
	r := c.nextRound()
	k := phase3.CoordinatorForRound(r, c.O.Cfg.N)
	res := RoundResult{Round: r, Coordinator: k, Bindings: map[wire.Digest]wire.Digest{}}
	coord := c.Members[k-1]

	start := time.Now()
	h := c.L.Height()
	now := c.O.Clk.Now()
	e := c.L.Epoch().E
	pending := coord.Pending()
	_, eligible, bad := phase3.ProposeSnapshot(c.L, c.VPS.PK, e, r, h, pending, len(pending))
	if len(bad) > 0 { // stale, revoked or otherwise ineligible: back to the requester for revalidation
		res.Dropped = bad
		for _, m := range c.Members {
			m.Forget(bad)
		}
		for _, st := range c.Stores {
			for _, rid := range bad {
				st.Unstage(rid)
			}
		}
	}
	overdue := 0
	var oldest time.Duration
	blockTS := c.L.BlockTime(h)
	for _, v := range eligible {
		if phase3.Overdue(v.VE.SR.R.TS, blockTS, c.O.Cfg) {
			overdue++
		}
		oldest = max(oldest, now.Sub(time.Unix(0, v.VE.SR.R.TS)))
	}
	m, ready := phase3.BatchSize(len(eligible), overdue, c.rate(now), oldest, c.O.Cfg)
	if !ready {
		return res, ErrNotReady
	}
	sel := phase3.Select(eligible, m)
	snap := wire.Snapshot{E: e, Round: r, H: h, Items: make([]wire.VR, len(sel))}
	for i, v := range sel {
		snap.Items[i] = v.VR
	}
	res.T.Propose = time.Since(start)

	coms := make([]phase3.Commitment, len(c.Members))
	errs := make([]error, len(c.Members))
	evs := make([]*roles.Evidence, len(c.Members))
	durs := make([]time.Duration, len(c.Members))
	var wg sync.WaitGroup
	for i, mb := range c.Members {
		wg.Go(func() {
			t0 := time.Now()
			coms[i], evs[i], errs[i] = mb.Review(snap, nil)
			durs[i] = time.Since(t0)
		})
	}
	wg.Wait()
	for i := range c.Members {
		res.T.Review = max(res.T.Review, durs[i])
		if evs[i] != nil {
			res.Evidence = append(res.Evidence, *evs[i])
		}
	}
	if len(res.Evidence) > 0 { // evidence is broadcast: nobody approves, the request is dropped
		for _, ev := range res.Evidence {
			for _, mb := range c.Members {
				mb.Exclude(ev.V.VR.RID)
			}
		}
		return res, roles.ErrEvidence
	}

	c.O.Wait(c.O.Cfg.DeltaS.D())

	start = time.Now()
	// Members sign in parallel, as they would on their own machines.
	as := make([]wire.Approval, len(c.Members))
	aerr := make([]error, len(c.Members))
	for i, mb := range c.Members {
		if errs[i] != nil {
			aerr[i] = errs[i]
			continue
		}
		wg.Go(func() { as[i], aerr[i] = mb.Approve(coms[i]) })
	}
	wg.Wait()
	var approvals []wire.Approval
	var com phase3.Commitment
	for i := range c.Members {
		if aerr[i] == nil {
			approvals = append(approvals, as[i])
			com = coms[i]
		}
	}
	bac, err := phase3.BuildBAC(c.L.Epoch(), com, approvals)
	if err != nil {
		return res, err
	}
	res.Out, err = phase3.Output(snap, bac, com)
	res.T.BAC = time.Since(start)
	return res, err
}

// Execute runs Phase 4 for an authorization output, with member k as executor.
func (c *Cluster) Execute(res *RoundResult) error {
	start := time.Now()
	defer func() { res.T.Execute = time.Since(start) }()
	exec := c.Members[res.Coordinator-1]
	ep := c.L.Epoch()
	x, rej, err := phase4.Admit(c.L, ep, res.Out, exec.Held, exec.Store)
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
		wg.Go(func() { errs[i] = c.executeBatch(&outs[i], exec, ep, b, parts[b]) })
	}
	wg.Wait()
	for i, b := range bs { // merged in batch order, so results do not depend on scheduling
		if errs[i] != nil {
			return fmt.Errorf("batch %d: %w", b, errs[i])
		}
		o := outs[i]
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
		for _, s := range c.Stores {
			s.Unstage(rj.RID)
		}
	}
	for _, m := range c.Members {
		m.Forget(drop)
		m.Forget(res.Executed)
	}
	return nil
}

func (c *Cluster) executeBatch(res *RoundResult, exec *roles.Member, ep ledger.Epoch, b uint64, items []wire.Validated) error {
	t, err := phase4.BuildTransition(c.L, res.Out.BAC, b, items)
	if err != nil {
		return err
	}
	if _, err := phase4.Lock(exec.L, t, fmt.Sprintf("member-%d", exec.K)); err != nil {
		if !errors.Is(err, ledger.ErrVersion) {
			for _, v := range items { // lock held by another transition: retry in a later round
				res.Deferred = append(res.Deferred, v.VR.RID)
			}
			return nil
		}
		var rej []phase4.Rejection
		t, items, rej, err = phase4.Rebase(c.L, res.Out.BAC, b, items, exec.Store)
		res.Rejected = append(res.Rejected, rej...)
		if err != nil || len(items) == 0 {
			return err
		}
		if _, err := phase4.Lock(exec.L, t, fmt.Sprintf("member-%d", exec.K)); err != nil {
			return err
		}
	}
	// Each member verifies, computes and submits its share from its own account, in parallel.
	var wg sync.WaitGroup
	for _, mb := range c.Members {
		wg.Go(func() {
			if sh, err := mb.Contribute(res.Out, t); err == nil {
				_ = mb.L.SubmitShare(b, t.CT, sh) // a rejected share is kept as evidence
			}
		})
	}
	wg.Wait()
	_, anc, err := c.L.Batch(b)
	if err != nil {
		return err
	}
	rNew, err := phase4.Combine(c.O.Scheme, ep, anc, t, c.L.Shares(b, t.CT))
	if err != nil {
		return err
	}
	res.Adaptations++
	if err := phase4.Finalize(exec.L, t, res.Out.BAC, rNew); err != nil {
		return err
	}
	for _, v := range items {
		res.Executed = append(res.Executed, v.VR.RID)
		res.Bindings[v.VR.RID] = phase4.ExecutionBinding(v.VR, t)
	}
	return nil
}

// Round runs Authorize then Execute.
func (c *Cluster) Round() (RoundResult, error) {
	res, err := c.Authorize()
	if err != nil {
		return res, err
	}
	return res, c.Execute(&res)
}

// subStream returns an independent random stream seeded from rnd (ChaCha8), so that members
// running in parallel each have their own private randomness.
func subStream(rnd io.Reader) (io.Reader, error) {
	var seed [chachaSeed]byte
	if _, err := io.ReadFull(rnd, seed[:]); err != nil {
		return nil, err
	}
	return rand.NewChaCha8(seed), nil
}

// chachaSeed is the ChaCha8 seed length.
// Source: math/rand/v2.NewChaCha8 takes a [32]byte seed.
const chachaSeed = 32
