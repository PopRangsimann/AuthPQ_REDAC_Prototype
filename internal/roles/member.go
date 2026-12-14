package roles

import (
	"authpq-redac/internal/metrics"
	"errors"
	"io"
	"sync"
	"time"

	"authpq-redac/internal/clock"
	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase2"
	"authpq-redac/internal/protocol/phase3"
	"authpq-redac/internal/protocol/phase4"
	"authpq-redac/internal/protocol/wire"
)

var (
	ErrNotReviewed = errors.New("member: snapshot not reviewed")
	ErrWindow      = errors.New("member: spot-check window Δ_S has not closed")
	ErrEvidence    = errors.New("member: spot check failed; evidence broadcast")
	ErrInFlight    = errors.New("member: snapshot repeats a request an earlier round is executing")
)

// Evidence is a spot-check failure: the request's VE_i, attributable to the VPS through α_i.
type Evidence struct {
	V   wire.Validated
	Err error
}

// Member is committee member C_k.
type Member struct {
	K      uint64
	SK     sig.PrivateKey
	Share  pqch.Share
	S      *pqch.Scheme
	L      ledger.Ledger
	VPSPK  sig.PublicKey
	Pols   phase2.Policies
	Cfg    config.Protocol
	Store  payload.Store
	Rnd    io.Reader // private randomness for spot-check sampling
	Clk    clock.Clock
	Honest func(op string) bool // nil = honest; tests make a member skip steps
	// Changed, if set, is called after the proposable queue grew back: requests released or
	// forgotten free their batches for the next proposal (a waiting coordinator re-checks).
	Changed func()

	mu       sync.Mutex
	held     map[wire.Digest]wire.Validated
	excluded map[wire.Digest]bool
	reviewed map[wire.Digest]time.Time // C_r^A → time the proposal was reviewed
	arrivals []time.Time               // when requests were received (for λ̂ as coordinator)
	// inFlight holds requests authorized by a BAC whose execution has not ended. Rounds
	// overlap (the paper: distinct batches are processed in parallel), so a later round must
	// neither propose them again nor touch their batches until their transition is final.
	inFlight map[wire.Digest]bool
}

func (m *Member) init() {
	if m.held == nil {
		m.held = map[wire.Digest]wire.Validated{}
		m.excluded = map[wire.Digest]bool{}
		m.reviewed = map[wire.Digest]time.Time{}
		m.inFlight = map[wire.Digest]bool{}
	}
}

func (m *Member) does(op string) bool { return m.Honest == nil || m.Honest(op) }

// Receive stores (VR_i, VE_i) from the VPS (Phase 2 Step 4).
func (m *Member) Receive(v wire.Validated) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	m.arrivals = append(m.arrivals, m.Clk.Now())
	if !m.excluded[v.VR.RID] {
		m.held[v.VR.RID] = v
	}
}

// Rate is the arrival-rate estimate λ̂ over window w at time now (Phase 3 Step 1), from the
// requests this member received. Arrivals older than the window are dropped.
func (m *Member) Rate(now time.Time, w time.Duration) float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	keep := m.arrivals[:0]
	for _, a := range m.arrivals {
		if !a.Before(now.Add(-w)) {
			keep = append(keep, a)
		}
	}
	m.arrivals = keep
	return phase3.ArrivalRate(m.arrivals, now, w)
}

// Held looks up a held request.
func (m *Member) Held(rid wire.Digest) (wire.Validated, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	v, ok := m.held[rid]
	return v, ok
}

// Pending returns the held requests a round may propose: not in flight, and not on a batch
// with a transition in flight (its lock and version check would turn them away).
func (m *Member) Pending() []wire.Validated {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	busy := map[uint64]bool{}
	for rid := range m.inFlight {
		if v, ok := m.held[rid]; ok {
			busy[v.VR.B] = true
		}
	}
	out := make([]wire.Validated, 0, len(m.held))
	for rid, v := range m.held {
		if !m.inFlight[rid] && !busy[v.VR.B] {
			out = append(out, v)
		}
	}
	return out
}

// Claim marks requests as in flight: a BAC authorized them and their execution has begun.
func (m *Member) Claim(rids []wire.Digest) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	for _, r := range rids {
		m.inFlight[r] = true
	}
}

// Release returns in-flight requests whose execution ended without finalizing them (their
// batch was locked or failed) to the queue, for a later round.
func (m *Member) Release(rids []wire.Digest) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	for _, r := range rids {
		delete(m.inFlight, r)
	}
	m.changed()
}

// Forget drops requests that were finalized, or that must be revalidated.
func (m *Member) Forget(rids []wire.Digest) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	for _, r := range rids {
		delete(m.held, r)
		delete(m.inFlight, r)
	}
	m.changed()
}

// changed calls Changed without blocking the caller, which holds m.mu.
func (m *Member) changed() {
	if m.Changed != nil {
		go m.Changed()
	}
}

// Exclude drops a request for which valid evidence was seen; it is never proposed again.
func (m *Member) Exclude(rid wire.Digest) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	m.excluded[rid] = true
	delete(m.held, rid)
}

// Review is the member's check of a proposal (Phase 3 Step 2, plus the spot checks of Phase 2
// Step 4). It records when the proposal was seen, which starts the window Δ_S.
func (m *Member) Review(snap wire.Snapshot, cv *phase3.CensorshipView) (phase3.Commitment, *Evidence, error) {
	// The coordinator's reference block may not yet be applied here; if it never is, the
	// snapshot check below refuses, as before.
	_ = m.waitFor(func() bool { return m.L.Height() >= snap.H })
	vs, err := phase3.CheckSnapshot(m.L, m.VPSPK, snap, m.Held)
	if err != nil {
		return phase3.Commitment{}, nil, err
	}
	m.mu.Lock()
	for _, it := range snap.Items { // already authorized by an earlier round still executing
		if m.inFlight[it.RID] {
			m.mu.Unlock()
			return phase3.Commitment{}, nil, ErrInFlight
		}
	}
	m.mu.Unlock()
	if cv != nil {
		if err := phase3.CheckCensorship(snap, *cv, m.Cfg); err != nil {
			return phase3.Commitment{}, nil, err
		}
	}
	c, err := phase3.CommitAuthorization(snap)
	if err != nil {
		return phase3.Commitment{}, nil, err
	}
	if m.does("spotcheck") {
		idx, err := phase2.Sample(len(vs), m.Cfg.SpotCheckRate, m.Rnd)
		if err != nil {
			return phase3.Commitment{}, nil, err
		}
		metrics.SpotChecks.Add(uint64(len(idx)))
		for _, i := range idx {
			if err := phase2.SpotCheck(m.L, m.VPSPK, m.Pols, vs[i], snap.H); err != nil {
				m.Exclude(vs[i].VR.RID)
				return phase3.Commitment{}, &Evidence{V: vs[i], Err: err}, ErrEvidence
			}
		}
	}
	m.mu.Lock()
	m.init()
	m.reviewed[c.CA] = m.Clk.Now()
	m.mu.Unlock()
	return c, nil, nil
}

// Approve signs C_r^A once the proposal was reviewed and Δ_S has passed without evidence
// (Phase 3 Step 4). The caller withholds approval if evidence arrived in the window.
func (m *Member) Approve(c phase3.Commitment) (wire.Approval, error) { return m.ApproveCA(c.CA) }

// ApproveCA signs C_r^A of a proposal this member reviewed, once Δ_S has passed.
func (m *Member) ApproveCA(ca wire.Digest) (wire.Approval, error) {
	m.mu.Lock()
	m.init()
	at, ok := m.reviewed[ca]
	m.mu.Unlock()
	if !ok {
		return wire.Approval{}, ErrNotReviewed
	}
	if m.does("wait") && m.Clk.Now().Before(at.Add(m.Cfg.DeltaS.D())) {
		return wire.Approval{}, ErrWindow
	}
	return phase3.Approve(m.SK, m.K, ca)
}

// Contribute is Phase 4 Step 3 at a member: verify the transition, then compute and sign the
// adaptation share for the locked C^T.
func (m *Member) Contribute(out wire.AuthOutput, t wire.Transition) (wire.Share, error) {
	// The executor asks for shares right after its lock is on the chain; this member's
	// replica may not have applied that block yet. It waits until its replica shows the lock,
	// so it checks the transition against the state the executor built it on (plan §9.1 M8,
	// findings 30-31). If the lock never appears the check below refuses, as before.
	_ = m.waitFor(func() bool {
		lk, ok := m.L.ActiveLock(t.B)
		return ok && lk.CT == t.CT
	})
	ep := m.L.Epoch()
	if m.does("verify") {
		if err := phase4.VerifyTransition(m.L, ep, out, t, m.Held, m.Store); err != nil {
			return wire.Share{}, err
		}
	}
	_, anc, err := m.L.Batch(t.B)
	if err != nil {
		return wire.Share{}, err
	}
	p := phase4.PartAdapt(m.S, m.Share, anc, t)
	return phase4.SignShare(m.S, m.SK, m.K, t.CT, p)
}

// waiter is a ledger replica that applies blocks as they arrive (the Besu replica) and can
// wait for a condition on its state; the in-memory ledger applies every write at once.
type waiter interface{ WaitFor(cond func() bool) error }

func (m *Member) waitFor(cond func() bool) error {
	if cond() {
		return nil
	}
	if w, ok := m.L.(waiter); ok {
		return w.WaitFor(cond)
	}
	return nil
}
