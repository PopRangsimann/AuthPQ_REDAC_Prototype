package baseline

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/metrics"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase2"
	"authpq-redac/internal/protocol/wire"
)

// Ledger is what a baseline node needs from its ledger client.
type Ledger interface {
	ledger.Ledger
	ledger.Updater
	UpdateState(req ledger.UpdateRequest) (ledger.UpdateState, error)
}

// Collision asks a B-Li participant to run DCH.Collision for one request (docs/baselines.md,
// B-Li step 4): P's new header message is M_b' = H(ST ‖ b ‖ MR_b' ‖ v_b + 1).
type Collision struct {
	RID   wire.Digest
	Parts []uint64 // the participants: P, then the approvers it chose
	B, V  uint64
	MRNew wire.Digest
}

// PartialMsg is one participant's partial, sent to every other participant (B-Li step 4).
type PartialMsg struct {
	RID  wire.Digest
	From uint64
	P    pqch.Partial
}

// Adaptation asks a B-Liu participant for its partial for one request (B-Liu step 2).
type Adaptation struct {
	RID  wire.Digest
	B    uint64
	Pos  uint64
	DNew wire.Digest
}

// Peer is another node of a baseline scheme, as the node running a request sees it.
type Peer interface {
	Approve(ctx context.Context, sr wire.SignedRequest) error
	Collide(ctx context.Context, c Collision) error
	Partial(ctx context.Context, m PartialMsg) error
	Adapt(ctx context.Context, a Adaptation) (pqch.Partial, error)
}

// Report is one request handled by a baseline entry node, written as one JSON line.
type Report struct {
	Kind    string        `json:"kind"` // KindRequest
	Scheme  string        `json:"scheme"`
	RID     wire.Digest   `json:"rid"`
	B       uint64        `json:"b"`
	Pos     uint64        `json:"pos"`
	Entry   uint64        `json:"entry"`
	Start   time.Time     `json:"start"`      // wall clock: the request reached its entry node
	End     time.Time     `json:"end"`        // wall clock: written to the ledger, or failed
	Check   time.Duration `json:"check_ns"`   // entry check: signature (B-Li, B-Liu) or credential and policy (B-Xue)
	Stage   time.Duration `json:"stage_ns"`   // staging the payload at every node's store (rule 5)
	Queue   time.Duration `json:"queue_ns"`   // B-Li: waiting behind earlier requests of the same block
	Build   time.Duration `json:"build_ns"`   // B-Li step 2: the new Merkle root
	Approve time.Duration `json:"approve_ns"` // B-Li step 3 (t of n − 1 approvals), B-Liu step 1 (t − 1 agreements)
	Adapt   time.Duration `json:"adapt_ns"`   // partials and their combination
	Update  time.Duration `json:"update_ns"`  // attestations and the ledger transaction
	Err     string        `json:"error,omitempty"`
}

// KindRequest marks a Report line; coordinators' round reports are KindRound.
const KindRequest = "request"

// Node is node K of a baseline scheme: B-Li's full node, B-Liu's redactor or B-Xue's
// transaction redactor. It holds share K of the chameleon-hash trapdoor (B-Xue: t = 1, so the
// share is the whole key).
type Node struct {
	Scheme string // config.SchemeBLi, SchemeBLiu or SchemeBXue
	K      uint64
	N, T   int
	S      *pqch.Scheme
	Share  pqch.Share
	L      Ledger
	Stores []payload.Store // every node's store: staging (rule 5)
	Pols   phase2.Policies // B-Xue's policy check
	Peers  []Peer          // Peers[j-1] is node j; Peers[K-1] is not used
	// Timeout bounds one exchange with another node; RetryFor bounds resubmitting an update
	// after a failure not due to the ledger's state (the same bound as AuthPQ-REDAC's finalize).
	Timeout, RetryFor time.Duration
	Report            func(Report)

	mu      sync.Mutex
	boxes   map[wire.Digest]chan PartialMsg
	queues  map[uint64][]job // B-Li: each block's requests waiting, in arrival order
	running map[uint64]bool  // B-Li: a worker is draining the block's queue
}

type job struct {
	sr    wire.SignedRequest
	rec   ledger.TxRecord
	rep   Report
	start time.Time
}

// Errors.
var (
	ErrScheme    = errors.New("baseline: unknown scheme")
	ErrApprovals = errors.New("baseline: too few approvals")
)

// Submit is a request's arrival at its entry node. It runs the entry check and stages the
// payload, answers, and handles the rest of the request in the background.
func (n *Node) Submit(sr wire.SignedRequest, c payload.Content, cred wire.Credential) (time.Duration, error) {
	start := time.Now()
	rec, err := n.L.Tx(sr.R.TID) // the transaction's block and position (B-Li step 1: P finds the block)
	if err != nil {
		return 0, err
	}
	switch n.Scheme {
	case config.SchemeBLi, config.SchemeBLiu: // B-Li step 1; B-Liu step 1, the receiving redactor's own check
		err = phase2.VerifyRequestSig(n.L, sr)
	case config.SchemeBXue: // B-Xue step 1: credential and policy, the lower bound for ABE decryption
		_, err = phase2.CheckPolicy(n.L, rec.Ctx, rec.Ctx.I(), n.Pols, sr.R, cred)
	default:
		err = ErrScheme
	}
	if err != nil {
		return 0, err
	}
	check := time.Since(start)
	if err := phase2.StagePayload(sr, c, n.Stores); err != nil {
		return 0, err
	}
	j := job{sr: sr, rec: rec, start: start, rep: Report{Kind: KindRequest, Scheme: n.Scheme, RID: sr.R.RID(),
		B: rec.B, Pos: rec.Pos, Entry: n.K, Start: start.UTC(), Check: check, Stage: time.Since(start) - check}}
	if n.Scheme == config.SchemeBLi { // one block's redactions run one after another
		n.enqueue(rec.B, j)
	} else {
		go n.finish(j, n.runTx)
	}
	return time.Since(start), nil
}

// enqueue appends a request to block b's queue and starts the block's worker if none runs.
// The queue has no bound: an entry never blocks, whatever the offered load (a fixed bound
// sized for one setup's rates would refuse B-Li's requests at higher ones).
func (n *Node) enqueue(b uint64, j job) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.queues == nil {
		n.queues, n.running = map[uint64][]job{}, map[uint64]bool{}
	}
	n.queues[b] = append(n.queues[b], j)
	if !n.running[b] {
		n.running[b] = true
		go n.drain(b)
	}
}

// drain runs block b's queued requests one after another until the queue is empty.
func (n *Node) drain(b uint64) {
	for {
		n.mu.Lock()
		q := n.queues[b]
		if len(q) == 0 {
			n.running[b] = false
			delete(n.queues, b)
			n.mu.Unlock()
			return
		}
		j := q[0]
		n.queues[b] = q[1:]
		n.mu.Unlock()
		n.finish(j, n.runLi)
	}
}

func (n *Node) finish(j job, run func(*job) error) {
	err := run(&j)
	j.rep.End = time.Now().UTC()
	if err != nil {
		j.rep.Err = err.Error()
	}
	if n.Report != nil {
		n.Report(j.rep)
	}
}

func (n *Node) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), n.Timeout)
}

// ---------------------------------------------------------------- B-Li

// runLi is B-Li steps 2–5 at P for one request.
func (n *Node) runLi(j *job) error {
	t := time.Now()
	j.rep.Queue = t.Sub(j.start) - j.rep.Check - j.rep.Stage
	// Step 2: P computes the block's new Merkle root (one path update) from its current state.
	h := n.L.Height()
	st, err := n.L.BatchAt(j.rec.B, h)
	if err != nil {
		return err
	}
	p, leaves, err := n.L.Prove(j.rec.B, []int{int(j.rec.Pos)}, h)
	if err != nil {
		return err
	}
	cur, err := n.L.TxAt(j.sr.R.TID, h)
	if err != nil {
		return err
	}
	c := wire.ChangeTuple{RID: j.rep.RID, Pos: j.rec.Pos, D: cur.D, DNew: j.sr.R.DNew}
	mrNew, err := merkle.Update(st.MR, p, leaves, []wire.Digest{wire.Leaf(j.rec.Ctx.I(), c.DNew)})
	if err != nil {
		return err
	}
	j.rep.Build = time.Since(t)
	// Step 3: the other n − 1 nodes check the request; P goes on with the first t approvals.
	t = time.Now()
	others := make([]uint64, 0, n.N-1)
	for k := uint64(1); k <= uint64(n.N); k++ {
		if k != n.K {
			others = append(others, k)
		}
	}
	approvers, err := n.approvals(j.sr, others, n.T)
	j.rep.Approve = time.Since(t)
	if err != nil {
		return err
	}
	// Step 4: P and the t approvers each compute a partial, send it to the other t and combine
	// all t + 1 (all-to-all, no share checks).
	t = time.Now()
	col := Collision{RID: j.rep.RID, Parts: append([]uint64{n.K}, approvers...), B: j.rec.B, V: st.V, MRNew: mrNew}
	for _, k := range approvers {
		go func() {
			ctx, cancel := n.ctx()
			defer cancel()
			_ = n.Peers[k-1].Collide(ctx, col) // P's own combination fails if a participant does
		}()
	}
	rNew, err := n.Collide(col)
	j.rep.Adapt = time.Since(t)
	if err != nil {
		return err
	}
	// Step 5: one ledger transaction; every validator checks the opening.
	t = time.Now()
	err = n.update(ledger.UpdateRequest{Mode: ledger.UpdateBatch, B: j.rec.B, V: st.V, MRNew: mrNew, Tuple: c, RNew: rNew})
	j.rep.Update = time.Since(t)
	return err
}

// approvals asks every node in from to check the request and returns the first need that
// approve, in the order their answers arrive. The others still check it.
func (n *Node) approvals(sr wire.SignedRequest, from []uint64, need int) ([]uint64, error) {
	type answer struct {
		k   uint64
		err error
	}
	ch := make(chan answer, len(from))
	for _, k := range from {
		go func() {
			ctx, cancel := n.ctx()
			defer cancel()
			ch <- answer{k, n.Peers[k-1].Approve(ctx, sr)}
		}()
	}
	var got []uint64
	var errs []error
	for range from {
		a := <-ch
		if a.err != nil {
			errs = append(errs, fmt.Errorf("node %d: %w", a.k, a.err))
			continue
		}
		if got = append(got, a.k); len(got) == need {
			return got, nil
		}
	}
	if need == 0 {
		return nil, nil
	}
	return nil, fmt.Errorf("%w: %d of %d needed: %w", ErrApprovals, len(got), need, errors.Join(errs...))
}

// Approve is a node's check of a request (B-Li step 3; B-Liu step 1): the transaction is on
// the ledger (B-Li: the block is found; the RSA-accumulator check becomes this lookup) and
// the requester's ML-DSA signature verifies. Approvals are not signed.
func (n *Node) Approve(sr wire.SignedRequest) error {
	if _, err := n.L.Tx(sr.R.TID); err != nil {
		return err
	}
	return phase2.VerifyRequestSig(n.L, sr)
}

// Collide is a B-Li participant's DCH.Collision (step 4): its partial from the block's
// anchored opening to M_b', sent to every other participant; then the combination of all
// participants' partials. It returns r_b'.
func (n *Node) Collide(col Collision) (pqch.Randomness, error) {
	box := n.box(col.RID)
	defer n.drop(col.RID)
	_, anc, err := n.L.Batch(col.B)
	if err != nil {
		return nil, err
	}
	m1 := wire.StateMessage(col.B, col.MRNew, col.V+1)
	mine := n.S.PartAdapt(n.Share, anc.M0[:], m1[:])
	in := map[uint64]bool{}
	for _, k := range col.Parts {
		in[k] = true
		if k == n.K {
			continue
		}
		go func() {
			ctx, cancel := n.ctx()
			defer cancel()
			_ = n.Peers[k-1].Partial(ctx, PartialMsg{RID: col.RID, From: n.K, P: mine})
		}()
	}
	if !in[n.K] {
		return nil, errors.New("baseline: not a participant of this collision")
	}
	parts := []pqch.Partial{mine}
	seen := map[uint64]bool{n.K: true}
	timeout := time.NewTimer(n.Timeout)
	defer timeout.Stop()
	for len(parts) < len(col.Parts) {
		select {
		case m := <-box:
			if in[m.From] && !seen[m.From] {
				seen[m.From] = true
				parts = append(parts, m.P)
			}
		case <-timeout.C:
			return nil, fmt.Errorf("baseline: %d of %d partials before the timeout", len(parts), len(col.Parts))
		}
	}
	return n.S.Combine(n.L.Epoch().PK, parts, anc.M0[:], anc.R0, m1[:])
}

// Partial delivers another participant's partial (B-Li step 4).
func (n *Node) Partial(m PartialMsg) {
	n.box(m.RID) <- m
}

func (n *Node) box(rid wire.Digest) chan PartialMsg {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.boxes == nil {
		n.boxes = map[wire.Digest]chan PartialMsg{}
	}
	b, ok := n.boxes[rid]
	if !ok {
		b = make(chan PartialMsg, n.N) // at most one partial from each node
		n.boxes[rid] = b
	}
	return b
}

func (n *Node) drop(rid wire.Digest) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.boxes, rid)
}

// ---------------------------------------------------------------- B-Liu and B-Xue

// txState is the transaction's chameleon-hash opening: its anchored message M_tx⁰, the
// message after this request M_tx', and the anchored state.
func (n *Node) txState(rid wire.Digest, b, pos uint64, dNew wire.Digest) (ledger.UpdateState, wire.ChangeTuple, wire.Digest, wire.Digest, error) {
	c := wire.ChangeTuple{RID: rid, Pos: pos, DNew: dNew}
	us, err := n.L.UpdateState(ledger.UpdateRequest{Mode: ledger.UpdateTx, B: b, Tuple: c})
	if err != nil {
		return us, c, wire.Digest{}, wire.Digest{}, err
	}
	c.D = us.Tx.D
	i := us.Tx.Ctx.I()
	return us, c, TxMessage0(i, us.D0), TxMessage(i, c), nil
}

// runTx is B-Liu steps 1–3 at the receiving redactor (the aggregator, CA) or B-Xue steps 2–3
// at the transaction redactor.
func (n *Node) runTx(j *job) error {
	var others []uint64
	if n.Scheme == config.SchemeBLiu { // the t − 1 redactors after this one take part
		for i := 1; i < n.T; i++ {
			others = append(others, (n.K-1+uint64(i))%uint64(n.N)+1)
		}
	}
	// B-Liu step 1: the other participants check the request (unsigned agreement).
	t := time.Now()
	if len(others) > 0 {
		if _, err := n.approvals(j.sr, others, len(others)); err != nil {
			j.rep.Approve = time.Since(t)
			return err
		}
	}
	j.rep.Approve = time.Since(t)
	// B-Liu step 2: each participant's partial goes to the CA, which combines them once.
	// B-Xue step 2: the single redactor adapts alone (Combine includes its ChVer).
	t = time.Now()
	us, c, m0, m1, err := n.txState(j.rep.RID, j.rec.B, j.rec.Pos, j.sr.R.DNew)
	if err != nil {
		return err
	}
	parts := make([]pqch.Partial, 1+len(others))
	errs := make([]error, len(others))
	var wg sync.WaitGroup
	for i, k := range others {
		wg.Go(func() {
			ctx, cancel := n.ctx()
			defer cancel()
			parts[1+i], errs[i] = n.Peers[k-1].Adapt(ctx, Adaptation{RID: c.RID, B: j.rec.B, Pos: c.Pos, DNew: c.DNew})
		})
	}
	parts[0] = n.S.PartAdapt(n.Share, m0[:], m1[:])
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		j.rep.Adapt = time.Since(t)
		return err
	}
	rNew, err := n.S.Combine(us.Ep.PK, parts, m0[:], us.Anc.R0, m1[:])
	j.rep.Adapt = time.Since(t)
	if err != nil {
		return err
	}
	// B-Liu step 3 / B-Xue step 3: one ledger transaction. B-Liu's validators also verify the
	// initiator's signature, which the transaction carries.
	t = time.Now()
	req := ledger.UpdateRequest{Mode: ledger.UpdateTx, B: j.rec.B, Tuple: c, RNew: rNew}
	if n.Scheme == config.SchemeBLiu {
		sr := j.sr
		req.SR = &sr
	}
	err = n.update(req)
	j.rep.Update = time.Since(t)
	return err
}

// Adapt is a B-Liu participant's partial for one request (step 2).
func (n *Node) Adapt(a Adaptation) (pqch.Partial, error) {
	_, _, m0, m1, err := n.txState(a.RID, a.B, a.Pos, a.DNew)
	if err != nil {
		return pqch.Partial{}, err
	}
	return n.S.PartAdapt(n.Share, m0[:], m1[:]), nil
}

// ---------------------------------------------------------------- ledger

type waiter interface{ WaitFor(cond func() bool) error }

// update sends the redaction, resubmitting it after each new block if it fails for a reason
// other than the ledger's state (a validator briefly behind), for at most RetryFor.
func (n *Node) update(req ledger.UpdateRequest) error {
	deadline := time.Now().Add(n.RetryFor)
	for {
		err := n.L.Update(req)
		if err == nil || errors.Is(err, ledger.ErrVersion) || errors.Is(err, ledger.ErrState) ||
			errors.Is(err, ledger.ErrUnknown) || errors.Is(err, ErrUpdate) || time.Now().After(deadline) {
			return err
		}
		w, ok := n.L.(waiter)
		if !ok {
			return err
		}
		metrics.UpdateRetries.Add(1)
		h := n.L.Height()
		if werr := w.WaitFor(func() bool { return n.L.Height() > h }); werr != nil {
			return errors.Join(err, werr)
		}
	}
}

// LocalPeer reaches a node in the same process.
type LocalPeer struct{ N *Node }

func (p LocalPeer) Approve(_ context.Context, sr wire.SignedRequest) error { return p.N.Approve(sr) }
func (p LocalPeer) Collide(_ context.Context, c Collision) error {
	_, err := p.N.Collide(c)
	return err
}
func (p LocalPeer) Partial(_ context.Context, m PartialMsg) error { p.N.Partial(m); return nil }
func (p LocalPeer) Adapt(_ context.Context, a Adaptation) (pqch.Partial, error) {
	return p.N.Adapt(a)
}

var _ Peer = LocalPeer{}
