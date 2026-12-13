package memory

import (
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"authpq-redac/internal/clock"
	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/protocol/wire"
)

type policyKey struct {
	pid string
	pv  uint64
}

type dAt struct {
	h uint64
	d wire.Digest
}

type versionAt struct {
	h  uint64
	st wire.BatchState
}

type batch struct {
	anc      wire.Anchored
	versions []versionAt      // versions[v] is version v
	ctx      []wire.TxContext // by position
	is       []wire.Digest    // I_i by position
	ds       [][]dAt          // history of D_i by position
	tree     *merkle.Tree     // leaves of the latest version
	perTx    bool             // updated by UpdateTx: the tree no longer matches ds (see Update)
}

type lockEntry struct {
	lk        ledger.Lock
	accepted  []wire.Share
	evidence  []wire.Share // shares that failed verification, kept with their τ
	submitted map[uint64]bool
}

// Stats counts ledger activity (ledger transactions and on-ledger share bytes).
type Stats struct {
	Txs        uint64
	ShareBytes uint64
}

// Ledger is an in-memory implementation of ledger.Ledger. Every write is one ledger
// transaction and advances the height by one.
type Ledger struct {
	mu          sync.Mutex
	clk         clock.Clock
	verifier    ledger.Verifier
	scheme      *pqch.Scheme // for the encoded size of on-ledger shares
	lockTimeout time.Duration

	blockTimes []time.Time // blockTimes[h]
	keys       map[string]sig.PublicKey
	policies   map[policyKey]wire.Digest
	revoked    map[string]uint64
	epochs     []ledger.Epoch
	batches    map[uint64]*batch
	txs        map[string]*ledger.TxRecord
	locks      map[uint64]*lockEntry
	subs       []func(ledger.Finalized)
	stats      Stats
}

// New returns an empty ledger at height 0.
func New(clk clock.Clock, v ledger.Verifier, s *pqch.Scheme, lockTimeout time.Duration) *Ledger {
	return &Ledger{
		clk: clk, verifier: v, scheme: s, lockTimeout: lockTimeout,
		blockTimes: []time.Time{clk.Now()},
		keys:       map[string]sig.PublicKey{},
		policies:   map[policyKey]wire.Digest{},
		revoked:    map[string]uint64{},
		batches:    map[uint64]*batch{},
		txs:        map[string]*ledger.TxRecord{},
		locks:      map[uint64]*lockEntry{},
	}
}

// Stats returns the activity counters.
func (l *Ledger) Stats() Stats { l.mu.Lock(); defer l.mu.Unlock(); return l.stats }

func (l *Ledger) write() uint64 {
	l.blockTimes = append(l.blockTimes, l.clk.Now())
	l.stats.Txs++
	return l.heightLocked()
}

func (l *Ledger) heightLocked() uint64 { return uint64(len(l.blockTimes) - 1) }

// ---- registries

func (l *Ledger) RegisterKey(id string, pk sig.PublicKey) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.keys[id]; ok {
		return ledger.ErrExists
	}
	l.keys[id] = pk
	l.write()
	return nil
}

func (l *Ledger) Key(id string) (sig.PublicKey, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	pk, ok := l.keys[id]
	return pk, ok
}

func (l *Ledger) RegisterPolicy(pid string, pv uint64, cp wire.Digest) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := policyKey{pid, pv}
	if _, ok := l.policies[k]; ok {
		return ledger.ErrExists
	}
	l.policies[k] = cp
	l.write()
	return nil
}

func (l *Ledger) PolicyCommit(pid string, pv uint64) (wire.Digest, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cp, ok := l.policies[policyKey{pid, pv}]
	return cp, ok
}

func (l *Ledger) RegisterEpoch(ep ledger.Epoch) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.epochs) > 0 && ep.E <= l.epochs[len(l.epochs)-1].E {
		return ledger.ErrVersion
	}
	if len(ep.Members) != ep.N || len(ep.VD) != ep.N || ep.T < 1 || ep.T > ep.N {
		return fmt.Errorf("ledger: malformed epoch %d", ep.E)
	}
	l.epochs = append(l.epochs, ep)
	l.write()
	return nil
}

func (l *Ledger) Epoch() ledger.Epoch {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.epochLocked()
}

func (l *Ledger) epochLocked() ledger.Epoch {
	if len(l.epochs) == 0 {
		return ledger.Epoch{}
	}
	return l.epochs[len(l.epochs)-1]
}

func (l *Ledger) Revoke(id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.revoked[id]; ok {
		return ledger.ErrExists
	}
	l.revoked[id] = l.write()
	return nil
}

func (l *Ledger) RevokedAt(id string, h uint64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	at, ok := l.revoked[id]
	return ok && at <= h
}

// ---- batches

func (l *Ledger) Anchor(st wire.BatchState, anc wire.Anchored, txs []wire.TxContext, ds []wire.Digest) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.batches[st.B]; ok {
		return ledger.ErrExists
	}
	if st.V != 0 || len(txs) == 0 || len(txs) != len(ds) {
		return fmt.Errorf("ledger: malformed anchor for batch %d", st.B)
	}
	is := make([]wire.Digest, len(txs))
	leaves := make([]wire.Digest, len(txs))
	seen := map[string]bool{}
	for i, c := range txs {
		if _, ok := l.txs[c.TID]; ok || seen[c.TID] {
			return fmt.Errorf("ledger: duplicate TID %q", c.TID)
		}
		seen[c.TID] = true
		is[i] = c.I()
		leaves[i] = wire.Leaf(is[i], ds[i])
	}
	tree, err := merkle.New(leaves)
	if err != nil {
		return err
	}
	if tree.Root() != st.MR {
		return ledger.ErrState
	}
	h := l.write()
	bt := &batch{anc: anc, ctx: slices.Clone(txs), is: is, tree: tree,
		versions: []versionAt{{h, st}}, ds: make([][]dAt, len(txs))}
	for i, c := range txs {
		bt.ds[i] = []dAt{{h, ds[i]}}
		l.txs[c.TID] = &ledger.TxRecord{Ctx: c, B: st.B, Pos: uint64(i)}
	}
	l.batches[st.B] = bt
	return nil
}

func (l *Ledger) Height() uint64 { l.mu.Lock(); defer l.mu.Unlock(); return l.heightLocked() }

func (l *Ledger) BlockTime(h uint64) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	if h >= uint64(len(l.blockTimes)) {
		return time.Time{}
	}
	return l.blockTimes[h]
}

func (l *Ledger) Batch(b uint64) (wire.BatchState, wire.Anchored, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	bt, ok := l.batches[b]
	if !ok {
		return wire.BatchState{}, wire.Anchored{}, ledger.ErrUnknown
	}
	return bt.versions[len(bt.versions)-1].st, bt.anc, nil
}

func (l *Ledger) BatchAt(b, h uint64) (wire.BatchState, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	bt, ok := l.batches[b]
	if !ok || bt.versions[0].h > h {
		return wire.BatchState{}, ledger.ErrUnknown
	}
	i := sort.Search(len(bt.versions), func(i int) bool { return bt.versions[i].h > h }) - 1
	return bt.versions[i].st, nil
}

func dAtHeight(hist []dAt, h uint64) (wire.Digest, bool) {
	i := sort.Search(len(hist), func(i int) bool { return hist[i].h > h }) - 1
	if i < 0 {
		return wire.Digest{}, false
	}
	return hist[i].d, true
}

func (l *Ledger) Tx(tid string) (ledger.TxRecord, error) { return l.TxAt(tid, l.Height()) }

func (l *Ledger) TxAt(tid string, h uint64) (ledger.TxRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.txs[tid]
	if !ok {
		return ledger.TxRecord{}, ledger.ErrUnknown
	}
	d, ok := dAtHeight(l.batches[r.B].ds[r.Pos], h)
	if !ok {
		return ledger.TxRecord{}, ledger.ErrUnknown
	}
	out := *r
	out.D = d
	return out, nil
}

func (l *Ledger) Prove(b uint64, idx []int, h uint64) (merkle.Proof, []wire.Digest, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	bt, ok := l.batches[b]
	if !ok || bt.versions[0].h > h {
		return merkle.Proof{}, nil, ledger.ErrUnknown
	}
	if bt.perTx { // a per-transaction scheme's leaves are chameleon hashes this ledger does not hold
		return merkle.Proof{}, nil, ledger.ErrState
	}
	tree := bt.tree
	if bt.versions[len(bt.versions)-1].h > h { // historical query: rebuild that version's tree
		leaves := make([]wire.Digest, len(bt.ctx))
		for i := range leaves {
			d, _ := dAtHeight(bt.ds[i], h)
			leaves[i] = wire.Leaf(bt.is[i], d)
		}
		var err error
		if tree, err = merkle.New(leaves); err != nil {
			return merkle.Proof{}, nil, err
		}
	}
	p, err := tree.Prove(idx)
	if err != nil {
		return merkle.Proof{}, nil, err
	}
	leaves := make([]wire.Digest, len(idx))
	for j, i := range idx {
		d, _ := dAtHeight(bt.ds[i], h)
		leaves[j] = wire.Leaf(bt.is[i], d)
	}
	return p, leaves, nil
}

// ---- Phase 4 Step 4

func (l *Ledger) Lock(b, v uint64, ct, mrNew wire.Digest, holder string) (ledger.Lock, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	bt, ok := l.batches[b]
	if !ok {
		return ledger.Lock{}, ledger.ErrUnknown
	}
	if cur := bt.versions[len(bt.versions)-1].st.V; v != cur {
		return ledger.Lock{}, ledger.ErrVersion
	}
	if _, ok := l.locks[b]; ok {
		return ledger.Lock{}, ledger.ErrLocked
	}
	lk := ledger.Lock{B: b, V: v, CT: ct, MRNew: mrNew, Holder: holder, ExpiresAt: l.clk.Now().Add(l.lockTimeout)}
	l.locks[b] = &lockEntry{lk: lk, submitted: map[uint64]bool{}}
	l.write()
	return lk, nil
}

func (l *Ledger) ActiveLock(b uint64) (ledger.Lock, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.locks[b]
	if !ok {
		return ledger.Lock{}, false
	}
	return e.lk, true
}

func (l *Ledger) SubmitShare(b uint64, ct wire.Digest, sh wire.Share) error {
	l.mu.Lock()
	e, ok := l.locks[b]
	if !ok || e.lk.CT != ct {
		l.mu.Unlock()
		return ledger.ErrNoLock
	}
	ep := l.epochLocked()
	if sh.K < 1 || sh.K > uint64(ep.N) {
		l.mu.Unlock()
		return ledger.ErrNotMember
	}
	if e.submitted[sh.K] {
		l.mu.Unlock()
		return ledger.ErrDuplicate
	}
	bt := l.batches[b]
	st := bt.versions[len(bt.versions)-1].st
	e.submitted[sh.K] = true
	l.stats.ShareBytes += uint64(len(l.scheme.EncodePartial(sh.Partial)) + len(sh.Tau))
	l.write()
	lk, anc := e.lk, bt.anc
	l.mu.Unlock()
	// The share is verified without holding the ledger's lock: verification is pure computation
	// on the values read above, and holding the lock blocked every reader (a coordinator's
	// eligibility scan among them) for its duration (plan §9.1 M8).
	err := l.verifier.CheckShare(ep, lk, st, anc, sh)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil {
		e.evidence = append(e.evidence, sh)
		return err
	}
	e.accepted = append(e.accepted, sh)
	return nil
}

func (l *Ledger) Shares(b uint64, ct wire.Digest) []wire.Share {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.locks[b]
	if !ok || e.lk.CT != ct {
		return nil
	}
	return slices.Clone(e.accepted)
}

func (l *Ledger) Finalize(req ledger.FinalizeRequest) error {
	ev, err := l.finalize(req)
	if err != nil {
		return err
	}
	for _, f := range l.subscribers() {
		f(ev)
	}
	return nil
}

func (l *Ledger) subscribers() []func(ledger.Finalized) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.subs)
}

// CheckTransition runs the checks a node makes on a transition against its own state, without
// applying it: the lock matches, the version is current, every tuple names the current content
// of its position, and applying the tuples gives MR_b'.
func (l *Ledger) CheckTransition(t wire.Transition) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _, _, _, err := l.checkLocked(t)
	return err
}

func (l *Ledger) checkLocked(t wire.Transition) (*lockEntry, wire.BatchState, []int, []wire.Digest, error) {
	e, ok := l.locks[t.B]
	if !ok || e.lk.CT != t.CT || e.lk.V != t.V || e.lk.MRNew != t.MRNew {
		return nil, wire.BatchState{}, nil, nil, ledger.ErrNoLock
	}
	bt := l.batches[t.B]
	st := bt.versions[len(bt.versions)-1].st
	if st.V != t.V || st.MR != t.MR {
		return nil, wire.BatchState{}, nil, nil, ledger.ErrVersion
	}
	// The node applies the change set to its own state: every tuple must name the current
	// content of its position, and the result must be MR_b'.
	idx := make([]int, len(t.Tuples))
	oldL := make([]wire.Digest, len(t.Tuples))
	newL := make([]wire.Digest, len(t.Tuples))
	h := l.heightLocked()
	for j, c := range t.Tuples {
		if c.Pos >= uint64(len(bt.ctx)) || (j > 0 && c.Pos <= t.Tuples[j-1].Pos) {
			return nil, wire.BatchState{}, nil, nil, ledger.ErrState
		}
		if d, _ := dAtHeight(bt.ds[c.Pos], h); d != c.D {
			return nil, wire.BatchState{}, nil, nil, ledger.ErrState
		}
		idx[j] = int(c.Pos)
		oldL[j] = wire.Leaf(bt.is[c.Pos], c.D)
		newL[j] = wire.Leaf(bt.is[c.Pos], c.DNew)
	}
	if len(idx) == 0 {
		return nil, wire.BatchState{}, nil, nil, ledger.ErrState
	}
	p, err := bt.tree.Prove(idx)
	if err != nil {
		return nil, wire.BatchState{}, nil, nil, err
	}
	if root, err := merkle.Update(st.MR, p, oldL, newL); err != nil || root != t.MRNew {
		return nil, wire.BatchState{}, nil, nil, ledger.ErrState
	}
	return e, st, idx, newL, nil
}

func (l *Ledger) finalize(req ledger.FinalizeRequest) (ledger.Finalized, error) {
	t := req.T
	// Checked against the state read under the lock, verified without it (as SubmitShare), then
	// applied only if the batch is still under the same lock at the same version.
	l.mu.Lock()
	e, st, _, _, err := l.checkLocked(t)
	if err != nil {
		l.mu.Unlock()
		return ledger.Finalized{}, err
	}
	ep, lk, anc := l.epochLocked(), e.lk, l.batches[t.B].anc
	l.mu.Unlock()
	if err := l.verifier.CheckFinalize(ep, lk, st, anc, req); err != nil {
		return ledger.Finalized{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e2, st2, idx, newL, err := l.checkLocked(t)
	if err != nil {
		return ledger.Finalized{}, err
	}
	if e2 != e || st2.V != st.V || l.epochLocked().E != ep.E {
		return ledger.Finalized{}, ledger.ErrVersion // the lock or state changed while verifying
	}
	bt := l.batches[t.B]
	if err := bt.tree.Set(idx, newL); err != nil {
		return ledger.Finalized{}, err
	}
	hNew := l.write()
	ns := wire.BatchState{B: st.B, MR: t.MRNew, CH: st.CH, R: req.RNew, V: st.V + 1, E: l.epochLocked().E}
	bt.versions = append(bt.versions, versionAt{hNew, ns})
	ev := ledger.Finalized{B: t.B, VNew: ns.V, CT: t.CT, Tuples: slices.Clone(t.Tuples)}
	for _, c := range t.Tuples {
		bt.ds[c.Pos] = append(bt.ds[c.Pos], dAt{hNew, c.DNew})
		ev.TIDs = append(ev.TIDs, bt.ctx[c.Pos].TID)
	}
	delete(l.locks, t.B)
	return ev, nil
}

func (l *Ledger) Expire(b uint64) error { return l.expire(b, true) }

// ApplyExpire releases a lock whose expiry another authority (the chain, with a quorum of
// sidecar attestations) has already decided: it still requires the lock and its timeout, but
// not the share count, which may have changed after the attestations were given.
func (l *Ledger) ApplyExpire(b uint64) error { return l.expire(b, false) }

func (l *Ledger) expire(b uint64, checkShares bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.locks[b]
	if !ok {
		return ledger.ErrNoLock
	}
	if l.clk.Now().Before(e.lk.ExpiresAt) {
		return ledger.ErrNotExpired
	}
	if checkShares && len(e.accepted) >= l.epochLocked().T {
		return ledger.ErrQuorumShares
	}
	delete(l.locks, b)
	l.write()
	return nil
}

// ---- baselines (docs/baselines.md, rule 6)

// AnchoredTxs returns batch b's transactions with their anchored content commitments D_i⁰.
func (l *Ledger) AnchoredTxs(b uint64) ([]ledger.TxRecord, []wire.Digest, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	bt, ok := l.batches[b]
	if !ok {
		return nil, nil, ledger.ErrUnknown
	}
	txs := make([]ledger.TxRecord, len(bt.ctx))
	d0 := make([]wire.Digest, len(bt.ctx))
	for i, c := range bt.ctx {
		txs[i], d0[i] = *l.txs[c.TID], bt.ds[i][0].d
	}
	return txs, d0, nil
}

// UpdateState returns the state a baseline redaction is checked against, after the checks
// the contract and every node make on it: the batch exists, the tuple names one of its
// transactions, and for UpdateBatch the version is current, no lock is active, the tuple
// names the current content and applying it gives MR_b'.
func (l *Ledger) UpdateState(req ledger.UpdateRequest) (ledger.UpdateState, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	us, _, err := l.updateLocked(req)
	return us, err
}

func (l *Ledger) updateLocked(req ledger.UpdateRequest) (ledger.UpdateState, wire.Digest, error) {
	var us ledger.UpdateState
	bt, ok := l.batches[req.B]
	if !ok {
		return us, wire.Digest{}, ledger.ErrUnknown
	}
	c := req.Tuple
	if c.Pos >= uint64(len(bt.ctx)) {
		return us, wire.Digest{}, ledger.ErrState
	}
	st := bt.versions[len(bt.versions)-1].st
	us = ledger.UpdateState{Ep: l.epochLocked(), St: st, Anc: bt.anc, D0: bt.ds[c.Pos][0].d,
		Tx: *l.txs[bt.ctx[c.Pos].TID]}
	us.Tx.D, _ = dAtHeight(bt.ds[c.Pos], l.heightLocked())
	if req.SR != nil {
		us.AUKey, us.AUKnown = l.keys[req.SR.R.AU]
	}
	var leaf wire.Digest
	switch req.Mode {
	case ledger.UpdateBatch:
		if _, locked := l.locks[req.B]; locked {
			return us, wire.Digest{}, ledger.ErrLocked
		}
		if st.V != req.V {
			return us, wire.Digest{}, ledger.ErrVersion
		}
		if us.Tx.D != c.D {
			return us, wire.Digest{}, ledger.ErrState
		}
		p, err := bt.tree.Prove([]int{int(c.Pos)})
		if err != nil {
			return us, wire.Digest{}, err
		}
		leaf = wire.Leaf(bt.is[c.Pos], c.DNew)
		root, err := merkle.Update(st.MR, p, []wire.Digest{wire.Leaf(bt.is[c.Pos], c.D)}, []wire.Digest{leaf})
		if err != nil || root != req.MRNew {
			return us, wire.Digest{}, ledger.ErrState
		}
	case ledger.UpdateTx:
	default:
		return us, wire.Digest{}, ledger.ErrState
	}
	return us, leaf, nil
}

// Update applies a baseline redaction after the verifier (the sidecars' checks) accepts it.
func (l *Ledger) Update(req ledger.UpdateRequest) error {
	us, err := l.UpdateState(req)
	if err != nil {
		return err
	}
	uv, ok := l.verifier.(ledger.UpdateVerifier)
	if !ok {
		return fmt.Errorf("ledger: verifier %T does not check baseline updates", l.verifier)
	}
	if err := uv.CheckUpdate(us, req); err != nil {
		return err
	}
	ev, err := l.applyUpdate(req, 0) // the next version, read under the lock with the state
	if err != nil {
		return err
	}
	return l.Notify(ev)
}

// ApplyUpdate applies a baseline redaction another authority (the chain, with a quorum of
// sidecar attestations) accepted, as version vNew. For UpdateTx the batch's Merkle tree is
// left as it is: its leaves stand for the transactions' chameleon hashes, which a redaction
// keeps; Prove then refuses the batch.
func (l *Ledger) ApplyUpdate(req ledger.UpdateRequest, vNew uint64) (ledger.Finalized, error) {
	if vNew == 0 {
		return ledger.Finalized{}, ledger.ErrVersion
	}
	return l.applyUpdate(req, vNew)
}

// applyUpdate is ApplyUpdate; vNew = 0 means the batch's next version.
func (l *Ledger) applyUpdate(req ledger.UpdateRequest, vNew uint64) (ledger.Finalized, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	us, leaf, err := l.updateLocked(req)
	if err != nil {
		return ledger.Finalized{}, err
	}
	st, bt, c := us.St, l.batches[req.B], req.Tuple
	if vNew == 0 {
		vNew = st.V + 1
	}
	if vNew != st.V+1 {
		return ledger.Finalized{}, ledger.ErrVersion
	}
	ns := st
	ns.V = vNew
	if req.Mode == ledger.UpdateBatch {
		if err := bt.tree.Set([]int{int(c.Pos)}, []wire.Digest{leaf}); err != nil {
			return ledger.Finalized{}, err
		}
		ns.MR, ns.R, ns.E = req.MRNew, req.RNew, l.epochLocked().E
	} else {
		bt.perTx = true
	}
	h := l.write()
	bt.versions = append(bt.versions, versionAt{h, ns})
	bt.ds[c.Pos] = append(bt.ds[c.Pos], dAt{h, c.DNew})
	return ledger.Finalized{B: req.B, VNew: vNew, Tuples: []wire.ChangeTuple{c}, TIDs: []string{bt.ctx[c.Pos].TID}}, nil
}

// Notify passes a finalized change to every subscriber.
func (l *Ledger) Notify(ev ledger.Finalized) error {
	for _, f := range l.subscribers() {
		f(ev)
	}
	return nil
}

func (l *Ledger) Subscribe(f func(ledger.Finalized)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.subs = append(l.subs, f)
}

var (
	_ ledger.Ledger  = (*Ledger)(nil)
	_ ledger.Updater = (*Ledger)(nil)
)
