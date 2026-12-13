package besu

import (
	"log"

	"authpq-redac/internal/metrics"
	"context"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"authpq-redac/internal/clock"
	"authpq-redac/internal/crypto/hash"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/ledger/memory"
	"authpq-redac/internal/protocol/phase4"
	"authpq-redac/internal/protocol/wire"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	gethrpc "github.com/ethereum/go-ethereum/rpc"
)

// Directory gives what the chain stores only by hash: each epoch's member accounts and the
// dealer's PQCH output (pk_CH and the members' verification data). The replica checks the
// dealer output against the hashes on the chain.
type Directory interface {
	Accounts(e uint64) ([]common.Address, error)
	EpochKeys(e uint64) (pqch.PublicKey, []pqch.VerifyData, error)
}

// EpochInfo is one epoch's entry in a StaticDirectory.
type EpochInfo struct {
	Accounts []common.Address
	PK       pqch.PublicKey
	VD       []pqch.VerifyData
}

// StaticDirectory is a Directory held in memory (from the dealer's output).
type StaticDirectory map[uint64]EpochInfo

func (d StaticDirectory) Accounts(e uint64) ([]common.Address, error) {
	i, ok := d[e]
	if !ok {
		return nil, fmt.Errorf("besu: no accounts for epoch %d", e)
	}
	return i.Accounts, nil
}

func (d StaticDirectory) EpochKeys(e uint64) (pqch.PublicKey, []pqch.VerifyData, error) {
	i, ok := d[e]
	if !ok {
		return pqch.PublicKey{}, nil, fmt.Errorf("besu: no PQCH keys for epoch %d", e)
	}
	return i.PK, i.VD, nil
}

// MemDirectory is a Directory that can be filled while running: accounts are known when the
// committee is chosen, PQCH keys once the dealer has run.
type MemDirectory struct {
	mu sync.Mutex
	m  StaticDirectory
}

// Put sets epoch e's entry.
func (d *MemDirectory) Put(e uint64, i EpochInfo) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = StaticDirectory{}
	}
	d.m[e] = i
}

// Get returns epoch e's entry.
func (d *MemDirectory) Get(e uint64) EpochInfo {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.m[e]
}

func (d *MemDirectory) Accounts(e uint64) ([]common.Address, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.m.Accounts(e)
}

func (d *MemDirectory) EpochKeys(e uint64) (pqch.PublicKey, []pqch.VerifyData, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.m.EpochKeys(e)
}

// ErrDiverged reports that a chain event could not be applied to the replica: the chain
// accepted something the protocol's own rules reject. It stops the replica.
var ErrDiverged = errors.New("besu: replica diverged from the chain")

// shareKey identifies one member's share for one lock.
type shareKey struct {
	b  uint64
	ct wire.Digest
	k  uint64
}

// replicaVerifier is the verifier of the replica's state machine. Shares are verified (the
// ledger counts only valid shares); a Finalized event is already backed by a quorum of
// sidecar attestations on the chain, so it is applied without repeating their checks.
type replicaVerifier struct{ s *pqch.Scheme }

func (v replicaVerifier) CheckShare(ep ledger.Epoch, lk ledger.Lock, _ wire.BatchState, anc wire.Anchored, sh wire.Share) error {
	return phase4.CheckShare(v.s, ep, lk, anc, sh)
}

func (replicaVerifier) CheckFinalize(ledger.Epoch, ledger.Lock, wire.BatchState, wire.Anchored, ledger.FinalizeRequest) error {
	return nil
}

// Replica follows the chain and applies the contract's events, in block order, to an
// in-memory ledger: the same state machine as the M3 ledger, so both backends answer reads
// by the same rules. Heights are replica heights (one per applied event), identical in
// every replica because all apply the same events in the same order. Block times come from
// the chain.
type Replica struct {
	R   *Registry
	S   *pqch.Scheme
	Dir Directory
	Mem *memory.Ledger

	clk     *clock.Manual
	applyMu sync.Mutex // Run and Sync may both apply; one at a time

	mu        sync.Mutex
	processed uint64 // last block whose events are applied
	headTime  time.Time
	changed   chan struct{} // closed and replaced when processed advances
	err       error
	accounts  map[common.Address]uint64             // current epoch: account → member index k
	shares    map[shareKey]error                    // verification result of each submitted share
	waiting   map[common.Hash][]chan *types.Receipt // WaitReceipt callers, by transaction
}

// NewReplica builds a replica of the registry's state. It applies nothing until Run.
func NewReplica(ctx context.Context, r *Registry, s *pqch.Scheme, dir Directory) (*Replica, error) {
	out, err := r.Call(ctx, "lockTimeout")
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(out[0].(uint64)) * time.Second
	h, err := r.Client.HeaderByNumber(ctx, new(big.Int).SetUint64(r.DeployBlock))
	if err != nil {
		return nil, err
	}
	clk := clock.NewManual(blockTime(h))
	rep := &Replica{R: r, S: s, Dir: dir, clk: clk, changed: make(chan struct{}),
		accounts: map[common.Address]uint64{}, shares: map[shareKey]error{},
		waiting: map[common.Hash][]chan *types.Receipt{}}
	rep.Mem = memory.New(clk, replicaVerifier{s}, s, timeout)
	if r.DeployBlock > 0 {
		rep.processed = r.DeployBlock - 1
	}
	return rep, nil
}

func blockTime(h *types.Header) time.Time { return time.Unix(int64(h.Time), 0).UTC() }

// Run follows new blocks until ctx ends or the replica diverges.
func (rep *Replica) Run(ctx context.Context) error {
	heads := make(chan *types.Header)
	sub, err := rep.R.Client.SubscribeNewHead(ctx, heads)
	if err != nil { // e.g. an HTTP endpoint (no subscriptions): fail every waiting reader now
		return rep.fail(fmt.Errorf("besu: replica cannot follow new blocks: %w", err))
	}
	if err := rep.Sync(ctx); err != nil { // catch up to the current head
		if !rep.transient(ctx, err) {
			sub.Unsubscribe()
			return rep.fail(err)
		}
	}
	for {
		select {
		case <-ctx.Done():
			sub.Unsubscribe()
			return ctx.Err()
		case err := <-sub.Err():
			// The client's websocket connection dropped and was re-established (seen when the
			// node is saturated, plan §9.1 finding 39): subscribe again and catch up on the
			// blocks missed meanwhile, as a node's client would, instead of failing the replica.
			sub.Unsubscribe()
			metrics.Resubscribes.Add(1)
			log.Printf("besu: block subscription lost (%v); subscribing again", err)
			if sub, err = rep.resubscribe(ctx, heads); err != nil {
				return rep.fail(err)
			}
		case h := <-heads:
			if err := rep.applyTo(ctx, h); err != nil && !rep.transient(ctx, err) {
				sub.Unsubscribe()
				return rep.fail(err)
			}
		}
	}
}

// transient reports whether a failed catch-up can be asked again: a query cut off by a
// reconnection or failed by a saturated node (finding 40). applyTo applies nothing unless every
// query succeeded, so the next head catches up from the same block. Only a divergence (an event
// the replica cannot apply) is fatal, and a cancelled context ends the replica.
func (rep *Replica) transient(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, ErrDiverged) || rep.Err() != nil {
		return false
	}
	metrics.ApplyRetries.Add(1)
	log.Printf("besu: replica catch-up failed (%v); asking again at the next block", err)
	return true
}

// resubscribe subscribes to new heads again and catches up, retrying once per block period
// until it succeeds or ctx ends.
func (rep *Replica) resubscribe(ctx context.Context, heads chan *types.Header) (ethereum.Subscription, error) {
	for {
		sub, err := rep.R.Client.SubscribeNewHead(ctx, heads)
		if err == nil {
			if err = rep.Sync(ctx); err == nil {
				return sub, nil
			}
			sub.Unsubscribe()
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("besu: replica lost its block subscription: %w", errors.Join(err, ctx.Err()))
		case <-time.After(rep.R.blockPeriod(ctx)):
		}
	}
}

func (rep *Replica) fail(err error) error {
	rep.mu.Lock()
	defer rep.mu.Unlock()
	if rep.err == nil && err != nil && !errors.Is(err, context.Canceled) {
		rep.err = err
		close(rep.changed)
		rep.changed = make(chan struct{})
	}
	return err
}

// Err returns the error that stopped the replica, if any.
func (rep *Replica) Err() error { rep.mu.Lock(); defer rep.mu.Unlock(); return rep.err }

// Sync applies every block up to the chain's current head.
func (rep *Replica) Sync(ctx context.Context) error {
	h, err := rep.R.Client.HeaderByNumber(ctx, nil)
	if err != nil {
		return err
	}
	return rep.applyTo(ctx, h)
}

// applyTo applies the events of every block after the last processed one up to head.
func (rep *Replica) applyTo(ctx context.Context, head *types.Header) error {
	rep.applyMu.Lock()
	defer rep.applyMu.Unlock()
	if err := rep.Err(); err != nil {
		return err
	}
	rep.mu.Lock()
	from := rep.processed + 1
	rep.mu.Unlock()
	to := head.Number.Uint64()
	if to < from {
		return nil
	}
	fetchStart := time.Now()
	logs, err := rep.R.Client.FilterLogs(ctx, ethereum.FilterQuery{
		FromBlock: new(big.Int).SetUint64(from), ToBlock: new(big.Int).SetUint64(to), Addresses: []common.Address{rep.R.Addr}})
	if err != nil {
		return err
	}
	// Every query is answered before any event is applied: a query that fails leaves the
	// replica where it was, so the catch-up can be asked again (finding 40).
	times := map[uint64]time.Time{}
	for _, lg := range logs {
		if lg.Removed {
			return fmt.Errorf("%w: log removed by a reorganisation (QBFT has none)", ErrDiverged)
		}
		if _, ok := times[lg.BlockNumber]; !ok {
			h, err := rep.R.Client.HeaderByNumber(ctx, new(big.Int).SetUint64(lg.BlockNumber))
			if err != nil {
				return err
			}
			times[lg.BlockNumber] = blockTime(h)
		}
	}
	// The receipts of the new blocks, one query per block, when a caller waits for one: each
	// waiter asking the node itself after every block put ≈ 40 queries per block (a
	// coordinator's finalizations) in front of these reads on the same connection, and the
	// replica fell more than 10 blocks behind (plan §9.1, finding 42).
	var rcpts map[common.Hash]*types.Receipt
	rep.mu.Lock()
	wait := len(rep.waiting) > 0
	rep.mu.Unlock()
	if wait {
		rcpts = map[common.Hash]*types.Receipt{}
		for n := from; n <= to; n++ {
			rs, err := rep.R.Client.BlockReceipts(ctx, gethrpc.BlockNumberOrHashWithNumber(gethrpc.BlockNumber(n)))
			if err != nil {
				return err
			}
			for _, rc := range rs {
				rcpts[rc.TxHash] = rc
			}
		}
	}
	applyStart := time.Now()
	var block uint64
	for _, lg := range logs {
		if lg.BlockNumber != block {
			block = lg.BlockNumber
			rep.advanceClock(times[block])
		}
		if err := rep.apply(lg); err != nil {
			return fmt.Errorf("%w: block %d log %d: %v", ErrDiverged, lg.BlockNumber, lg.Index, err)
		}
	}
	rep.advanceClock(blockTime(head))
	rep.mu.Lock()
	rep.processed = to
	rep.headTime = blockTime(head)
	now := time.Now()
	metrics.ReplicaCatchUps.Add(1)
	metrics.ReplicaBlocks.Add(to - from + 1)
	metrics.ReplicaFetchNs.Add(uint64(applyStart.Sub(fetchStart)))
	metrics.ReplicaApplyNs.Add(uint64(now.Sub(applyStart)))
	metrics.ReplicaLagNs.Add(uint64(max(now.Sub(blockTime(head)), 0)))
	for h, rc := range rcpts {
		for _, ch := range rep.waiting[h] {
			ch <- rc // buffered: one receipt per registration
		}
		delete(rep.waiting, h)
	}
	close(rep.changed)
	rep.changed = make(chan struct{})
	rep.mu.Unlock()
	return nil
}

func (rep *Replica) advanceClock(t time.Time) {
	if d := t.Sub(rep.clk.Now()); d > 0 {
		rep.clk.Advance(d)
	}
}

// WaitBlock waits until the events of block n are applied.
func (rep *Replica) WaitBlock(ctx context.Context, n uint64) error {
	for {
		rep.mu.Lock()
		done, ch, err := rep.processed >= n, rep.changed, rep.err
		rep.mu.Unlock()
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

// WaitTime waits until the chain's time (the last processed block's timestamp) reaches t.
func (rep *Replica) WaitTime(ctx context.Context, t time.Time) error {
	for {
		rep.mu.Lock()
		done, ch, err := !rep.headTime.Before(t), rep.changed, rep.err
		rep.mu.Unlock()
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

// HeadTime is the timestamp of the last processed block (the chain's notion of now).
func (rep *Replica) HeadTime() time.Time { rep.mu.Lock(); defer rep.mu.Unlock(); return rep.headTime }

// Processed is the last block whose events the replica has applied.
func (rep *Replica) Processed() uint64 { rep.mu.Lock(); defer rep.mu.Unlock(); return rep.processed }

// MemberIndex is k of a current committee account, 0 if it is not a member.
func (rep *Replica) MemberIndex(a common.Address) uint64 {
	rep.mu.Lock()
	defer rep.mu.Unlock()
	return rep.accounts[a]
}

// ShareResult reports whether member k submitted a share for lock (b, C^T), and the result of
// verifying it (nil = valid).
func (rep *Replica) ShareResult(b uint64, ct wire.Digest, k uint64) (submitted bool, err error) {
	rep.mu.Lock()
	defer rep.mu.Unlock()
	err, submitted = rep.shares[shareKey{b, ct, k}]
	return submitted, err
}

// ---------------------------------------------------------------- events

func h32(b [hash.Size]byte) wire.Digest { return wire.Digest(b) }

func (rep *Replica) apply(lg types.Log) error {
	if len(lg.Topics) == 0 {
		return errors.New("anonymous log")
	}
	ev, err := rep.R.ABI.EventByID(lg.Topics[0])
	if err != nil {
		return err
	}
	f := map[string]any{}
	if len(lg.Data) > 0 {
		if err := rep.R.ABI.UnpackIntoMap(f, ev.Name, lg.Data); err != nil {
			return err
		}
	}
	indexed := 0
	for _, in := range ev.Inputs {
		if in.Indexed {
			indexed++
		}
	}
	topic := func(i int) common.Hash { return lg.Topics[1+i] }
	if len(lg.Topics) != 1+indexed {
		return errors.New("wrong number of topics")
	}
	m := rep.Mem
	switch ev.Name {
	case "KeyRegistered":
		pk, err := sig.ParsePublicKey(f["pk"].([]byte))
		if err != nil {
			return err
		}
		return m.RegisterKey(f["id"].(string), pk)
	case "PolicyRegistered":
		return m.RegisterPolicy(f["pid"].(string), f["pv"].(uint64), h32(f["cp"].([hash.Size]byte)))
	case "Revoked":
		return m.Revoke(f["id"].(string))
	case "EpochRegistered":
		return rep.applyEpoch(f)
	case "Anchored":
		return rep.applyAnchor(new(big.Int).SetBytes(topic(0).Bytes()).Uint64(), f)
	case "Locked":
		b := new(big.Int).SetBytes(topic(0).Bytes()).Uint64()
		lk, err := m.Lock(b, f["v"].(uint64), h32(f["ct"].([hash.Size]byte)), h32(f["mrNew"].([hash.Size]byte)), f["holder"].(common.Address).Hex())
		if err != nil {
			return err
		}
		if uint64(lk.ExpiresAt.Unix()) != f["expiresAt"].(uint64) {
			return errors.New("lock expiry differs from the chain")
		}
		return nil
	case "ShareSubmitted":
		b := new(big.Int).SetBytes(topic(0).Bytes()).Uint64()
		ct := wire.Digest(topic(1))
		k := uint64(f["k"].(uint32))
		p, err := rep.S.DecodePartial(f["partialShare"].([]byte))
		if err != nil {
			p = pqch.Partial{} // undecodable: recorded as an invalid share
		}
		serr := m.SubmitShare(b, ct, wire.Share{K: k, Partial: p, Tau: f["tau"].([]byte)})
		if errors.Is(serr, ledger.ErrNoLock) || errors.Is(serr, ledger.ErrDuplicate) || errors.Is(serr, ledger.ErrNotMember) {
			return serr // the contract enforces these; disagreement is divergence
		}
		rep.mu.Lock()
		rep.shares[shareKey{b, ct, k}] = serr
		rep.mu.Unlock()
		return nil
	case "Finalized":
		return rep.applyFinalize(new(big.Int).SetBytes(topic(0).Bytes()).Uint64(), f)
	case "Updated":
		return rep.applyUpdate(new(big.Int).SetBytes(topic(0).Bytes()).Uint64(), f)
	case "Expired":
		return m.ApplyExpire(new(big.Int).SetBytes(topic(0).Bytes()).Uint64())
	}
	return fmt.Errorf("unknown event %s", ev.Name)
}

func (rep *Replica) applyEpoch(f map[string]any) error {
	e, t := f["e"].(uint64), int(f["t"].(uint32))
	addrs := f["members"].([]common.Address)
	keys := f["mldsaKeys"].([][]byte)
	vdh := f["vdHashes"].([][hash.Size]byte)
	pk, vds, err := rep.Dir.EpochKeys(e)
	if err != nil {
		return err
	}
	if crypto.Keccak256Hash(rep.S.EncodePublicKey(pk)) != common.Hash(f["pkHash"].([hash.Size]byte)) || len(vds) != len(addrs) {
		return errors.New("dealer output does not match the chain (pk_CH)")
	}
	ep := ledger.Epoch{E: e, N: len(addrs), T: t, PK: pk, VD: vds}
	for i := range addrs {
		mk, err := sig.ParsePublicKey(keys[i])
		if err != nil {
			return err
		}
		if crypto.Keccak256Hash(rep.S.EncodeVerifyData(vds[i])) != common.Hash(vdh[i]) {
			return fmt.Errorf("dealer output does not match the chain (VD of member %d)", i+1)
		}
		ep.Members = append(ep.Members, mk)
	}
	if err := rep.Mem.RegisterEpoch(ep); err != nil {
		return err
	}
	rep.mu.Lock()
	rep.accounts = map[common.Address]uint64{}
	for i, a := range addrs {
		rep.accounts[a] = uint64(i + 1)
	}
	rep.mu.Unlock()
	return nil
}

func (rep *Replica) applyAnchor(b uint64, f map[string]any) error {
	a, err := DecodeAnchor(rep.S, f["data"].([]byte))
	if err != nil {
		return err
	}
	if crypto.Keccak256Hash(rep.S.EncodePoly(a.CH)) != common.Hash(f["chHash"].([hash.Size]byte)) {
		return errors.New("CH_b does not match its hash")
	}
	r0, _ := rep.S.EncodeRandomness(a.R0)
	if crypto.Keccak256Hash(r0) != common.Hash(f["rHash"].([hash.Size]byte)) {
		return errors.New("r_b does not match its hash")
	}
	st := wire.BatchState{B: b, MR: h32(f["mr"].([hash.Size]byte)), CH: a.CH, R: a.R0, V: 0, E: f["e"].(uint64)}
	return rep.Mem.Anchor(st, wire.Anchored{M0: a.M0, R0: a.R0}, a.Txs, a.Ds)
}

func (rep *Replica) applyFinalize(b uint64, f map[string]any) error {
	req, err := DecodeFinalize(rep.S, f["data"].([]byte))
	if err != nil {
		return err
	}
	r, _ := rep.S.EncodeRandomness(req.RNew)
	if req.T.B != b || req.T.V+1 != f["vNew"].(uint64) || req.T.CT != h32(f["ct"].([hash.Size]byte)) ||
		req.T.MRNew != h32(f["mrNew"].([hash.Size]byte)) || crypto.Keccak256Hash(r) != common.Hash(f["rHash"].([hash.Size]byte)) {
		return errors.New("finalize data does not match the event")
	}
	return rep.Mem.Finalize(req)
}

func (rep *Replica) applyUpdate(b uint64, f map[string]any) error {
	req, err := DecodeUpdate(rep.S, f["data"].([]byte))
	if err != nil {
		return err
	}
	perTx := f["perTx"].(bool)
	if req.B != b || perTx != (req.Mode == ledger.UpdateTx) {
		return errors.New("update data does not match the event")
	}
	if !perTx {
		r, _ := rep.S.EncodeRandomness(req.RNew)
		if req.V+1 != f["vNew"].(uint64) || req.MRNew != h32(f["mrNew"].([hash.Size]byte)) ||
			crypto.Keccak256Hash(r) != common.Hash(f["rHash"].([hash.Size]byte)) {
			return errors.New("update data does not match the event")
		}
	}
	ev, err := rep.Mem.ApplyUpdate(req, f["vNew"].(uint64))
	if err != nil {
		return err
	}
	return rep.Mem.Notify(ev)
}

// WaitReceipt returns a transaction's receipt once the replica has applied the block that
// includes it. The caller registers first and asks the node once (the transaction may already
// be mined); after that, applyTo hands it the receipt from its one query per block, so the
// number of waiters adds no queries (plan §9.1, finding 42; bind.WaitMined polls once a
// second, which with 1 s blocks adds about half a block to every write, M8). The replica must
// be running (Run).
func (rep *Replica) WaitReceipt(ctx context.Context, h common.Hash) (*types.Receipt, error) {
	got := make(chan *types.Receipt, 1)
	rep.mu.Lock()
	rep.waiting[h] = append(rep.waiting[h], got)
	rep.mu.Unlock()
	defer rep.unwait(h, got)
	rc, err := rep.R.Client.TransactionReceipt(ctx, h)
	if err == nil {
		return rc, nil
	}
	if !errors.Is(err, ethereum.NotFound) && !Reconnected(err) { // a cut-off query: wait instead
		return nil, err
	}
	for {
		rep.mu.Lock()
		ch, err := rep.changed, rep.err
		rep.mu.Unlock()
		if err != nil {
			return nil, err
		}
		select {
		case rc := <-got:
			return rc, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ch: // a failure closes it too
		}
	}
}

// unwait removes a WaitReceipt registration that ended before its receipt was handed over.
func (rep *Replica) unwait(h common.Hash, got chan *types.Receipt) {
	rep.mu.Lock()
	defer rep.mu.Unlock()
	ws := rep.waiting[h]
	for i, ch := range ws {
		if ch == got {
			ws = append(ws[:i], ws[i+1:]...)
			break
		}
	}
	if len(ws) == 0 {
		delete(rep.waiting, h)
	} else {
		rep.waiting[h] = ws
	}
}

// WaitUntil waits until cond holds, re-checking it after every applied block.
func (rep *Replica) WaitUntil(ctx context.Context, cond func() bool) error {
	for {
		rep.mu.Lock()
		ch, err := rep.changed, rep.err
		rep.mu.Unlock()
		if err != nil {
			return err
		}
		if cond() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}
