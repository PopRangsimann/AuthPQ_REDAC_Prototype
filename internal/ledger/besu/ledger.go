package besu

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"sync"
	"time"

	"authpq-redac/internal/crypto/hash"
	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/protocol/wire"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

// Attestor is one validator's verification sidecar, as the client sees it (decision D6).
// AttestFinalize receives EncodeFinalize's bytes; both return a 65-byte ECDSA attestation.
type Attestor interface {
	AttestFinalize(ctx context.Context, data []byte) ([]byte, error)
	AttestExpire(ctx context.Context, b uint64) ([]byte, error)
	AttestUpdate(ctx context.Context, data []byte) ([]byte, error)
}

// TimestampUnit is the resolution of block timestamps, and so of lock timeouts.
// Source: the EVM's block.timestamp is in seconds.
const TimestampUnit = time.Second

// byzantineFactor is the 3 in n ≥ 3f + 1. Source: QBFT tolerates f faulty validators of
// n ≥ 3f + 1, as the paper's committee does (Section III-A).
const byzantineFactor = 3

// Quorum is the attestations the contract requires: n − f of n sidecars, f = ⌊(n−1)/3⌋.
func Quorum(validators int) int { return validators - (validators-1)/byzantineFactor }

// OpStats counts one contract method's successful transactions.
type OpStats struct {
	Txs      uint64
	Gas      uint64
	Calldata uint64 // bytes
}

// Ledger implements ledger.Ledger on the Besu network. Writes are contract transactions sent
// from this process's account; each returns once its block is applied to the local replica,
// so a caller reads its own writes. Reads are answered by the replica.
type Ledger struct {
	R         *Registry
	Rep       *Replica
	S         *pqch.Scheme
	Dir       Directory
	Account   *ecdsa.PrivateKey // this process's account
	Attestors []Attestor
	Quorum    int           // attestations the contract requires (read from the contract)
	Timeout   time.Duration // bound on one write, including waiting for its block

	mu    sync.Mutex
	stats map[string]OpStats
}

// NewLedger returns a client for the replica's registry, sending from key.
func NewLedger(ctx context.Context, rep *Replica, key *ecdsa.PrivateKey, attestors []Attestor, timeout time.Duration) (*Ledger, error) {
	if timeout <= 0 {
		return nil, errors.New("besu: write timeout must be positive")
	}
	out, err := rep.R.Call(ctx, "attestQuorum")
	if err != nil {
		return nil, err
	}
	q := out[0].(*big.Int)
	if !q.IsInt64() {
		return nil, fmt.Errorf("besu: quorum %v out of range", q)
	}
	// A client without (enough) attestors can still register, anchor, lock and submit shares;
	// its finalize and expire calls fail with the attestation count.
	return &Ledger{R: rep.R, Rep: rep, S: rep.S, Dir: rep.Dir, Account: key, Attestors: attestors,
		Quorum: int(q.Int64()), Timeout: timeout, stats: map[string]OpStats{}}, nil
}

// SendOver makes the ledger send its transactions over c, a connection of its own, while the
// replica keeps reading blocks over its connection. Besu answers one connection's requests in
// order, so on a shared one a burst of writes (a coordinator estimating and sending ≈ 40 large
// transactions at once) delayed the replica's block reads and every receipt behind them by
// more than 10 blocks (plan §9.1, finding 41). c must reach the same chain.
func (l *Ledger) SendOver(c *ethclient.Client) error {
	r, err := At(c, l.R.ChainID, l.R.Addr, l.R.DeployBlock)
	if err != nil {
		return err
	}
	l.R = r
	return nil
}

// Address is this client's account.
func (l *Ledger) Address() common.Address { return crypto.PubkeyToAddress(l.Account.PublicKey) }

// Stats returns per-method transaction counts, gas and calldata bytes.
func (l *Ledger) Stats() map[string]OpStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]OpStats, len(l.stats))
	for k, v := range l.stats {
		out[k] = v
	}
	return out
}

// revertErrs maps contract errors to the ledger's errors, so callers react to both backends
// the same way.
var revertErrs = map[string]error{
	"Exists": ledger.ErrExists, "Unknown": ledger.ErrUnknown, "BadEpoch": ledger.ErrVersion,
	"NotMember": ledger.ErrNotMember, "VersionMismatch": ledger.ErrVersion, "LockActive": ledger.ErrLocked,
	"NoLock": ledger.ErrNoLock, "Duplicate": ledger.ErrDuplicate, "NotExpired": ledger.ErrNotExpired,
}

func mapErr(err error) error {
	var re RevertError
	if errors.As(err, &re) {
		if le, ok := revertErrs[re.Name]; ok {
			return fmt.Errorf("%w: %w", le, re)
		}
	}
	return err
}

func (l *Ledger) send(method string, args ...any) error {
	ctx, cancel := context.WithTimeout(context.Background(), l.Timeout)
	defer cancel()
	return l.sendCtx(ctx, method, args...)
}

func (l *Ledger) sendCtx(ctx context.Context, method string, args ...any) error {
	rc, err := l.R.SendWait(ctx, l.Account, l.Rep.WaitReceipt, method, args...)
	if err != nil {
		return fmt.Errorf("besu %s: %w", method, mapErr(err))
	}
	if err := l.Rep.WaitBlock(ctx, rc.BlockNumber.Uint64()); err != nil {
		return fmt.Errorf("besu %s: replica: %w", method, err)
	}
	// The calldata is the packed call itself: no query, so a node that is briefly unreachable
	// cannot make it read as zero.
	input, err := l.R.ABI.Pack(method, args...)
	if err != nil {
		return fmt.Errorf("besu %s: %w", method, err)
	}
	calldata := len(input)
	l.mu.Lock()
	s := l.stats[method]
	s.Txs++
	s.Gas += rc.GasUsed
	s.Calldata += uint64(calldata)
	l.stats[method] = s
	l.mu.Unlock()
	return nil
}

// ---------------------------------------------------------------- registries

func (l *Ledger) RegisterKey(id string, pk sig.PublicKey) error {
	return l.send("registerKey", id, pk.Bytes())
}

func (l *Ledger) Key(id string) (sig.PublicKey, bool) { return l.Rep.Mem.Key(id) }

func (l *Ledger) RegisterPolicy(pid string, pv uint64, cp wire.Digest) error {
	return l.send("registerPolicy", pid, pv, [hash.Size]byte(cp))
}

func (l *Ledger) PolicyCommit(pid string, pv uint64) (wire.Digest, bool) {
	return l.Rep.Mem.PolicyCommit(pid, pv)
}

func (l *Ledger) RegisterEpoch(ep ledger.Epoch) error {
	accts, err := l.Dir.Accounts(ep.E)
	if err != nil {
		return err
	}
	if len(accts) != ep.N || len(ep.Members) != ep.N || len(ep.VD) != ep.N {
		return fmt.Errorf("ledger: malformed epoch %d", ep.E)
	}
	keys := make([][]byte, ep.N)
	vdh := make([][hash.Size]byte, ep.N)
	for i := range ep.N {
		keys[i] = ep.Members[i].Bytes()
		vdh[i] = crypto.Keccak256Hash(l.S.EncodeVerifyData(ep.VD[i]))
	}
	pkh := crypto.Keccak256Hash(l.S.EncodePublicKey(ep.PK))
	return l.send("registerEpoch", ep.E, uint32(ep.T), accts, keys, vdh, [hash.Size]byte(pkh))
}

func (l *Ledger) Epoch() ledger.Epoch { return l.Rep.Mem.Epoch() }

func (l *Ledger) Revoke(id string) error { return l.send("revoke", id) }

func (l *Ledger) RevokedAt(id string, h uint64) bool { return l.Rep.Mem.RevokedAt(id, h) }

// ---------------------------------------------------------------- batches

func (l *Ledger) Anchor(st wire.BatchState, anc wire.Anchored, txs []wire.TxContext, ds []wire.Digest) error {
	if st.V != 0 || !reflect.DeepEqual(st.R, anc.R0) || st.E != l.Rep.Mem.Epoch().E {
		return fmt.Errorf("ledger: malformed anchor for batch %d", st.B)
	}
	data, err := EncodeAnchor(l.S, AnchorData{M0: anc.M0, CH: st.CH, R0: anc.R0, Txs: txs, Ds: ds})
	if err != nil {
		return err
	}
	r, err := l.S.EncodeRandomness(st.R)
	if err != nil {
		return err
	}
	return l.send("anchor", st.B, [hash.Size]byte(st.MR), crypto.Keccak256Hash(l.S.EncodePoly(st.CH)),
		crypto.Keccak256Hash(r), data)
}

func (l *Ledger) Height() uint64               { return l.Rep.Mem.Height() }
func (l *Ledger) BlockTime(h uint64) time.Time { return l.Rep.Mem.BlockTime(h) }
func (l *Ledger) Batch(b uint64) (wire.BatchState, wire.Anchored, error) {
	return l.Rep.Mem.Batch(b)
}
func (l *Ledger) BatchAt(b, h uint64) (wire.BatchState, error)       { return l.Rep.Mem.BatchAt(b, h) }
func (l *Ledger) Tx(tid string) (ledger.TxRecord, error)             { return l.Rep.Mem.Tx(tid) }
func (l *Ledger) TxAt(tid string, h uint64) (ledger.TxRecord, error) { return l.Rep.Mem.TxAt(tid, h) }
func (l *Ledger) Prove(b uint64, idx []int, h uint64) (merkle.Proof, []wire.Digest, error) {
	return l.Rep.Mem.Prove(b, idx, h)
}

// ---------------------------------------------------------------- Phase 4 Step 4

// Lock locks batch b from this client's account (the contract records the account as
// holder; the holder argument is not used).
func (l *Ledger) Lock(b, v uint64, ct, mrNew wire.Digest, _ string) (ledger.Lock, error) {
	if err := l.send("lock", b, v, [hash.Size]byte(ct), [hash.Size]byte(mrNew)); err != nil {
		return ledger.Lock{}, err
	}
	lk, ok := l.Rep.Mem.ActiveLock(b)
	if !ok || lk.CT != ct {
		return ledger.Lock{}, fmt.Errorf("besu: lock on batch %d not visible after its block", b)
	}
	return lk, nil
}

func (l *Ledger) ActiveLock(b uint64) (ledger.Lock, bool) { return l.Rep.Mem.ActiveLock(b) }

// SubmitShare submits this client's share; sh.K must be this account's member index. Like
// the in-memory ledger, it returns the share's verification result once it is recorded.
func (l *Ledger) SubmitShare(b uint64, ct wire.Digest, sh wire.Share) error {
	if k := l.Rep.MemberIndex(l.Address()); k == 0 || k != sh.K {
		return ledger.ErrNotMember
	}
	if err := l.send("submitShare", b, [hash.Size]byte(ct), l.S.EncodePartial(sh.Partial), sh.Tau); err != nil {
		return err
	}
	submitted, err := l.Rep.ShareResult(b, ct, sh.K)
	if !submitted {
		return fmt.Errorf("besu: share for batch %d not visible after its block", b)
	}
	return err
}

func (l *Ledger) Shares(b uint64, ct wire.Digest) []wire.Share { return l.Rep.Mem.Shares(b, ct) }

// attest asks every sidecar and returns the first Quorum attestations, in sidecar order.
func (l *Ledger) attest(ctx context.Context, ask func(Attestor) ([]byte, error)) ([][]byte, error) {
	sigs := make([][]byte, len(l.Attestors))
	errs := make([]error, len(l.Attestors))
	var wg sync.WaitGroup
	for i, a := range l.Attestors {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sigs[i], errs[i] = ask(a)
		}()
	}
	wg.Wait()
	var out [][]byte
	for i := range sigs {
		if errs[i] == nil && len(out) < l.Quorum {
			out = append(out, sigs[i])
		}
	}
	if len(out) < l.Quorum {
		return nil, fmt.Errorf("besu: %d of %d sidecars attested, %d needed: %w", len(out), len(l.Attestors), l.Quorum, errors.Join(errs...))
	}
	return out, nil
}

// Finalize checks the transition against the replica (the same checks as the in-memory
// ledger, so callers get the same errors), collects a quorum of sidecar attestations and
// sends the finalize transaction.
func (l *Ledger) Finalize(req ledger.FinalizeRequest) error {
	if err := l.Rep.Mem.CheckTransition(req.T); err != nil {
		return err
	}
	data, err := EncodeFinalize(l.S, req)
	if err != nil {
		return err
	}
	r, err := l.S.EncodeRandomness(req.RNew)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), l.Timeout)
	defer cancel()
	sigs, err := l.attest(ctx, func(a Attestor) ([]byte, error) { return a.AttestFinalize(ctx, data) })
	if err != nil {
		return fmt.Errorf("attest finalize: %w", err)
	}
	t := req.T
	return l.sendCtx(ctx, "finalize", t.B, t.V, [hash.Size]byte(t.CT), [hash.Size]byte(t.MRNew),
		crypto.Keccak256Hash(r), data, sigs)
}

// Expire releases an expired lock with fewer than t valid shares.
func (l *Ledger) Expire(b uint64) error {
	lk, ok := l.Rep.Mem.ActiveLock(b)
	if !ok {
		return ledger.ErrNoLock
	}
	if l.Rep.HeadTime().Before(lk.ExpiresAt) {
		return ledger.ErrNotExpired
	}
	if len(l.Rep.Mem.Shares(b, lk.CT)) >= l.Rep.Mem.Epoch().T {
		return ledger.ErrQuorumShares
	}
	ctx, cancel := context.WithTimeout(context.Background(), l.Timeout)
	defer cancel()
	sigs, err := l.attest(ctx, func(a Attestor) ([]byte, error) { return a.AttestExpire(ctx, b) })
	if err != nil {
		return err
	}
	return l.sendCtx(ctx, "expire", b, sigs)
}

// Update sends a baseline redaction (docs/baselines.md, rule 6): it checks the state against
// the replica (so callers get the same errors as from the in-memory ledger), collects a quorum
// of sidecar attestations and sends updateBatch or updateTx.
func (l *Ledger) Update(req ledger.UpdateRequest) error {
	if _, err := l.Rep.Mem.UpdateState(req); err != nil {
		return err
	}
	data, err := EncodeUpdate(l.S, req)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), l.Timeout)
	defer cancel()
	sigs, err := l.attest(ctx, func(a Attestor) ([]byte, error) { return a.AttestUpdate(ctx, data) })
	if err != nil {
		return fmt.Errorf("attest update: %w", err)
	}
	if req.Mode == ledger.UpdateTx {
		return l.sendCtx(ctx, "updateTx", req.B, data, sigs)
	}
	r, err := l.S.EncodeRandomness(req.RNew)
	if err != nil {
		return err
	}
	return l.sendCtx(ctx, "updateBatch", req.B, req.V, [hash.Size]byte(req.MRNew), crypto.Keccak256Hash(r), data, sigs)
}

// UpdateState is the replica's view of a baseline redaction's state (memory.Ledger.UpdateState).
func (l *Ledger) UpdateState(req ledger.UpdateRequest) (ledger.UpdateState, error) {
	return l.Rep.Mem.UpdateState(req)
}

func (l *Ledger) Subscribe(f func(ledger.Finalized)) { l.Rep.Mem.Subscribe(f) }

// Sync brings the replica up to the chain's current head, so reads see other processes'
// writes (e.g. shares submitted by other members).
// WaitFor waits, up to the ledger's timeout, until cond holds on this replica, re-checking
// after every block the replica applies from its subscription. Unlike Sync it sends no query
// to the node, so waiting costs the chain nothing.
func (l *Ledger) WaitFor(cond func() bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), l.Timeout)
	defer cancel()
	return l.Rep.WaitUntil(ctx, cond)
}

func (l *Ledger) Sync() error {
	ctx, cancel := context.WithTimeout(context.Background(), l.Timeout)
	defer cancel()
	return l.Rep.Sync(ctx)
}

var (
	_ ledger.Ledger  = (*Ledger)(nil)
	_ ledger.Updater = (*Ledger)(nil)
)
