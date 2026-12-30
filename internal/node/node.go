package node

import (
	"authpq-redac/internal/metrics"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"path/filepath"
	"sync"
	"time"

	"authpq-redac/internal/baseline"
	"authpq-redac/internal/clock"
	"authpq-redac/internal/cluster"
	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/deploy"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/ledger/besu"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase3"
	"authpq-redac/internal/protocol/phase4"
	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/roles"
	"authpq-redac/internal/rpc"
	"authpq-redac/internal/sidecar"
	"authpq-redac/internal/transport"
	"github.com/ethereum/go-ethereum/ethclient"

	"github.com/ethereum/go-ethereum/crypto"
)

// Env is what every node loads at start.
type Env struct {
	Cfg    config.Protocol
	Scheme *pqch.Scheme
	Topo   deploy.Topology
	D      deploy.Deployment
	Ep     ledger.Epoch
}

// LoadEnv reads the configuration, the PQCH parameters, the topology and the deployment.
func LoadEnv(cfgPath, paramsPath, topoPath, deployPath string) (Env, error) {
	var e Env
	var err error
	if e.Cfg, err = config.LoadProtocol(cfgPath); err != nil {
		return e, err
	}
	if e.Scheme, err = pqchScheme(paramsPath); err != nil {
		return e, err
	}
	if e.Topo, err = deploy.LoadTopology(topoPath); err != nil {
		return e, err
	}
	if deployPath == "" {
		return e, nil
	}
	if e.D, err = deploy.LoadDeployment(deployPath); err != nil {
		return e, err
	}
	e.Ep, err = e.D.EpochRecord(e.Scheme)
	return e, err
}

func pqchScheme(path string) (*pqch.Scheme, error) {
	p, err := pqch.LoadParams(path)
	if err != nil {
		return nil, err
	}
	return pqch.New(p)
}

// openReplica connects to a Besu node and follows the deployment's contract until ctx ends.
func (e Env) openReplica(ctx context.Context, rpcURL string) (*besu.Replica, error) {
	c, chainID, err := e.dial(ctx, rpcURL)
	if err != nil {
		return nil, err
	}
	if chainID.Uint64() != e.D.ChainID {
		c.Close()
		return nil, fmt.Errorf("node: %s is chain %v, the deployment is on chain %d", rpcURL, chainID, e.D.ChainID)
	}
	reg, err := besu.At(c, chainID, e.D.Contract, e.D.DeployBlock)
	if err != nil {
		return nil, err
	}
	rep, err := besu.NewReplica(ctx, reg, e.Scheme, e.D.Directory(e.Ep))
	if err != nil {
		return nil, err
	}
	go func() { _ = rep.Run(ctx) }() // a failure is kept in rep.Err and fails later reads
	go func() { <-ctx.Done(); c.Close() }()
	sctx, cancel := context.WithTimeout(ctx, e.Topo.WriteTimeout.D())
	defer cancel()
	if err := rep.Sync(sctx); err != nil {
		return rep, err
	}
	// The node may still be behind the dealer's setup (finding 44): wait until it has it.
	if err := rep.WaitBlock(sctx, e.D.SetupBlock); err != nil {
		return rep, fmt.Errorf("node: %s has not reached the setup block %d: %w", rpcURL, e.D.SetupBlock, err)
	}
	return rep, nil
}

// openLedger is openReplica plus a client sending from acct, with the sidecars as attestors.
func (e Env) openLedger(ctx context.Context, rpcURL string, acct *ecdsa.PrivateKey) (*besu.Ledger, error) {
	rep, err := e.openReplica(ctx, rpcURL)
	if err != nil {
		return nil, err
	}
	var attestors []besu.Attestor
	for _, sc := range e.Topo.Sidecars {
		attestors = append(attestors, rpc.RemoteAttestor{C: transport.NewClient(sc.Listen, e.Topo.MaxFrame)})
	}
	l, err := besu.NewLedger(ctx, rep, acct, attestors, e.Topo.WriteTimeout.D())
	if err != nil {
		return nil, err
	}
	// Writes go over a connection of their own, so a burst of them cannot delay the replica's
	// block reads (finding 41).
	c, chainID, err := e.dial(ctx, rpcURL)
	if err != nil {
		return nil, err
	}
	go func() { <-ctx.Done(); c.Close() }()
	if chainID.Uint64() != e.D.ChainID {
		return nil, fmt.Errorf("node: %s is chain %v, the deployment is on chain %d", rpcURL, chainID, e.D.ChainID)
	}
	return l, l.SendOver(c)
}

func (e Env) client(addr string) *transport.Client { return transport.NewClient(addr, e.Topo.MaxFrame) }

// remoteStores reaches every node's payload store: members' then sidecars'. own, if not nil,
// replaces member k's (this process's) entry.
func (e Env) remoteStores(k int, own payload.Store) []payload.Store {
	var out []payload.Store
	for i, m := range e.Topo.Members {
		if i+1 == k && own != nil {
			out = append(out, own)
			continue
		}
		out = append(out, &rpc.RemoteStore{C: e.client(m.Listen), Timeout: e.Topo.CallTimeout.D()})
	}
	for _, sc := range e.Topo.Sidecars {
		out = append(out, &rpc.RemoteStore{C: e.client(sc.Listen), Timeout: e.Topo.CallTimeout.D()})
	}
	return out
}

// listen starts a server on addr; it stops when ctx ends.
func (e Env) listen(ctx context.Context, addr string, register func(*transport.Server)) (*transport.Server, error) {
	s := transport.NewServer(e.Topo.MaxFrame)
	register(s)
	if _, err := s.Listen(addr); err != nil {
		return nil, err
	}
	go func() { <-ctx.Done(); s.Close() }()
	return s, nil
}

// ---------------------------------------------------------------- sidecar

// RunSidecar runs validator sidecar i until ctx ends: its own replica (through its validator's
// node), its own payload store on disk, attestations and staging over the network.
func RunSidecar(ctx context.Context, e Env, key deploy.Key, dataDir string) error {
	i := key.Index
	if key.Role != "sidecar" || i < 1 || i > len(e.Topo.Sidecars) {
		return errors.New("node: not a sidecar key for this topology")
	}
	acct, err := key.AccountKey()
	if err != nil {
		return err
	}
	ep := e.Topo.Sidecars[i-1]
	rep, err := e.openReplica(ctx, ep.RPC)
	if err != nil {
		return err
	}
	store, err := payload.OpenBolt(filepath.Join(dataDir, fmt.Sprintf("sidecar-%d.db", i)))
	if err != nil {
		return err
	}
	defer store.Close()
	svc := sidecar.NewService(rep, sidecar.Verifier{S: e.Scheme, Staged: store, TxCH: &baseline.TxHashes{}}, acct)
	if _, err := e.listen(ctx, ep.Listen, func(s *transport.Server) {
		rpc.ServeSidecar(s, svc)
		rpc.ServeMetrics(s, nil)
	}); err != nil {
		return err
	}
	<-ctx.Done()
	return errors.Join(rep.Err(), store.Err())
}

// ---------------------------------------------------------------- VPS

// RunVPS runs the VPS until ctx ends: it validates requests, stages their payloads at every
// node and delivers them to every member.
func RunVPS(ctx context.Context, e Env, key deploy.Key) error {
	sk, err := key.SigKey()
	if err != nil {
		return err
	}
	pk, err := e.vpsKey()
	if err != nil {
		return err
	}
	reader, err := crypto.GenerateKey() // the VPS only reads the ledger; this account never sends
	if err != nil {
		return err
	}
	l, err := e.openLedger(ctx, e.Topo.VPS.RPC, reader)
	if err != nil {
		return err
	}
	var peers []roles.Peer
	for _, m := range e.Topo.Members {
		peers = append(peers, rpc.RemotePeer{C: e.client(m.Listen), Timeout: e.Topo.CallTimeout.D()})
	}
	vps := roles.NewVPS(e.D.VPSID, sk, pk, l, e.Cfg, e.D.PolicyLookup(), e.remoteStores(0, nil), clock.Real{})
	if _, err := e.listen(ctx, e.Topo.VPS.Listen, func(s *transport.Server) {
		rpc.ServeVPS(s, vps, peers)
		rpc.ServeMetrics(s, ledgerStats(l))
	}); err != nil {
		return err
	}
	<-ctx.Done()
	return l.Rep.Err()
}

// ---------------------------------------------------------------- member

// RoundReport is one line of a member's round log (JSON), written when it coordinated a round.
type RoundReport struct {
	Kind        string        `json:"kind"`  // KindRound
	Start       time.Time     `json:"start"` // wall clock: the coordinator proposed (Authorize began)
	End         time.Time     `json:"end"`   // wall clock: the round was finalized or failed
	Round       uint64        `json:"round"`
	Coordinator uint64        `json:"coordinator"`
	M           int           `json:"m"`
	Executed    int           `json:"executed"`
	Rejected    int           `json:"rejected"`
	Deferred    int           `json:"deferred"`
	Dropped     int           `json:"dropped"`
	Batches     int           `json:"batches"`
	Adaptations int           `json:"adaptations"`
	Eligibility time.Duration `json:"eligibility_ns"` // scan of the held queue, before the snapshot
	Queued      int           `json:"queued"`         // requests held when the round started
	Propose     time.Duration `json:"propose_ns"`
	Review      time.Duration `json:"review_ns"`
	BAC         time.Duration `json:"bac_ns"`
	SpotWait    time.Duration `json:"spot_wait_ns"` // the Δ_S window waited before approvals
	Execute     time.Duration `json:"execute_ns"`
	Lock        time.Duration `json:"lock_ns"` // Phase 4 stages: the slowest batch for each
	Shares      time.Duration `json:"shares_ns"`
	Finalize    time.Duration `json:"finalize_ns"`
	Err         string        `json:"error,omitempty"`
}

// KindRound marks a RoundReport line; baseline nodes write baseline.KindRequest lines.
const KindRound = "round"

const mAdvance = "member.advance"

// rounds is a member's view of the current round. Rounds advance when their coordinator
// announces the next one (prototype rule, plan §9.1 M5: the paper fixes who coordinates round
// r but not how members agree that it ended; coordinator failure is not handled).
type rounds struct {
	mu   sync.Mutex
	r    uint64
	wake chan struct{}
	fwd  chan struct{} // the round, the queue or the chain moved: overdue requests may need forwarding
}

func (x *rounds) current() uint64 { x.mu.Lock(); defer x.mu.Unlock(); return x.r }

func (x *rounds) poke() { notify(x.wake); notify(x.fwd) }

// notify leaves one wake-up in ch, without blocking.
func notify(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (x *rounds) advance(r uint64) {
	x.mu.Lock()
	if r > x.r {
		x.r = r
	}
	x.mu.Unlock()
	x.poke()
}

// RunMember runs committee member k until ctx ends: it serves its member and store methods,
// keeps its payloads on disk, and coordinates the rounds C_{(r mod n)+1} assigns to it.
// Each round it coordinated is reported as one JSON line on log.
func RunMember(ctx context.Context, e Env, key deploy.Key, dataDir string, log io.Writer) error {
	k := key.Index
	if key.Role != "member" || k < 1 || k > len(e.Topo.Members) {
		return errors.New("node: not a member key for this topology")
	}
	acct, err := key.AccountKey()
	if err != nil {
		return err
	}
	sk, err := key.SigKey()
	if err != nil {
		return err
	}
	share, err := e.Scheme.DecodeShare(key.Share)
	if err != nil {
		return err
	}
	vpk, err := e.vpsKey()
	if err != nil {
		return err
	}
	me := e.Topo.Members[k-1]
	l, err := e.openLedger(ctx, me.RPC, acct)
	if err != nil {
		return err
	}
	store, err := payload.OpenBolt(filepath.Join(dataDir, fmt.Sprintf("member-%d.db", k)))
	if err != nil {
		return err
	}
	defer store.Close()
	m := &roles.Member{K: uint64(k), SK: sk, Share: share, S: e.Scheme, L: l, VPSPK: vpk,
		Pols: e.D.PolicyLookup(), Cfg: e.Cfg, Store: store, Rnd: rand.Reader, Clk: clock.Real{}}
	replace := phase4.ReplacePayload(store)
	var payMu sync.Mutex
	var payErrs []error
	l.Subscribe(func(f ledger.Finalized) {
		if err := replace(f); err != nil {
			payMu.Lock()
			payErrs = append(payErrs, err)
			payMu.Unlock()
		}
	})

	if e.Cfg.Baseline() {
		err := runBaseline(ctx, e, k, share, l, store, log)
		payMu.Lock()
		defer payMu.Unlock()
		return errors.Join(append(payErrs, err, l.Rep.Err(), store.Err())...)
	}

	var peers []roles.Peer
	var remotes []rpc.RemotePeer
	for j, ep := range e.Topo.Members {
		if j+1 == k {
			peers = append(peers, roles.LocalPeer{M: m})
			continue
		}
		rp := rpc.RemotePeer{C: e.client(ep.Listen), Timeout: e.Topo.CallTimeout.D()}
		peers = append(peers, rp)
		remotes = append(remotes, rp)
	}
	co := &cluster.Coordinator{Self: m, Peers: peers, Stores: e.remoteStores(k, store), Scheme: e.Scheme,
		Cfg: e.Cfg, Wait: time.Sleep}

	x := &rounds{wake: make(chan struct{}, 1), fwd: make(chan struct{}, 1)}
	m.Changed = x.poke // batches freed by an execution that ended: a waiting coordinator re-checks
	_, err = e.listen(ctx, me.Listen, func(s *transport.Server) {
		rpc.ServeMember(s, m)
		rpc.ServeStore(s, store)
		rpc.ServeMetrics(s, ledgerStats(l))
		rpc.ServePing(s)
		rpc.ServeProbe(s, k, memberAddrs(e), e.Topo.MaxFrame, e.Topo.CallTimeout.D())
		transport.Handle(s, rpc.MethodReceive, func(_ context.Context, v wire.Validated) (struct{}, error) {
			m.Receive(v)
			x.poke() // a coordinator waiting for a full batch re-checks
			return struct{}{}, nil
		})
		transport.Handle(s, mAdvance, func(_ context.Context, r uint64) (struct{}, error) { x.advance(r); return struct{}{}, nil })
	})
	if err != nil {
		return err
	}

	go forwardOverdue(ctx, m, l.Rep, x, peers)

	enc := json.NewEncoder(log)
	var encMu sync.Mutex
	report := func(start time.Time, r uint64, res *cluster.RoundResult, err error) {
		rep := RoundReport{Kind: KindRound, Start: start.UTC(), End: time.Now().UTC(), Round: r, Coordinator: uint64(k), M: len(res.Out.Snapshot.Items), Executed: len(res.Executed),
			Rejected: len(res.Rejected), Deferred: len(res.Deferred), Dropped: len(res.Dropped), Batches: res.Batches,
			Adaptations: res.Adaptations, Eligibility: res.T.Eligibility, Queued: res.T.Queued, Propose: res.T.Propose, Review: res.T.Review, SpotWait: res.T.SpotWait, BAC: res.T.BAC, Execute: res.T.Execute,
			Lock: res.T.Lock, Shares: res.T.Shares, Finalize: res.T.Finalize}
		if err != nil {
			rep.Err = err.Error()
		}
		encMu.Lock()
		defer encMu.Unlock()
		_ = enc.Encode(rep)
	}
	// advance ends round r for authorization: every member moves to r + 1.
	advance := func(r uint64) {
		x.advance(r + 1)
		var wg sync.WaitGroup
		for _, p := range remotes {
			wg.Go(func() {
				cctx, cancel := context.WithTimeout(ctx, e.Topo.CallTimeout.D())
				defer cancel()
				_ = p.C.Call(cctx, mAdvance, r+1, nil)
			})
		}
		wg.Wait()
	}
	var executing sync.WaitGroup
	for ctx.Err() == nil {
		r := x.current()
		if phase3.CoordinatorForRound(r, e.Cfg.N) != uint64(k) {
			x.waitFor(ctx, 0)
			continue
		}
		start := time.Now()
		res, err := co.Authorize(r)
		if errors.Is(err, cluster.ErrNotReady) {
			x.waitFor(ctx, untilOldestDue(m, e.Cfg))
			continue
		}
		if err != nil { // no BAC: the next coordinator re-proposes
			report(start, r, &res, err)
			advance(r)
			continue
		}
		// Rounds overlap: once the BAC exists and every member holds its requests as in flight,
		// the next coordinator starts while this round executes. The paper processes distinct
		// batches in parallel; in-flight batches are left out of later proposals, and Phase 4's
		// lock and version check keep every transition consistent (plan §9.1, finding 47).
		co.Claim(&res)
		advance(r)
		executing.Go(func() {
			err := co.Execute(&res)
			report(start, r, &res, err)
		})
	}
	executing.Wait()
	payMu.Lock()
	defer payMu.Unlock()
	return errors.Join(append(payErrs, l.Rep.Err(), store.Err())...)
}

// forwardOverdue keeps the current round's coordinator supplied with the overdue requests
// member m holds (Phase 3 Step 1), until ctx ends: it looks again whenever a block with ledger
// writes is applied (a request can become overdue), the round advances (a new coordinator) or the
// queue changes. A failed call is repeated at the next of these.
func forwardOverdue(ctx context.Context, m *roles.Member, rep *besu.Replica, x *rounds, peers []roles.Peer) {
	go func() {
		for h := m.L.Height(); ; h = m.L.Height() {
			if rep.WaitUntil(ctx, func() bool { return m.L.Height() > h }) != nil {
				return // ctx ended, or the replica failed (kept in rep.Err)
			}
			notify(x.fwd)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-x.fwd:
			_ = m.ForwardOverdue(x.current(), peers)
		}
	}
}

// runBaseline runs member k as node k of a baseline scheme (docs/baselines.md) until ctx
// ends: it serves the baseline methods and its store, and writes one JSON line per request it
// was the entry node for.
func runBaseline(ctx context.Context, e Env, k int, share pqch.Share, l *besu.Ledger, store payload.Store, log io.Writer) error {
	n := &baseline.Node{Scheme: e.Cfg.Scheme, K: uint64(k), N: e.Cfg.N, T: e.Cfg.T, S: e.Scheme, Share: share, L: l,
		Stores: e.remoteStores(k, store), Pols: e.D.PolicyLookup(), Timeout: e.Topo.CallTimeout.D(),
		RetryFor: e.Cfg.LockTimeout.D()}
	for j, ep := range e.Topo.Members {
		if j+1 == k {
			n.Peers = append(n.Peers, baseline.LocalPeer{N: n})
			continue
		}
		n.Peers = append(n.Peers, rpc.RemoteBaseline{C: e.client(ep.Listen)})
	}
	var mu sync.Mutex
	enc := json.NewEncoder(log)
	n.Report = func(r baseline.Report) {
		mu.Lock()
		defer mu.Unlock()
		_ = enc.Encode(r)
	}
	if _, err := e.listen(ctx, e.Topo.Members[k-1].Listen, func(s *transport.Server) {
		rpc.ServeBaseline(s, n)
		rpc.ServeStore(s, store)
		rpc.ServeMetrics(s, ledgerStats(l))
	}); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

// memberAddrs is every member's listen address, member k's at k − 1.
func memberAddrs(e Env) []string {
	out := make([]string, len(e.Topo.Members))
	for i, m := range e.Topo.Members {
		out[i] = m.Listen
	}
	return out
}

// untilOldestDue is how long until the oldest held request reaches T_max (when a batch below
// B_min becomes ready); 0 (wait for an arrival) if none is held. If it is already due but the
// batch was not ready (its requests were not eligible), the coordinator re-checks after T_max.
func untilOldestDue(m *roles.Member, cfg config.Protocol) time.Duration {
	var oldest int64
	for _, v := range m.Pending() {
		if ts := v.VE.SR.R.TS; oldest == 0 || ts < oldest {
			oldest = ts
		}
	}
	if oldest == 0 {
		return 0
	}
	if d := time.Until(time.Unix(0, oldest).Add(cfg.TMax.D())); d > 0 {
		return d
	}
	return cfg.TMax.D()
}

// waitFor waits for a wake-up, d (if positive), or the end of ctx.
func (x *rounds) waitFor(ctx context.Context, d time.Duration) {
	var timer <-chan time.Time
	if d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		timer = t.C
	}
	select {
	case <-ctx.Done():
	case <-x.wake:
	case <-timer:
	}
}

func (e Env) vpsKey() (sig.PublicKey, error) { return sig.ParsePublicKey(e.D.VPSKey) }

// dialRetry is how often a node retries a Besu endpoint that is not up yet. Source: the
// network's block period (1 s, deploy/besu genesis): nothing is missed by retrying once a block.
const dialRetry = time.Second

// dial connects to a Besu node, retrying while it is starting, for at most the topology's
// write timeout (containers start together; the network may still be coming up).
func (e Env) dial(ctx context.Context, url string) (*ethclient.Client, *big.Int, error) {
	ctx, cancel := context.WithTimeout(ctx, e.Topo.WriteTimeout.D())
	defer cancel()
	for {
		c, id, err := besu.Dial(ctx, url)
		if err == nil {
			return c, id, nil
		}
		if c != nil {
			c.Close()
		}
		select {
		case <-ctx.Done():
			return nil, nil, fmt.Errorf("node: %s: %w", url, err)
		case <-time.After(dialRetry):
		}
	}
}

// ledgerStats converts a ledger client's statistics for metrics.
func ledgerStats(l *besu.Ledger) func() map[string]metrics.Chain {
	return func() map[string]metrics.Chain {
		out := map[string]metrics.Chain{}
		for k, v := range l.Stats() {
			out[k] = metrics.Chain{Txs: v.Txs, Gas: v.Gas, Calldata: v.Calldata}
		}
		return out
	}
}
