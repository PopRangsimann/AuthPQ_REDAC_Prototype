package attacks

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"testing"
	"time"

	"authpq-redac/internal/clock"
	"authpq-redac/internal/cluster"
	"authpq-redac/internal/cluster/besunet"
	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase1"
	"authpq-redac/internal/protocol/phase2"
	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/roles"
	"authpq-redac/internal/rpc"
)

const paramsFile = "../../params/pqch_params.json"

// The tests run on the in-memory ledger, or on the Besu network when AUTHPQ_BESU_RPC names a
// node's websocket endpoint (start the network with deploy/besu/up.sh). With
// AUTHPQ_TRANSPORT=tcp every member and store is reached over TCP + CBOR (rpc.Loopback).
const (
	transportEnv     = "AUTHPQ_TRANSPORT"
	transportTCP     = "tcp"
	tcpMaxFrame      = 16 << 20 // functional test value: larger than any test message
	besuEnv          = "AUTHPQ_BESU_RPC"
	besuNetworkFile  = "../../deploy/besu/qbft-config.json"
	besuWriteTimeout = time.Minute // functional test value: generous bound on one write
)

// besuValidators reads the validator count from the network's own configuration.
func besuValidators(t testing.TB) int {
	b, err := os.ReadFile(besuNetworkFile)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Blockchain struct {
			Nodes struct{ Count int } `json:"nodes"`
		} `json:"blockchain"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil || cfg.Blockchain.Nodes.Count < 1 {
		t.Fatalf("%s: validator count: %v", besuNetworkFile, err)
	}
	return cfg.Blockchain.Nodes.Count
}

// testCfg is a protocol configuration for functional tests only. These values are not used
// for any measurement; they only need to satisfy the paper's constraints (n = 3f + 1,
// t = n − f) and make every time rule observable with a manual clock.
func testCfg(n, t int, p float64) config.Protocol {
	c := config.Protocol{
		N: n, T: t, SpotCheckRate: p,
		DeltaS: config.Duration(time.Second), DeltaNet: config.Duration(100 * time.Millisecond),
		WR: config.Duration(time.Minute), DeltaClk: config.Duration(time.Second),
		BMin: 1, BMax: 64, TMax: config.Duration(10 * time.Second), WLambda: config.Duration(10 * time.Second),
		LockTimeout: config.Duration(30 * time.Second), Transitions: config.TransitionsPerBatch,
		Scheme: config.ProtocolAuthPQ, Sources: map[string]string{},
	}
	for _, k := range []string{"n", "t", "p", "delta_s", "delta_net", "w_r", "delta_clk",
		"b_min", "b_max", "t_max", "w_lambda", "lock_timeout", "transitions", "scheme"} {
		c.Sources[k] = "functional test value"
	}
	return c
}

type requester struct {
	id   string
	sk   sig.PrivateKey
	cred wire.Credential
}

type fixture struct {
	t     testing.TB
	c     *cluster.Cluster
	net   *besunet.Net  // nil on the in-memory ledger
	lb    *rpc.Loopback // nil when members are called directly
	clk   *clock.Manual
	pol   wire.Policy
	rq    []requester
	tids  [][]string // tids[b][pos]
	rnd   *rand.ChaCha8
	stale []string
	nKeys int // blocks made by block()
}

// newFixture builds a cluster with nBatches batches of nTx transactions each, one policy that
// permits "redact" to requesters with role=auditor, and two such requesters.
func newFixture(t testing.TB, cfg config.Protocol, nBatches, nTx int) *fixture {
	t.Helper()
	return newFixtureWith(t, cfg, nBatches, nTx, nil)
}

// newFixtureWith is newFixture with the coordinator's view of the members replaced by
// wrap(peers): a test can make a member faulty or count the calls it receives.
func newFixtureWith(t testing.TB, cfg config.Protocol, nBatches, nTx int, wrap func([]roles.Peer) []roles.Peer) *fixture {
	t.Helper()
	s, err := phase1.GlobalSetup(paramsFile)
	if err != nil {
		t.Fatal(err)
	}
	rnd := rand.NewChaCha8([32]byte{byte(nBatches), byte(nTx), byte(cfg.N)})
	clk := clock.NewManual(time.Unix(1_700_000_000, 0))
	var net *besunet.Net
	var open func(cluster.Options) (cluster.Backend, error)
	if url := os.Getenv(besuEnv); url != "" {
		net = &besunet.Net{Cfg: besunet.Config{RPC: url, Validators: besuValidators(t), WriteTimeout: besuWriteTimeout}}
		open = net.Open
		clk = clock.NewManual(time.Now()) // request times near the chain's block times
	}
	var lb *rpc.Loopback
	var network func([]*roles.Member, []payload.Store) ([]roles.Peer, []payload.Store, func(), error)
	if os.Getenv(transportEnv) == transportTCP {
		lb = &rpc.Loopback{MaxFrame: tcpMaxFrame, Timeout: besuWriteTimeout}
		network = lb.Network
	}
	if wrap != nil {
		inner := network
		network = func(ms []*roles.Member, st []payload.Store) ([]roles.Peer, []payload.Store, func(), error) {
			if inner != nil {
				peers, st2, closer, err := inner(ms, st)
				return wrap(peers), st2, closer, err
			}
			var peers []roles.Peer
			for _, m := range ms {
				peers = append(peers, roles.LocalPeer{M: m})
			}
			return wrap(peers), st, func() {}, nil
		}
	}
	c, err := cluster.New(cluster.Options{Cfg: cfg, Scheme: s, Clk: clk, Wait: clk.Advance, Rnd: rnd, Epoch: 1,
		Backend: open, Network: network})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if lb != nil {
			for _, st := range c.Stores {
				if rs, ok := st.(*rpc.RemoteStore); ok && rs.Err() != nil {
					t.Errorf("remote store: %v", rs.Err())
				}
			}
		}
		if net != nil {
			if err := net.Err(); err != nil {
				t.Errorf("replica: %v", err)
			}
		}
		c.Close()
	})
	f := &fixture{t: t, c: c, net: net, lb: lb, clk: clk, rnd: rnd,
		pol: wire.Policy{PID: "GDPR-erasure", Version: 1, Ops: []string{"redact"},
			Require: []wire.Attr{{Key: "role", Value: "auditor"}}}}
	if err := c.AddPolicy(f.pol); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		id := fmt.Sprintf("AU-%d", i)
		sk, cred, err := c.AddRequester(id, []wire.Attr{{Key: "role", Value: "auditor"}})
		if err != nil {
			t.Fatal(err)
		}
		f.rq = append(f.rq, requester{id, sk, cred})
	}
	for b := range nBatches {
		var txs []phase1.Committed
		var tids []string
		for i := range nTx {
			tid := fmt.Sprintf("tx-%d-%d", b, i)
			tx, err := phase1.CommitTransaction(tid, "DO-1", "record", f.pol, clk.Now().UnixNano(),
				[]byte("original content of "+tid), rnd)
			if err != nil {
				t.Fatal(err)
			}
			txs = append(txs, tx)
			tids = append(tids, tid)
		}
		if _, err := c.AddBatch(txs); err != nil {
			t.Fatal(err)
		}
		f.tids = append(f.tids, tids)
	}
	return f
}

// request builds a signed request by requester r on tid, with new content msg.
func (f *fixture) request(r int, tid, msg string) (wire.SignedRequest, payload.Content) {
	f.t.Helper()
	content, err := phase2.NewContent([]byte(msg), f.rnd)
	if err != nil {
		f.t.Fatal(err)
	}
	sr, err := phase2.BuildRequest(f.rq[r].id, f.rq[r].sk, tid, "redact", content, f.c.L.Epoch().E, f.clk.Now(), f.rnd)
	if err != nil {
		f.t.Fatal(err)
	}
	return sr, content
}

// submit builds and validates a request, failing the test on a validation error.
func (f *fixture) submit(r int, tid, msg string) (wire.Validated, payload.Content) {
	f.t.Helper()
	sr, content := f.request(r, tid, msg)
	v, _, err := f.c.Submit(sr, content, f.rq[r].cred)
	if err != nil {
		f.t.Fatalf("submit %s: %v", tid, err)
	}
	return v, content
}

// elapse lets d pass: on the protocol's clock, and on the Besu network also on the chain's
// clock (lock expiry follows block timestamps there).
func (f *fixture) elapse(d time.Duration) {
	f.t.Helper()
	f.clk.Advance(d)
	if f.net == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), d+besuWriteTimeout)
	defer cancel()
	rep := f.net.Admin.Rep
	if err := rep.WaitTime(ctx, rep.HeadTime().Add(d)); err != nil {
		f.t.Fatal(err)
	}
}

// sync waits until every replica, the sidecars' included, has applied the chain's current
// head (on the in-memory ledger every write is applied at once).
func (f *fixture) sync() {
	f.t.Helper()
	if f.net == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), besuWriteTimeout)
	defer cancel()
	if err := f.net.Sync(ctx); err != nil {
		f.t.Fatal(err)
	}
}

// localStores are the store objects themselves (members' and the ledger sidecars'), not the
// clients the cluster may reach them through: the place to check that old bytes were erased.
func (f *fixture) localStores() []payload.Store {
	var out []payload.Store
	for _, m := range f.c.Members {
		out = append(out, m.Store)
	}
	return append(out, f.c.B.Sidecars...)
}
