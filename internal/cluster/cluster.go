// Package cluster runs every AuthPQ-REDAC role in one process (milestone M3), over the
// in-memory ledger or, through a Backend, over the Besu network (M4). It is used by the
// protocol and attack tests and for the first pilot measurements; M5 replaces the direct
// calls with network transport between processes.
package cluster

import (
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

	// Network, if set, puts the members and stores behind a transport: it returns the peers and
	// stores the VPS and coordinators use instead of the local ones, and a function that stops
	// it. Nil means direct calls.
	Network func(members []*roles.Member, stores []payload.Store) ([]roles.Peer, []payload.Store, func(), error)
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

	Peers   []roles.Peer // Peers[k-1] reaches member k (in this process, or over the network)
	closers []func()

	mu       sync.Mutex
	policies map[string]wire.Policy
	round    uint64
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
	for _, m := range c.Members {
		c.Peers = append(c.Peers, roles.LocalPeer{M: m})
	}
	if o.Network != nil {
		peers, stores, stop, err := o.Network(c.Members, c.Stores)
		if err != nil {
			c.Close()
			return nil, err
		}
		c.Peers, c.Stores = peers, stores
		c.closers = append(c.closers, stop)
	}
	c.VPS = roles.NewVPS("vps", vsk, vpk, c.L, o.Cfg, c.Policy, c.Stores, o.Clk)
	for _, s := range localStores(c.Members) { // the backend keeps its sidecars' stores current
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

// Broadcast delivers (VR_i, VE_i) to every member.
func (c *Cluster) Broadcast(v wire.Validated) {
	var wg sync.WaitGroup
	for _, p := range c.Peers {
		wg.Go(func() { _ = p.Receive(v) })
	}
	wg.Wait()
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

// Close stops the network and releases the backend.
func (c *Cluster) Close() {
	for _, f := range c.closers {
		f()
	}
	c.closers = nil
	if c.B.Close != nil {
		c.B.Close()
	}
}

func localStores(ms []*roles.Member) []payload.Store {
	out := make([]payload.Store, len(ms))
	for i, m := range ms {
		out[i] = m.Store
	}
	return out
}

func (c *Cluster) nextRound() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.round
	c.round++
	return r
}

// Coordinator returns member k's round logic, reaching the members through c.Peers.
func (c *Cluster) Coordinator(k uint64) *Coordinator {
	return &Coordinator{Self: c.Members[k-1], Peers: c.Peers, Stores: c.Stores, Scheme: c.O.Scheme,
		Cfg: c.O.Cfg, Wait: c.O.Wait}
}

// Authorize runs Phase 3 for the next round, coordinated by C_{(r mod n)+1}. Every member
// first forwards its overdue requests to that coordinator, as the nodes do continuously.
func (c *Cluster) Authorize() (RoundResult, error) {
	r := c.nextRound()
	c.ForwardOverdue(r)
	return c.Coordinator(phase3.CoordinatorForRound(r, c.O.Cfg.N)).Authorize(r)
}

// ForwardOverdue makes every member forward its overdue requests to round r's coordinator. A
// failed call is sent again with the member's next forwarding.
func (c *Cluster) ForwardOverdue(r uint64) {
	var wg sync.WaitGroup
	for _, m := range c.Members {
		wg.Go(func() { _ = m.ForwardOverdue(r, c.Peers) })
	}
	wg.Wait()
}

// Execute runs Phase 4 for an authorization output, with the round's coordinator as executor.
func (c *Cluster) Execute(res *RoundResult) error { return c.Coordinator(res.Coordinator).Execute(res) }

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
