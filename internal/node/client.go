package node

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"sync"

	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/deploy"
	"authpq-redac/internal/ledger/besu"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase1"
	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/roles"
	"authpq-redac/internal/rpc"
)

// Client is everything outside the committee, as one process: the consortium admin
// (registrations), the credential issuer, data owners (Phase 1 Steps 3-4) and requesters
// (Phase 2 Step 1). The harness (M7) drives the deployment through it.
type Client struct {
	E       Env
	L       *besu.Ledger // reads the chain; sends from the admin account
	Issuer  roles.Issuer
	VPS     rpc.RemoteVPS
	Entries []rpc.RemoteEntry // baselines: Entries[k-1] submits to member k's baseline node
	Stores  []payload.Store   // every node's store: members', then sidecars'

	mu    sync.Mutex
	nextB uint64
}

// OpenClient connects with the admin and issuer keys the dealer wrote to keyDir.
func OpenClient(ctx context.Context, e Env, keyDir string) (*Client, error) {
	ak, err := deploy.LoadKey(filepath.Join(keyDir, AdminKeyFile))
	if err != nil {
		return nil, err
	}
	ik, err := deploy.LoadKey(filepath.Join(keyDir, IssuerKeyFile))
	if err != nil {
		return nil, err
	}
	acct, err := ak.AccountKey()
	if err != nil {
		return nil, err
	}
	isk, err := ik.SigKey()
	if err != nil {
		return nil, err
	}
	l, err := e.openLedger(ctx, e.Topo.VPS.RPC, acct)
	if err != nil {
		return nil, err
	}
	c := &Client{E: e, L: l, Issuer: roles.Issuer{ID: e.D.IssuerID, SK: isk},
		VPS:    rpc.RemoteVPS{C: e.client(e.Topo.VPS.Listen), Timeout: e.Topo.WriteTimeout.D()},
		Stores: e.remoteStores(0, nil)}
	for _, m := range e.Topo.Members {
		c.Entries = append(c.Entries, rpc.RemoteEntry{C: e.client(m.Listen), Timeout: e.Topo.WriteTimeout.D()})
	}
	for { // batches already anchored keep their numbers
		if _, _, err := l.Batch(c.nextB); err != nil {
			break
		}
		c.nextB++
	}
	return c, nil
}

// AddRequester registers a new requester's key and issues it a credential.
func (c *Client) AddRequester(id string, attrs []wire.Attr) (sig.PrivateKey, wire.Credential, error) {
	pk, sk, err := phase1.KeyGen(rand.Reader)
	if err != nil {
		return sk, wire.Credential{}, err
	}
	if err := c.L.RegisterKey(id, pk); err != nil {
		return sk, wire.Credential{}, err
	}
	cred, err := c.Issuer.Issue(id, attrs)
	return sk, cred, err
}

// AddBatch commits and anchors a batch (Phase 1 Step 4), placing its payloads at every node.
func (c *Client) AddBatch(txs []phase1.Committed) (uint64, error) {
	c.mu.Lock()
	b := c.nextB
	c.nextB++
	c.mu.Unlock()
	st, anc, err := phase1.CommitBatch(c.E.Scheme, c.E.Ep, b, txs, rand.Reader)
	if err != nil {
		return 0, err
	}
	return b, phase1.Anchor(c.L, st, anc, txs, c.Stores)
}

// WaitApplied waits until the ledger records content commitment d for tid: the redaction
// carrying that content is finalized.
func (c *Client) WaitApplied(ctx context.Context, tid string, d wire.Digest) error {
	return c.L.Rep.WaitUntil(ctx, func() bool {
		rec, err := c.L.Tx(tid)
		return err == nil && rec.D == d
	})
}

// Close reports a failure of the client's replica or of a store connection.
func (c *Client) Close() error {
	var errs []error
	for _, s := range c.Stores {
		if rs, ok := s.(*rpc.RemoteStore); ok {
			errs = append(errs, rs.Err())
		}
	}
	return errors.Join(append(errs, c.L.Rep.Err())...)
}

// Submit sends attempt sr of request i, on a transaction of batch b, to where the scheme takes
// requests: the VPS (AuthPQ-REDAC), or a baseline entry node. B-Li's node P is fixed per block,
// (b mod n) + 1, so that one block's redactions do not conflict (docs/baselines.md, B-Li);
// B-Liu's and B-Xue's requests go round-robin, to node (i mod n) + 1.
func (c *Client) Submit(i int, b uint64, sr wire.SignedRequest, content payload.Content, cred wire.Credential) (rpc.SubmitResp, error) {
	switch c.E.Cfg.Scheme {
	case config.ProtocolAuthPQ:
		return c.VPS.Submit(sr, content, cred)
	case config.SchemeBLi:
		return c.Entries[b%uint64(len(c.Entries))].Submit(sr, content, cred)
	default:
		return c.Entries[i%len(c.Entries)].Submit(sr, content, cred)
	}
}

// PrepareSidecars has every sidecar compute the per-transaction chameleon hashes (B-Liu,
// B-Xue), after anchoring and before the measurement.
func (c *Client) PrepareSidecars(ctx context.Context) error {
	errs := make([]error, len(c.E.Topo.Sidecars))
	var wg sync.WaitGroup
	for i, sc := range c.E.Topo.Sidecars {
		wg.Go(func() { errs[i] = rpc.RemoteAttestor{C: c.E.client(sc.Listen)}.Prepare(ctx) })
	}
	wg.Wait()
	return errors.Join(errs...)
}
