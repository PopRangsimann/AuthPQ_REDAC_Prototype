// Package besunet runs a cluster over the Besu network (milestone M4): it deploys a fresh
// BatchRegistry, starts one verification sidecar per validator (each with its own replica of
// the chain and its own payload store), and gives the consortium and every committee member
// their own account. Everything runs in this process; M5 moves the roles and sidecars into
// their own processes.
package besunet

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"sync"
	"time"

	"authpq-redac/internal/cluster"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/ledger/besu"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/sidecar"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

// Config is where the network is and how the backend uses it.
type Config struct {
	RPC          string        // websocket endpoint of a validator node
	Validators   int           // validators in the network: one sidecar each
	WriteTimeout time.Duration // bound on one ledger write, including its block
}

// byzantineFactor is the 3 in n ≥ 3f + 1. Source: QBFT tolerates f faulty validators of
// n ≥ 3f + 1, as the paper's committee does (Section III-A).
const byzantineFactor = 3

// Quorum is the attestations the contract requires: n − f of n sidecars, f = ⌊(n−1)/3⌋.
func Quorum(validators int) int { return validators - (validators-1)/byzantineFactor }

// Net is one deployment. Open is a cluster.Options.Backend; the other fields are set by it.
type Net struct {
	Cfg Config

	Client   *ethclient.Client
	Registry *besu.Registry
	Admin    *besu.Ledger   // the consortium's client
	Members  []*besu.Ledger // member k's client
	Sidecars []*sidecar.Service

	replicas []*besu.Replica
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

func keys(n int) ([]*ecdsa.PrivateKey, []common.Address, error) {
	ks := make([]*ecdsa.PrivateKey, n)
	as := make([]common.Address, n)
	for i := range ks {
		k, err := crypto.GenerateKey()
		if err != nil {
			return nil, nil, err
		}
		ks[i], as[i] = k, crypto.PubkeyToAddress(k.PublicKey)
	}
	return ks, as, nil
}

// Open deploys the contract and starts the replicas and sidecars.
func (n *Net) Open(o cluster.Options) (cluster.Backend, error) {
	lt := o.Cfg.LockTimeout.D()
	if lt < time.Second || lt%time.Second != 0 {
		return cluster.Backend{}, fmt.Errorf("besunet: lock timeout %v must be a whole number of seconds (block timestamps are in seconds)", lt)
	}
	if n.Cfg.Validators < 1 || n.Cfg.WriteTimeout <= 0 {
		return cluster.Backend{}, errors.New("besunet: validators and write timeout must be positive")
	}
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	fail := func(err error) (cluster.Backend, error) { n.Close(); return cluster.Backend{}, err }

	c, chainID, err := besu.Dial(ctx, n.Cfg.RPC)
	if err != nil {
		return fail(err)
	}
	n.Client = c
	admin, err := crypto.GenerateKey()
	if err != nil {
		return fail(err)
	}
	sideKeys, sideAddrs, err := keys(n.Cfg.Validators)
	if err != nil {
		return fail(err)
	}
	memberKeys, memberAddrs, err := keys(o.Cfg.N)
	if err != nil {
		return fail(err)
	}
	reg, _, err := besu.Deploy(ctx, c, chainID, admin, sideAddrs, uint64(Quorum(n.Cfg.Validators)), uint64(lt/time.Second))
	if err != nil {
		return fail(err)
	}
	n.Registry = reg
	dir := &besu.MemDirectory{}
	dir.Put(o.Epoch, besu.EpochInfo{Accounts: memberAddrs})

	newReplica := func() (*besu.Replica, error) {
		rep, err := besu.NewReplica(ctx, reg, o.Scheme, dir)
		if err != nil {
			return nil, err
		}
		n.replicas = append(n.replicas, rep)
		n.wg.Add(1)
		go func() { defer n.wg.Done(); _ = rep.Run(ctx) }() // a failure is kept in rep.Err
		return rep, nil
	}
	var attestors []besu.Attestor
	for _, k := range sideKeys {
		rep, err := newReplica()
		if err != nil {
			return fail(err)
		}
		s := sidecar.NewService(rep, sidecar.Verifier{S: o.Scheme, Staged: payload.NewMemory()}, k)
		n.Sidecars = append(n.Sidecars, s)
		attestors = append(attestors, s)
	}
	rep, err := newReplica() // shared by this process's clients
	if err != nil {
		return fail(err)
	}
	if n.Admin, err = besu.NewLedger(ctx, rep, admin, attestors, n.Cfg.WriteTimeout); err != nil {
		return fail(err)
	}
	be := cluster.Backend{L: n.Admin, Close: n.Close}
	for _, k := range memberKeys {
		l, err := besu.NewLedger(ctx, rep, k, attestors, n.Cfg.WriteTimeout)
		if err != nil {
			return fail(err)
		}
		n.Members = append(n.Members, l)
		be.Members = append(be.Members, l)
	}
	for _, s := range n.Sidecars {
		be.Sidecars = append(be.Sidecars, s.V.Staged)
	}
	last := o.Epoch
	be.Publish = func(ep ledger.Epoch) error {
		i := dir.Get(ep.E)
		if len(i.Accounts) == 0 { // resharing to the same committee: the accounts stay
			i.Accounts = dir.Get(last).Accounts
		}
		i.PK, i.VD = ep.PK, ep.VD
		dir.Put(ep.E, i)
		last = ep.E
		return nil
	}
	be.PayloadErrors = func() []error {
		var out []error
		for _, s := range n.Sidecars {
			out = append(out, s.PayloadErrors()...)
		}
		return out
	}
	return be, nil
}

// Sync brings every replica (sidecars included) up to the chain's current head.
func (n *Net) Sync(ctx context.Context) error {
	for _, r := range n.replicas {
		if err := r.Sync(ctx); err != nil {
			return err
		}
	}
	return n.Err()
}

// Err returns the first replica failure, if any.
func (n *Net) Err() error {
	for _, r := range n.replicas {
		if err := r.Err(); err != nil {
			return err
		}
	}
	return nil
}

// Stats sums the transactions, gas and calldata of every client, per contract method.
func (n *Net) Stats() map[string]besu.OpStats {
	out := map[string]besu.OpStats{}
	for _, l := range append([]*besu.Ledger{n.Admin}, n.Members...) {
		if l == nil {
			continue
		}
		for m, s := range l.Stats() {
			t := out[m]
			t.Txs += s.Txs
			t.Gas += s.Gas
			t.Calldata += s.Calldata
			out[m] = t
		}
	}
	return out
}

// Close stops the replicas and closes the connection.
func (n *Net) Close() {
	if n.cancel != nil {
		n.cancel()
	}
	n.wg.Wait()
	if n.Client != nil {
		n.Client.Close()
	}
}
