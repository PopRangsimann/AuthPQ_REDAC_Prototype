// Package node runs one role as its own process (milestone M5): the dealer's one-time setup,
// a committee member (with its round loop as coordinator), a validator sidecar and the VPS.
// The cmd/ binaries are thin wrappers around it, so the same code is tested in process.
package node

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"fmt"
	"path/filepath"

	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/deploy"
	"authpq-redac/internal/ledger/besu"
	"authpq-redac/internal/protocol/phase1"
	"authpq-redac/internal/protocol/wire"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Names of the dealer's output files in its output directory.
const (
	DeploymentFile = "deployment.json"
	AdminKeyFile   = "admin.key"
	IssuerKeyFile  = "issuer.key"
	VPSKeyFile     = "vps.key"
)

// MemberKeyFile and SidecarKeyFile name the key files of member k and sidecar i.
func MemberKeyFile(k int) string  { return fmt.Sprintf("member-%d.key", k) }
func SidecarKeyFile(i int) string { return fmt.Sprintf("sidecar-%d.key", i) }

// Identities the dealer registers.
const (
	vpsID    = "vps"
	issuerID = "issuer"
)

// DealerInput is what the dealer reads.
type DealerInput struct {
	Cfg      config.Protocol
	Scheme   *pqch.Scheme
	Topo     deploy.Topology
	Policies []wire.Policy
	Epoch    uint64
	Out      string // output directory (must exist; key files are never overwritten)
}

func newAccount() (*ecdsa.PrivateKey, []byte, error) {
	k, err := crypto.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	return k, crypto.FromECDSA(k), nil
}

// Deal runs the one-time setup: keys for every node, PQCH DistSetup (eq:pqch-setup), the
// contract's deployment, and the registration of the committee, the VPS, the issuer and the
// policies. It writes deployment.json and one key file per node.
func Deal(ctx context.Context, in DealerInput) (deploy.Deployment, error) {
	cfg, topo := in.Cfg, in.Topo
	if len(topo.Members) != cfg.N {
		return deploy.Deployment{}, fmt.Errorf("dealer: topology has %d members, configuration n = %d", len(topo.Members), cfg.N)
	}
	lt := cfg.LockTimeout.D()
	if lt%besu.TimestampUnit != 0 || lt < besu.TimestampUnit {
		return deploy.Deployment{}, fmt.Errorf("dealer: lock timeout %v must be a whole number of seconds", lt)
	}
	out := func(name string) string { return filepath.Join(in.Out, name) }

	admin, adminRaw, err := newAccount()
	if err != nil {
		return deploy.Deployment{}, err
	}
	var sideAddrs []common.Address
	for i := range topo.Sidecars {
		k, raw, err := newAccount()
		if err != nil {
			return deploy.Deployment{}, err
		}
		sideAddrs = append(sideAddrs, crypto.PubkeyToAddress(k.PublicKey))
		if err := (deploy.Key{Role: "sidecar", Index: i + 1, Account: raw}).Save(out(SidecarKeyFile(i + 1))); err != nil {
			return deploy.Deployment{}, err
		}
	}
	c, chainID, err := Env{Topo: topo}.dial(ctx, topo.VPS.RPC) // any node of the network will do
	if err != nil {
		return deploy.Deployment{}, err
	}
	defer c.Close()
	reg, rc, err := besu.Deploy(ctx, c, chainID, admin, sideAddrs, uint64(besu.Quorum(len(sideAddrs))), uint64(lt/besu.TimestampUnit))
	if err != nil {
		return deploy.Deployment{}, err
	}
	d := deploy.Deployment{ChainID: chainID.Uint64(), Contract: reg.Addr, DeployBlock: rc.BlockNumber.Uint64(),
		Epoch: in.Epoch, T: cfg.T, IssuerID: issuerID, VPSID: vpsID, Policies: in.Policies}

	// Committee: ML-DSA keys, accounts and the PQCH trapdoor shares.
	var keys []deploy.Key
	for k := 1; k <= cfg.N; k++ {
		acct, raw, err := newAccount()
		if err != nil {
			return d, err
		}
		pk, sk, err := phase1.KeyGen(rand.Reader)
		if err != nil {
			return d, err
		}
		d.Accounts = append(d.Accounts, crypto.PubkeyToAddress(acct.PublicKey))
		d.MemberKeys = append(d.MemberKeys, pk.Bytes())
		keys = append(keys, deploy.Key{Role: "member", Index: k, Account: raw, MLDSA: sk.Bytes()})
	}
	pks, err := deploy.Deployment{MemberKeys: d.MemberKeys}.MemberPublicKeys()
	if err != nil {
		return d, err
	}
	ep, shares, err := phase1.DistSetup(in.Scheme, pks, cfg.T, in.Epoch, rand.Reader)
	if err != nil {
		return d, err
	}
	d.PK = in.Scheme.EncodePublicKey(ep.PK)
	for i := range ep.VD {
		d.VD = append(d.VD, in.Scheme.EncodeVerifyData(ep.VD[i]))
		keys[i].Share = in.Scheme.EncodeShare(shares[i])
	}
	for i, k := range keys {
		if err := k.Save(out(MemberKeyFile(i + 1))); err != nil {
			return d, err
		}
	}

	vpk, vsk, err := phase1.KeyGen(rand.Reader)
	if err != nil {
		return d, err
	}
	ipk, isk, err := phase1.KeyGen(rand.Reader)
	if err != nil {
		return d, err
	}
	d.VPSKey = vpk.Bytes()
	for name, k := range map[string]deploy.Key{
		AdminKeyFile:  {Role: "admin", Account: adminRaw},
		IssuerKeyFile: {Role: "issuer", MLDSA: isk.Bytes()},
		VPSKeyFile:    {Role: "vps", MLDSA: vsk.Bytes()},
	} {
		if err := k.Save(out(name)); err != nil {
			return d, err
		}
	}

	// Registrations, from the consortium (admin) account.
	rep, err := besu.NewReplica(ctx, reg, in.Scheme, d.Directory(ep))
	if err != nil {
		return d, err
	}
	l, err := besu.NewLedger(ctx, rep, admin, nil, topo.WriteTimeout.D())
	if err != nil {
		return d, err
	}
	rctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { _ = rep.Run(rctx) }()
	if err := l.RegisterEpoch(ep); err != nil {
		return d, err
	}
	if err := l.RegisterKey(vpsID, vpk); err != nil {
		return d, err
	}
	if err := l.RegisterKey(issuerID, ipk); err != nil {
		return d, err
	}
	for _, p := range in.Policies {
		if err := phase1.RegisterPolicy(l, p); err != nil {
			return d, err
		}
	}
	// Every registration above returned only once the dealer's replica had applied its block.
	d.SetupBlock = rep.Processed()
	return d, d.Save(out(DeploymentFile))
}
