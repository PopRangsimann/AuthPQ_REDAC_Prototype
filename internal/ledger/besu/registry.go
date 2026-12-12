// Package besu is the Besu QBFT implementation of the ledger (milestone M4): a thin wrapper
// around the BatchRegistry contract (registry.go), attestation signing for the validator
// sidecars (attest.go), and the ledger.Ledger client with its event indexer (ledger.go).
package besu

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"

	"authpq-redac/contracts"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind/v2"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

// Registry is a deployed BatchRegistry.
type Registry struct {
	Client      *ethclient.Client
	ABI         abi.ABI
	C           *bind.BoundContract
	Addr        common.Address
	ChainID     *big.Int
	DeployBlock uint64 // first block that can hold the contract's events

	mu      sync.Mutex
	senders map[common.Address]*sender
}

// sender assigns nonces for one account, so one process can have several transactions from
// the same account in flight (e.g. locks on different batches in one round).
type sender struct {
	mu    sync.Mutex
	next  uint64
	known bool
}

func (r *Registry) sender(a common.Address) *sender {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.senders == nil {
		r.senders = map[common.Address]*sender{}
	}
	s, ok := r.senders[a]
	if !ok {
		s = &sender{}
		r.senders[a] = s
	}
	return s
}

// ParseABI returns the embedded contract ABI.
func ParseABI() (abi.ABI, error) { return abi.JSON(strings.NewReader(contracts.BatchRegistryABI)) }

// Dial connects to a node's JSON-RPC endpoint (http:// or ws://).
func Dial(ctx context.Context, url string) (*ethclient.Client, *big.Int, error) {
	c, err := ethclient.DialContext(ctx, url)
	if err != nil {
		return nil, nil, err
	}
	id, err := c.ChainID(ctx)
	return c, id, err
}

// opts returns transaction options for a free-gas network (zeroBaseFee, gas price 0).
func opts(ctx context.Context, key *ecdsa.PrivateKey, chainID *big.Int) *bind.TransactOpts {
	o := bind.NewKeyedTransactor(key, chainID)
	o.GasPrice = new(big.Int)
	o.Context = ctx
	return o
}

// Deploy deploys the contract with the sidecar attestor addresses, the attestation quorum and
// the lock timeout in seconds.
func Deploy(ctx context.Context, c *ethclient.Client, chainID *big.Int, admin *ecdsa.PrivateKey,
	attestors []common.Address, quorum uint64, lockTimeoutSeconds uint64) (*Registry, *types.Receipt, error) {
	a, err := ParseABI()
	if err != nil {
		return nil, nil, err
	}
	args, err := a.Pack("", attestors, new(big.Int).SetUint64(quorum), lockTimeoutSeconds)
	if err != nil {
		return nil, nil, err
	}
	code := append(common.FromHex(strings.TrimSpace(contracts.BatchRegistryBin)), args...)
	bc := bind.NewBoundContract(common.Address{}, a, c, c, c)
	tx, err := bc.RawCreationTransact(opts(ctx, admin, chainID), code)
	if err != nil {
		return nil, nil, err
	}
	rc, err := bind.WaitMined(ctx, c, tx.Hash())
	if err != nil {
		return nil, nil, err
	}
	if rc.Status != types.ReceiptStatusSuccessful {
		return nil, rc, errors.New("besu: deployment reverted")
	}
	return &Registry{Client: c, ABI: a, C: bind.NewBoundContract(rc.ContractAddress, a, c, c, c),
		Addr: rc.ContractAddress, ChainID: chainID, DeployBlock: rc.BlockNumber.Uint64()}, rc, nil
}

// At binds an already deployed contract.
func At(c *ethclient.Client, chainID *big.Int, addr common.Address, deployBlock uint64) (*Registry, error) {
	a, err := ParseABI()
	if err != nil {
		return nil, err
	}
	return &Registry{Client: c, ABI: a, C: bind.NewBoundContract(addr, a, c, c, c), Addr: addr,
		ChainID: chainID, DeployBlock: deployBlock}, nil
}

// RevertError is a contract call that reverted with one of the contract's custom errors.
type RevertError struct{ Name string }

func (e RevertError) Error() string { return "besu: contract reverted: " + e.Name }

// decodeRevert turns a JSON-RPC error carrying revert data into a RevertError.
func (r *Registry) decodeRevert(err error) error {
	var de interface{ ErrorData() any }
	if !errors.As(err, &de) {
		return err
	}
	s, ok := de.ErrorData().(string)
	if !ok {
		return err
	}
	data, derr := hexutil.Decode(s)
	if derr != nil || len(data) < selectorLen {
		return err
	}
	for name, e := range r.ABI.Errors {
		if string(e.ID[:selectorLen]) == string(data[:selectorLen]) {
			return RevertError{Name: name}
		}
	}
	return err
}

// selectorLen is the length of a function or error selector.
// Source: Solidity ABI specification (first 4 bytes of the keccak-256 of the signature).
const selectorLen = 4

// Send sends a transaction and waits for it to be included. A revert is returned as an error
// (RevertError when the contract's custom error is known); the receipt carries gas used.
func (r *Registry) Send(ctx context.Context, key *ecdsa.PrivateKey, method string, args ...any) (*types.Receipt, error) {
	return r.SendWait(ctx, key, nil, method, args...)
}

// ReceiptWaiter waits until a transaction is mined and returns its receipt.
type ReceiptWaiter func(ctx context.Context, h common.Hash) (*types.Receipt, error)

// SendWait is Send with a given way of waiting for the receipt; nil polls (bind.WaitMined,
// once a second).
func (r *Registry) SendWait(ctx context.Context, key *ecdsa.PrivateKey, wait ReceiptWaiter, method string, args ...any) (*types.Receipt, error) {
	from := crypto.PubkeyToAddress(key.PublicKey)
	tx, err := r.submit(ctx, key, from, method, args)
	if err != nil {
		return nil, err
	}
	if wait == nil {
		wait = func(ctx context.Context, h common.Hash) (*types.Receipt, error) {
			return bind.WaitMined(ctx, r.Client, h)
		}
	}
	rc, err := wait(ctx, tx.Hash())
	if err != nil {
		return nil, fmt.Errorf("receipt: %w", err)
	}
	if rc.Status != types.ReceiptStatusSuccessful {
		return rc, r.replayRevert(ctx, from, tx, rc.BlockNumber, method)
	}
	return rc, nil
}

// submit estimates gas (a revert is reported here, without a transaction) and sends the
// transaction with the account's next nonce.
func (r *Registry) submit(ctx context.Context, key *ecdsa.PrivateKey, from common.Address, method string, args []any) (*types.Transaction, error) {
	// Gas is estimated here, against the latest block, rather than by the bound contract: its
	// estimation first reads the contract's code at the "pending" block, and Besu under load
	// was seen to answer that with a non-string result (plan §9.1, item 13). A revert is
	// still reported here, before any transaction is sent. Estimation does not depend on the
	// nonce, so it runs before the sender's lock: one account's transactions are estimated in
	// parallel (plan §9.1 M8: holding the lock serialized them, one large one per block).
	input, err := r.ABI.Pack(method, args...)
	if err != nil {
		return nil, err
	}
	// Against the latest block explicitly: by default Besu estimates on the pending block, and
	// under load that simulation races with block import ("Block with hash … not available",
	// answered as "Internal error"; plan §9.1 M8).
	gas, err := r.Client.EstimateGasAtBlock(ctx, ethereum.CallMsg{From: from, To: &r.Addr, Data: input}, nil)
	if err != nil {
		return nil, fmt.Errorf("estimate gas: %w", r.decodeRevert(err))
	}
	s := r.sender(from)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.known {
		n, err := r.Client.PendingNonceAt(ctx, from)
		if err != nil {
			return nil, err
		}
		s.next, s.known = n, true
	}
	o := opts(ctx, key, r.ChainID)
	o.Nonce = new(big.Int).SetUint64(s.next)
	o.GasLimit = gas
	tx, err := r.C.RawTransact(o, input)
	if err != nil {
		s.known = false // re-read the nonce from the node next time
		return nil, fmt.Errorf("send (nonce %d, %d bytes): %w", s.next, len(input), r.decodeRevert(err))
	}
	s.next++
	return tx, nil
}

// replayRevert explains a transaction that passed gas estimation but reverted when mined (the
// state changed in between, e.g. another member locked the batch first): it re-runs the call
// against the state of the block that included it and decodes the contract error.
func (r *Registry) replayRevert(ctx context.Context, from common.Address, tx *types.Transaction, block *big.Int, method string) error {
	msg := ethereum.CallMsg{From: from, To: &r.Addr, Data: tx.Data(), Gas: tx.Gas()}
	if _, err := r.Client.CallContract(ctx, msg, block); err != nil {
		if d := r.decodeRevert(err); errors.As(d, new(RevertError)) {
			return d
		}
	}
	return fmt.Errorf("besu: %s reverted in block %d", method, block)
}

// Call reads contract state.
func (r *Registry) Call(ctx context.Context, method string, args ...any) ([]any, error) {
	var out []any
	err := r.C.Call(&bind.CallOpts{Context: ctx}, &out, method, args...)
	return out, r.decodeRevert(err)
}
