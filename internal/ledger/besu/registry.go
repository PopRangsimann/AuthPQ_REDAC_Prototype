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

	"authpq-redac/contracts"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind/v2"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
)

// Registry is a deployed BatchRegistry.
type Registry struct {
	Client  *ethclient.Client
	ABI     abi.ABI
	C       *bind.BoundContract
	Addr    common.Address
	ChainID *big.Int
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
		Addr: rc.ContractAddress, ChainID: chainID}, rc, nil
}

// At binds an already deployed contract.
func At(c *ethclient.Client, chainID *big.Int, addr common.Address) (*Registry, error) {
	a, err := ParseABI()
	if err != nil {
		return nil, err
	}
	return &Registry{Client: c, ABI: a, C: bind.NewBoundContract(addr, a, c, c, c), Addr: addr, ChainID: chainID}, nil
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
	tx, err := r.C.Transact(opts(ctx, key, r.ChainID), method, args...)
	if err != nil {
		return nil, r.decodeRevert(err)
	}
	rc, err := bind.WaitMined(ctx, r.Client, tx.Hash())
	if err != nil {
		return nil, err
	}
	if rc.Status != types.ReceiptStatusSuccessful {
		return rc, fmt.Errorf("besu: %s reverted in block %d", method, rc.BlockNumber)
	}
	return rc, nil
}

// Call reads contract state.
func (r *Registry) Call(ctx context.Context, method string, args ...any) ([]any, error) {
	var out []any
	err := r.C.Call(&bind.CallOpts{Context: ctx}, &out, method, args...)
	return out, r.decodeRevert(err)
}
