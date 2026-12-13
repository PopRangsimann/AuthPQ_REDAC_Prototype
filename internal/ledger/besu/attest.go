package besu

import (
	"crypto/ecdsa"
	"math/big"

	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/ledger"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Domain tags of the attested digests; they must equal the strings in BatchRegistry.sol.
const (
	tagFinalize = "AuthPQ-REDAC/finalize"
	tagExpire   = "AuthPQ-REDAC/expire"
	tagUpdateB  = "AuthPQ-REDAC/update-batch"
	tagUpdateTx = "AuthPQ-REDAC/update-tx"
)

func mustType(t string) abi.Type {
	ty, err := abi.NewType(t, "", nil)
	if err != nil {
		panic(err)
	}
	return ty
}

var (
	tString  = mustType("string")
	tUint256 = mustType("uint256")
	tAddress = mustType("address")
	tUint64  = mustType("uint64")
	tBytes32 = mustType("bytes32")
)

// FinalizeDigest is the digest the contract checks in finalize:
// keccak256(abi.encode(tag, chainid, contract, b, v, ct, mrNew, rHash, keccak256(data))).
func FinalizeDigest(chainID *big.Int, contract common.Address, b, v uint64, ct, mrNew, rHash common.Hash, data []byte) (common.Hash, error) {
	args := abi.Arguments{{Type: tString}, {Type: tUint256}, {Type: tAddress}, {Type: tUint64}, {Type: tUint64},
		{Type: tBytes32}, {Type: tBytes32}, {Type: tBytes32}, {Type: tBytes32}}
	enc, err := args.Pack(tagFinalize, chainID, contract, b, v, ct, mrNew, rHash, crypto.Keccak256Hash(data))
	if err != nil {
		return common.Hash{}, err
	}
	return crypto.Keccak256Hash(enc), nil
}

// ExpireDigest is the digest the contract checks in expire.
func ExpireDigest(chainID *big.Int, contract common.Address, b, v uint64, ct common.Hash) (common.Hash, error) {
	args := abi.Arguments{{Type: tString}, {Type: tUint256}, {Type: tAddress}, {Type: tUint64}, {Type: tUint64}, {Type: tBytes32}}
	enc, err := args.Pack(tagExpire, chainID, contract, b, v, ct)
	if err != nil {
		return common.Hash{}, err
	}
	return crypto.Keccak256Hash(enc), nil
}

// Attest signs a digest with a sidecar's ECDSA key (65 bytes: r, s, v with v ∈ {0, 1};
// the contract accepts v + 27). go-ethereum produces low-s signatures.
func Attest(key *ecdsa.PrivateKey, digest common.Hash) ([]byte, error) {
	return crypto.Sign(digest[:], key)
}

// UpdateBatchDigest is the digest the contract checks in updateBatch:
// keccak256(abi.encode(tag, chainid, contract, b, v, mrNew, rHash, keccak256(data))).
func UpdateBatchDigest(chainID *big.Int, contract common.Address, b, v uint64, mrNew, rHash common.Hash, data []byte) (common.Hash, error) {
	args := abi.Arguments{{Type: tString}, {Type: tUint256}, {Type: tAddress}, {Type: tUint64}, {Type: tUint64},
		{Type: tBytes32}, {Type: tBytes32}, {Type: tBytes32}}
	enc, err := args.Pack(tagUpdateB, chainID, contract, b, v, mrNew, rHash, crypto.Keccak256Hash(data))
	if err != nil {
		return common.Hash{}, err
	}
	return crypto.Keccak256Hash(enc), nil
}

// UpdateTxDigest is the digest the contract checks in updateTx:
// keccak256(abi.encode(tag, chainid, contract, b, keccak256(data))).
func UpdateTxDigest(chainID *big.Int, contract common.Address, b uint64, data []byte) (common.Hash, error) {
	args := abi.Arguments{{Type: tString}, {Type: tUint256}, {Type: tAddress}, {Type: tUint64}, {Type: tBytes32}}
	enc, err := args.Pack(tagUpdateTx, chainID, contract, b, crypto.Keccak256Hash(data))
	if err != nil {
		return common.Hash{}, err
	}
	return crypto.Keccak256Hash(enc), nil
}

// UpdateDigest is the digest a sidecar attests for a baseline update.
func UpdateDigest(s *pqch.Scheme, chainID *big.Int, contract common.Address, req ledger.UpdateRequest, data []byte) (common.Hash, error) {
	if req.Mode == ledger.UpdateTx {
		return UpdateTxDigest(chainID, contract, req.B, data)
	}
	r, err := s.EncodeRandomness(req.RNew)
	if err != nil {
		return common.Hash{}, err
	}
	return UpdateBatchDigest(chainID, contract, req.B, req.V, common.Hash(req.MRNew), crypto.Keccak256Hash(r), data)
}
