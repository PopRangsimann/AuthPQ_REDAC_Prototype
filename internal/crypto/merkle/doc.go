// Package merkle implements the binary SHA3-256 Merkle tree: roots, single proofs,
// multi-proofs and multi-leaf updates (leaf prefix 0x00, node prefix 0x01).
//
// Paper: Merkle; eq:merkle-root, eq:state-check, eq:freshness-gate, eq:authroot,
// eq:batch-membership, eq:coalesced.
package merkle
