package merkle

import (
	"errors"
	"slices"
	"sync/atomic"

	"authpq-redac/internal/crypto/hash"
)

// Hash prefixes that separate leaf hashes from interior-node hashes.
// Source: RFC 6962 §2.1 (leaf prefix 0x00, node prefix 0x01).
const (
	leafPrefix byte = 0x00
	nodePrefix byte = 0x01
)

var nodeHashes atomic.Uint64

// NodeHashes returns the number of Merkle hash evaluations made by this process.
func NodeHashes() uint64 { return nodeHashes.Load() }

func leafHash(l hash.Digest) hash.Digest {
	nodeHashes.Add(1)
	return hash.Sum256(append([]byte{leafPrefix}, l[:]...))
}

func nodeHash(a, b hash.Digest) hash.Digest {
	nodeHashes.Add(1)
	buf := make([]byte, 0, len(a)+len(b)+1)
	buf = append(buf, nodePrefix)
	buf = append(buf, a[:]...)
	buf = append(buf, b[:]...)
	return hash.Sum256(buf)
}

// split returns the largest power of two strictly smaller than n (n ≥ 2), which is the size of
// the left subtree. Source: RFC 6962 §2.1.
func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

var (
	ErrEmpty    = errors.New("merkle: empty tree")
	ErrIndex    = errors.New("merkle: indices must be distinct, sorted and within the tree")
	ErrProof    = errors.New("merkle: malformed proof")
	ErrMismatch = errors.New("merkle: leaves do not match the root")
)

type node struct {
	h           hash.Digest
	left, right *node
	size        int
}

// Tree is a binary Merkle tree over SHA3-256 (paper: Merkle), held in full by a party that has
// all leaves of a batch (e.g. a PBN node or the executor).
type Tree struct {
	root *node
	n    int
}

// New builds the tree over the given leaves (paper eq:merkle-root, eq:authroot).
func New(leaves []hash.Digest) (*Tree, error) {
	if len(leaves) == 0 {
		return nil, ErrEmpty
	}
	return &Tree{root: build(leaves), n: len(leaves)}, nil
}

func build(leaves []hash.Digest) *node {
	if len(leaves) == 1 {
		return &node{h: leafHash(leaves[0]), size: 1}
	}
	k := split(len(leaves))
	l, r := build(leaves[:k]), build(leaves[k:])
	return &node{h: nodeHash(l.h, r.h), left: l, right: r, size: len(leaves)}
}

// Root is Merkle.Root.
func Root(leaves []hash.Digest) (hash.Digest, error) {
	t, err := New(leaves)
	if err != nil {
		return hash.Digest{}, err
	}
	return t.Root(), nil
}

// Root returns the current root.
func (t *Tree) Root() hash.Digest { return t.root.h }

// Len returns the number of leaves.
func (t *Tree) Len() int { return t.n }

// Proof authenticates the leaves at Indices of a tree with N leaves. A single-leaf proof is a
// Proof with one index (paper: MP_i); a multi-leaf proof is MP_b^multi.
type Proof struct {
	N       int
	Indices []int
	Hashes  []hash.Digest
}

func checkIndices(n int, idx []int) error {
	if len(idx) == 0 || !slices.IsSorted(idx) {
		return ErrIndex
	}
	for i, x := range idx {
		if x < 0 || x >= n || (i > 0 && idx[i-1] == x) {
			return ErrIndex
		}
	}
	return nil
}

// Prove returns a proof for the given sorted, distinct leaf positions.
func (t *Tree) Prove(idx []int) (Proof, error) {
	if err := checkIndices(t.n, idx); err != nil {
		return Proof{}, err
	}
	p := Proof{N: t.n, Indices: slices.Clone(idx)}
	prove(t.root, 0, idx, &p.Hashes)
	return p, nil
}

func prove(nd *node, lo int, idx []int, out *[]hash.Digest) {
	if len(idx) == 0 {
		*out = append(*out, nd.h)
		return
	}
	if nd.size == 1 {
		return
	}
	mid := lo + nd.left.size
	cut, _ := slices.BinarySearch(idx, mid)
	prove(nd.left, lo, idx[:cut], out)
	prove(nd.right, mid, idx[cut:], out)
}

// compute rebuilds the root from the leaves at p.Indices and the proof hashes.
func compute(p Proof, leaves []hash.Digest) (hash.Digest, error) {
	if err := checkIndices(p.N, p.Indices); err != nil {
		return hash.Digest{}, err
	}
	if len(leaves) != len(p.Indices) {
		return hash.Digest{}, ErrProof
	}
	next := 0
	var rec func(size, lo int, idx []int, lv []hash.Digest) (hash.Digest, error)
	rec = func(size, lo int, idx []int, lv []hash.Digest) (hash.Digest, error) {
		if len(idx) == 0 {
			if next >= len(p.Hashes) {
				return hash.Digest{}, ErrProof
			}
			next++
			return p.Hashes[next-1], nil
		}
		if size == 1 {
			return leafHash(lv[0]), nil
		}
		k := split(size)
		cut, _ := slices.BinarySearch(idx, lo+k)
		l, err := rec(k, lo, idx[:cut], lv[:cut])
		if err != nil {
			return hash.Digest{}, err
		}
		r, err := rec(size-k, lo+k, idx[cut:], lv[cut:])
		if err != nil {
			return hash.Digest{}, err
		}
		return nodeHash(l, r), nil
	}
	root, err := rec(p.N, 0, p.Indices, leaves)
	if err != nil {
		return hash.Digest{}, err
	}
	if next != len(p.Hashes) {
		return hash.Digest{}, ErrProof
	}
	return root, nil
}

// Verify is Merkle.Verify: it checks that the leaves at p.Indices are in the tree with the
// given root (paper eq:state-check, eq:freshness-gate, eq:batch-membership).
func Verify(root hash.Digest, p Proof, leaves []hash.Digest) bool {
	got, err := compute(p, leaves)
	return err == nil && got == root
}

// Update is Merkle.Update (paper eq:coalesced): given the current root, a proof for the
// changed positions, their old leaves and their new leaves, it checks the old leaves against
// the root and returns the new root. Shared authentication paths are processed once.
func Update(root hash.Digest, p Proof, oldLeaves, newLeaves []hash.Digest) (hash.Digest, error) {
	if len(newLeaves) != len(oldLeaves) {
		return hash.Digest{}, ErrProof
	}
	if !Verify(root, p, oldLeaves) {
		return hash.Digest{}, ErrMismatch
	}
	return compute(p, newLeaves)
}

// Set replaces the leaves at the given sorted, distinct positions and recomputes only the
// affected paths (used by parties that hold the whole tree).
func (t *Tree) Set(idx []int, leaves []hash.Digest) error {
	if err := checkIndices(t.n, idx); err != nil {
		return err
	}
	if len(leaves) != len(idx) {
		return ErrProof
	}
	set(t.root, 0, idx, leaves)
	return nil
}

func set(nd *node, lo int, idx []int, lv []hash.Digest) {
	if len(idx) == 0 {
		return
	}
	if nd.size == 1 {
		nd.h = leafHash(lv[0])
		return
	}
	mid := lo + nd.left.size
	cut, _ := slices.BinarySearch(idx, mid)
	set(nd.left, lo, idx[:cut], lv[:cut])
	set(nd.right, mid, idx[cut:], lv[cut:])
	nd.h = nodeHash(nd.left.h, nd.right.h)
}
