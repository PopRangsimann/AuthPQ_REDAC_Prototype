package merkle

import (
	"crypto/rand"
	"math/big"
	"slices"
	"testing"

	"authpq-redac/internal/crypto/hash"
)

func randLeaves(t testing.TB, n int) []hash.Digest {
	out := make([]hash.Digest, n)
	for i := range out {
		if _, err := rand.Read(out[i][:]); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func randIndices(t testing.TB, n, k int) []int {
	m := map[int]bool{}
	for len(m) < k {
		v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
		if err != nil {
			t.Fatal(err)
		}
		m[int(v.Int64())] = true
	}
	idx := make([]int, 0, k)
	for v := range m {
		idx = append(idx, v)
	}
	slices.Sort(idx)
	return idx
}

// naiveRoot is an independent reference implementation of RFC 6962 hashing.
func naiveRoot(l []hash.Digest) hash.Digest {
	if len(l) == 1 {
		return hash.Sum256(append([]byte{0x00}, l[0][:]...))
	}
	k := 1
	for 2*k < len(l) {
		k *= 2
	}
	a, b := naiveRoot(l[:k]), naiveRoot(l[k:])
	return hash.Sum256(append(append([]byte{0x01}, a[:]...), b[:]...))
}

// Sizes cover 1, powers of two, and the values around them, where unbalanced trees differ.
var sizes = []int{1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 33, 100, 1000}

func TestRootMatchesReference(t *testing.T) {
	for _, n := range sizes {
		l := randLeaves(t, n)
		r, err := Root(l)
		if err != nil {
			t.Fatal(err)
		}
		if r != naiveRoot(l) {
			t.Fatalf("n=%d: root differs from reference", n)
		}
	}
}

func TestSingleAndMultiProofs(t *testing.T) {
	for _, n := range sizes {
		l := randLeaves(t, n)
		tr, _ := New(l)
		for k := 1; k <= min(n, 8); k++ {
			idx := randIndices(t, n, k)
			p, err := tr.Prove(idx)
			if err != nil {
				t.Fatal(err)
			}
			sel := make([]hash.Digest, len(idx))
			for i, x := range idx {
				sel[i] = l[x]
			}
			if !Verify(tr.Root(), p, sel) {
				t.Fatalf("n=%d k=%d: valid proof rejected", n, k)
			}
			// A wrong leaf must be rejected.
			bad := slices.Clone(sel)
			bad[0][0] ^= 1
			if Verify(tr.Root(), p, bad) {
				t.Fatalf("n=%d k=%d: wrong leaf accepted", n, k)
			}
			// A proof for other positions must be rejected (unless the tree has one leaf).
			if n > 1 {
				shifted := p
				shifted.Indices = slices.Clone(p.Indices)
				if shifted.Indices[0] > 0 {
					shifted.Indices[0]--
				} else if len(shifted.Indices) == 1 || shifted.Indices[1] > 1 {
					shifted.Indices[0]++
				}
				if !slices.Equal(shifted.Indices, p.Indices) && Verify(tr.Root(), shifted, sel) {
					t.Fatalf("n=%d k=%d: proof accepted at wrong position", n, k)
				}
			}
			// Truncated or extended proofs must be rejected.
			if len(p.Hashes) > 0 {
				tr2 := p
				tr2.Hashes = p.Hashes[:len(p.Hashes)-1]
				if Verify(tr.Root(), tr2, sel) {
					t.Fatalf("n=%d: truncated proof accepted", n)
				}
			}
			ext := p
			ext.Hashes = append(slices.Clone(p.Hashes), hash.Digest{})
			if Verify(tr.Root(), ext, sel) {
				t.Fatalf("n=%d: extended proof accepted", n)
			}
		}
	}
}

// TestUpdateEqualsRecompute is plan §7.3: a multi-proof update equals full recomputation.
func TestUpdateEqualsRecompute(t *testing.T) {
	for _, n := range sizes {
		l := randLeaves(t, n)
		tr, _ := New(l)
		for k := 1; k <= min(n, 8); k++ {
			idx := randIndices(t, n, k)
			p, _ := tr.Prove(idx)
			old := make([]hash.Digest, k)
			for i, x := range idx {
				old[i] = l[x]
			}
			nw := randLeaves(t, k)
			got, err := Update(tr.Root(), p, old, nw)
			if err != nil {
				t.Fatal(err)
			}
			l2 := slices.Clone(l)
			for i, x := range idx {
				l2[x] = nw[i]
			}
			if want := naiveRoot(l2); got != want {
				t.Fatalf("n=%d k=%d: update differs from recomputation", n, k)
			}
			// In-place Set must give the same root.
			tr2, _ := New(l)
			if err := tr2.Set(idx, nw); err != nil {
				t.Fatal(err)
			}
			if tr2.Root() != got {
				t.Fatalf("n=%d k=%d: Set differs from Update", n, k)
			}
			// Update with wrong old leaves must fail.
			badOld := slices.Clone(old)
			badOld[0][0] ^= 1
			if _, err := Update(tr.Root(), p, badOld, nw); err == nil {
				t.Fatalf("n=%d: update with wrong old leaves accepted", n)
			}
		}
	}
}

func TestIndexValidation(t *testing.T) {
	tr, _ := New(randLeaves(t, 8))
	for _, idx := range [][]int{nil, {3, 1}, {2, 2}, {-1}, {8}} {
		if _, err := tr.Prove(idx); err == nil {
			t.Fatalf("indices %v accepted", idx)
		}
	}
	if _, err := New(nil); err == nil {
		t.Fatal("empty tree accepted")
	}
}
