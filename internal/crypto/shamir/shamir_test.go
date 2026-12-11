package shamir

import (
	"crypto/rand"
	"slices"
	"testing"

	"authpq-redac/internal/crypto/field"
)

// testQ is an arbitrary prime below 2^32 used only to exercise the algebra; the real modulus
// comes from the PQCH parameters (milestone M1).
const testQ = 4294967291 // largest prime below 2^32

func secrets(t *testing.T, f field.Field, n int) []uint64 {
	s := make([]uint64, n)
	for i := range s {
		v, err := f.Uniform(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s[i] = v
	}
	return s
}

// subsets returns all subsets of {0..n-1} of size k.
func subsets(n, k int) [][]int {
	var out [][]int
	var rec func(start int, cur []int)
	rec = func(start int, cur []int) {
		if len(cur) == k {
			out = append(out, slices.Clone(cur))
			return
		}
		for i := start; i < n; i++ {
			rec(i+1, append(cur, i))
		}
	}
	rec(0, nil)
	return out
}

// TestThreshold: every set of ≥ t shares reconstructs; t−1 shares do not.
func TestThreshold(t *testing.T) {
	f, err := field.New(testQ)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ t, n int }{{1, 1}, {2, 3}, {3, 4}, {5, 7}, {7, 10}} {
		sec := secrets(t, f, 16)
		sh, err := Split(f, sec, tc.t, tc.n, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		for k := tc.t; k <= tc.n; k++ {
			for _, sub := range subsets(tc.n, k) {
				pick := make([]Share, len(sub))
				for i, j := range sub {
					pick[i] = sh[j]
				}
				got, err := Combine(f, pick)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(got, sec) {
					t.Fatalf("t=%d n=%d subset %v: wrong reconstruction", tc.t, tc.n, sub)
				}
			}
		}
		if tc.t > 1 {
			for _, sub := range subsets(tc.n, tc.t-1) {
				pick := make([]Share, len(sub))
				for i, j := range sub {
					pick[i] = sh[j]
				}
				got, _ := Combine(f, pick)
				if slices.Equal(got, sec) {
					t.Fatalf("t=%d n=%d: %d shares reconstructed the secret", tc.t, tc.n, tc.t-1)
				}
			}
		}
	}
}

func TestErrors(t *testing.T) {
	f, _ := field.New(testQ)
	if _, err := Split(f, []uint64{1}, 0, 3, rand.Reader); err == nil {
		t.Fatal("t = 0 accepted")
	}
	if _, err := Split(f, []uint64{1}, 4, 3, rand.Reader); err == nil {
		t.Fatal("t > n accepted")
	}
	sh, _ := Split(f, []uint64{1}, 2, 3, rand.Reader)
	if _, err := Combine(f, []Share{sh[0], sh[0]}); err == nil {
		t.Fatal("duplicate shares accepted")
	}
	if _, err := field.New(testQ - 1); err == nil {
		t.Fatal("composite modulus accepted")
	}
}
