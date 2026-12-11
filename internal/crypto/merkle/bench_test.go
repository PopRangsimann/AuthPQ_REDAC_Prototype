package merkle

import (
	"fmt"
	"testing"

	"authpq-redac/internal/crypto/hash"
)

var benchSizes = []int{64, 1024, 16384}

func BenchmarkRoot(b *testing.B) {
	for _, n := range benchSizes {
		l := randLeaves(b, n)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			for b.Loop() {
				_, _ = Root(l)
			}
		})
	}
}

func BenchmarkVerifySingle(b *testing.B) {
	for _, n := range benchSizes {
		l := randLeaves(b, n)
		tr, _ := New(l)
		p, _ := tr.Prove([]int{n / 3})
		leaf := []hash.Digest{l[n/3]}
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			for b.Loop() {
				if !Verify(tr.Root(), p, leaf) {
					b.Fatal("reject")
				}
			}
		})
	}
}
