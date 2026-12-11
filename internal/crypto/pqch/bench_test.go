package pqch

import (
	"testing"
)

func BenchmarkHash(b *testing.B) {
	st := newSetup(b, committees[0].n, committees[0].t)
	for b.Loop() {
		if _, err := st.s.Hash(st.pk, st.m0, st.r0); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPartAdapt(b *testing.B) {
	st := newSetup(b, committees[0].n, committees[0].t)
	m1 := []byte("M_b'")
	for b.Loop() {
		st.s.PartAdapt(st.shares[0], st.m0, m1)
	}
}

func BenchmarkVerifyShare(b *testing.B) {
	st := newSetup(b, committees[0].n, committees[0].t)
	m1 := []byte("M_b'")
	p := st.s.PartAdapt(st.shares[0], st.m0, m1)
	for b.Loop() {
		if !st.s.VerifyShare(st.pk, st.vds[0], st.m0, m1, p) {
			b.Fatal("reject")
		}
	}
}

func BenchmarkCombine(b *testing.B) {
	for _, c := range committees {
		st := newSetup(b, c.n, c.t)
		m1 := []byte("M_b'")
		parts := make([]Partial, c.t)
		for k := range parts {
			parts[k] = st.s.PartAdapt(st.shares[k], st.m0, m1)
		}
		b.Run("t="+string(rune('0'+c.t)), func(b *testing.B) {
			for b.Loop() {
				if _, err := st.s.Combine(st.pk, parts, st.m0, st.r0, m1); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
