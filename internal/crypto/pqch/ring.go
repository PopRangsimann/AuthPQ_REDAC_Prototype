package pqch

import (
	"errors"
	"math/bits"

	"authpq-redac/internal/crypto/field"
)

// Poly is an element of R_q = Z_q[x]/(x^N + 1), coefficients in [0, q).
type Poly []uint64

// IntPoly is a polynomial with small signed integer coefficients (trapdoor, randomness).
type IntPoly []int64

// Ring implements arithmetic in R_q with a negacyclic number-theoretic transform (NTT).
// It requires N a power of two and q ≡ 1 (mod 2N).
type Ring struct {
	N         int
	F         field.Field
	psiRev    []uint64 // ψ^{bitrev(i)}, ψ a primitive 2N-th root of unity
	psiInvRev []uint64 // ψ^{−bitrev(i)}
	nInv      uint64
}

// NewRing precomputes the NTT tables for R_q.
func NewRing(n int, f field.Field) (*Ring, error) {
	if n < 1 || n&(n-1) != 0 {
		return nil, errors.New("pqch: N must be a power of two")
	}
	twoN := uint64(n) << 1
	if (f.Q()-1)%twoN != 0 {
		return nil, errors.New("pqch: q must be ≡ 1 (mod 2N)")
	}
	psi, err := primitiveRoot(f, twoN)
	if err != nil {
		return nil, err
	}
	psiInv, err := f.Inv(psi)
	if err != nil {
		return nil, err
	}
	nInv, err := f.Inv(uint64(n))
	if err != nil {
		return nil, err
	}
	r := &Ring{N: n, F: f, psiRev: make([]uint64, n), psiInvRev: make([]uint64, n), nInv: nInv}
	logN := bits.TrailingZeros(uint(n))
	for i := range n {
		e := uint64(bits.Reverse(uint(i)) >> (bits.UintSize - logN))
		r.psiRev[i] = pow(f, psi, e)
		r.psiInvRev[i] = pow(f, psiInv, e)
	}
	return r, nil
}

// primitiveRoot returns the primitive order-th root of unity c^((q−1)/order) for the smallest
// c that yields one. order is a power of two, so a root ω is primitive iff ω^(order/2) = −1.
func primitiveRoot(f field.Field, order uint64) (uint64, error) {
	e := (f.Q() - 1) / order
	minusOne := f.Q() - 1
	for c := uint64(1); c < f.Q(); c++ {
		w := pow(f, c, e)
		if pow(f, w, order>>1) == minusOne {
			return w, nil
		}
	}
	return 0, errors.New("pqch: no primitive root found")
}

func pow(f field.Field, b, e uint64) uint64 {
	result := uint64(1)
	b = f.Reduce(b)
	for e > 0 {
		if e&1 == 1 {
			result = f.Mul(result, b)
		}
		b = f.Mul(b, b)
		e >>= 1
	}
	return result
}

// NTT transforms a in place (normal order in, bit-reversed order out).
// Cooley–Tukey negacyclic transform (Longa–Naehrig 2016, Algorithm 1).
func (r *Ring) NTT(a Poly) {
	q := r.F.Q()
	t := r.N
	for m := 1; m < r.N; m <<= 1 {
		t >>= 1
		for i := range m {
			j1 := (i * t) << 1
			s := r.psiRev[m+i]
			for j := j1; j < j1+t; j++ {
				u := a[j]
				v := a[j+t] * s % q
				a[j] = (u + v) % q
				a[j+t] = (u + q - v) % q
			}
		}
	}
}

// InvNTT inverts NTT in place (Gentleman–Sande; Longa–Naehrig 2016, Algorithm 2).
func (r *Ring) InvNTT(a Poly) {
	q := r.F.Q()
	t := 1
	for m := r.N; m > 1; m >>= 1 {
		h := m >> 1
		j1 := 0
		for i := range h {
			s := r.psiInvRev[h+i]
			for j := j1; j < j1+t; j++ {
				u, v := a[j], a[j+t]
				a[j] = (u + v) % q
				a[j+t] = (u + q - v) % q * s % q
			}
			j1 += t << 1
		}
		t <<= 1
	}
	for j := range a {
		a[j] = a[j] * r.nInv % q
	}
}

// NewPoly returns the zero polynomial.
func (r *Ring) NewPoly() Poly { return make(Poly, r.N) }

// ToNTT returns the NTT of a copy of a.
func (r *Ring) ToNTT(a Poly) Poly {
	c := append(Poly(nil), a...)
	r.NTT(c)
	return c
}

// FromInt maps a small-integer polynomial into R_q.
func (r *Ring) FromInt(a IntPoly) Poly {
	p := make(Poly, len(a))
	for i, v := range a {
		p[i] = r.F.FromInt(v)
	}
	return p
}

// MulAccNTT sets acc += a ∘ b (pointwise, NTT domain).
func (r *Ring) MulAccNTT(acc, a, b Poly) {
	q := r.F.Q()
	for i := range acc {
		acc[i] = (acc[i] + a[i]*b[i]) % q
	}
}

// AddTo sets acc += a.
func (r *Ring) AddTo(acc, a Poly) {
	q := r.F.Q()
	for i := range acc {
		acc[i] = (acc[i] + a[i]) % q
	}
}

// Sub returns a − b.
func (r *Ring) Sub(a, b Poly) Poly {
	q := r.F.Q()
	out := make(Poly, len(a))
	for i := range a {
		out[i] = (a[i] + q - b[i]) % q
	}
	return out
}

// Mul returns a·b in R_q (both in normal domain).
func (r *Ring) Mul(a, b Poly) Poly {
	x, y := r.ToNTT(a), r.ToNTT(b)
	out := r.NewPoly()
	r.MulAccNTT(out, x, y)
	r.InvNTT(out)
	return out
}
