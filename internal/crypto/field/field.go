// Package field implements arithmetic in Z_q for a prime q below 2^32, so that a product of
// two elements fits in a uint64.
package field

import (
	"crypto/rand"
	"errors"
	"io"
	"math"
	"math/big"
)

// Field is Z_q for a prime q.
type Field struct{ q uint64 }

// New returns Z_q. q must be prime and at most math.MaxUint32.
func New(q uint64) (Field, error) {
	if q > math.MaxUint32 {
		return Field{}, errors.New("field: q must fit in 32 bits")
	}
	// ProbablyPrime(0) runs the Baillie-PSW test, which is exact for all inputs below 2^64.
	if !new(big.Int).SetUint64(q).ProbablyPrime(0) {
		return Field{}, errors.New("field: q must be prime")
	}
	return Field{q}, nil
}

// Q returns the modulus.
func (f Field) Q() uint64 { return f.q }

func (f Field) Reduce(a uint64) uint64 { return a % f.q }
func (f Field) Add(a, b uint64) uint64 { return (a + b) % f.q }
func (f Field) Sub(a, b uint64) uint64 { return (a + f.q - b) % f.q }
func (f Field) Mul(a, b uint64) uint64 { return a * b % f.q }
func (f Field) Neg(a uint64) uint64    { return (f.q - a%f.q) % f.q }

// Inv returns a^{-1} mod q; a must be non-zero.
func (f Field) Inv(a uint64) (uint64, error) {
	r := new(big.Int).ModInverse(new(big.Int).SetUint64(a%f.q), new(big.Int).SetUint64(f.q))
	if r == nil {
		return 0, errors.New("field: zero has no inverse")
	}
	return r.Uint64(), nil
}

// Uniform returns a uniformly random element of Z_q using randomness from r.
func (f Field) Uniform(r io.Reader) (uint64, error) {
	v, err := rand.Int(r, new(big.Int).SetUint64(f.q))
	if err != nil {
		return 0, err
	}
	return v.Uint64(), nil
}

// Centered maps a ∈ [0, q) to the representative in (−q/2, q/2].
func (f Field) Centered(a uint64) int64 {
	a %= f.q
	if a > f.q>>1 { // q is odd, so q>>1 = (q−1)/2
		return int64(a) - int64(f.q)
	}
	return int64(a)
}

// FromInt maps a signed integer into Z_q.
func (f Field) FromInt(v int64) uint64 {
	m := v % int64(f.q)
	if m < 0 {
		m += int64(f.q)
	}
	return uint64(m)
}
