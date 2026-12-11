package shamir

import (
	"errors"
	"io"

	"authpq-redac/internal/crypto/field"
)

// Share is member k's share: the evaluations at x = X of one random polynomial per secret
// element.
type Share struct {
	X      uint64
	Values []uint64
}

// Split shares every element of secrets with threshold t among n members (x = 1 … n): each
// element gets its own random polynomial of degree t−1 whose constant term is the element.
func Split(f field.Field, secrets []uint64, t, n int, r io.Reader) ([]Share, error) {
	if t < 1 || t > n {
		return nil, errors.New("shamir: need 1 ≤ t ≤ n")
	}
	if uint64(n) >= f.Q() {
		return nil, errors.New("shamir: n must be smaller than q")
	}
	shares := make([]Share, n)
	for k := range shares {
		shares[k] = Share{X: uint64(k + 1), Values: make([]uint64, len(secrets))}
	}
	coeffs := make([]uint64, t)
	for i, s := range secrets {
		coeffs[0] = f.Reduce(s)
		for j := 1; j < t; j++ {
			c, err := f.Uniform(r)
			if err != nil {
				return nil, err
			}
			coeffs[j] = c
		}
		for k := range shares {
			x := shares[k].X
			var y uint64
			for j := t - 1; j >= 0; j-- { // Horner's rule
				y = f.Add(f.Mul(y, x), coeffs[j])
			}
			shares[k].Values[i] = y
		}
	}
	return shares, nil
}

// Lagrange returns λ_i such that Σ λ_i·p(x_i) = p(0) for every polynomial p of degree
// < len(xs). The x_i must be distinct and non-zero.
func Lagrange(f field.Field, xs []uint64) ([]uint64, error) {
	lam := make([]uint64, len(xs))
	for i, xi := range xs {
		if f.Reduce(xi) == 0 {
			return nil, errors.New("shamir: x = 0 is not a valid share point")
		}
		num, den := uint64(1), uint64(1)
		for j, xj := range xs {
			if i == j {
				continue
			}
			if f.Reduce(xj) == f.Reduce(xi) {
				return nil, errors.New("shamir: duplicate share point")
			}
			num = f.Mul(num, xj)
			den = f.Mul(den, f.Sub(xj, xi))
		}
		inv, err := f.Inv(den)
		if err != nil {
			return nil, err
		}
		lam[i] = f.Mul(num, inv)
	}
	return lam, nil
}

// Combine reconstructs the secrets from the given shares. It does not know t: given fewer than
// t shares it returns an unrelated vector, which callers detect by checking the result
// (e.g. the chameleon-hash collision check).
func Combine(f field.Field, shares []Share) ([]uint64, error) {
	if len(shares) == 0 {
		return nil, errors.New("shamir: no shares")
	}
	xs := make([]uint64, len(shares))
	for i, s := range shares {
		xs[i] = s.X
		if len(s.Values) != len(shares[0].Values) {
			return nil, errors.New("shamir: shares have different lengths")
		}
	}
	lam, err := Lagrange(f, xs)
	if err != nil {
		return nil, err
	}
	out := make([]uint64, len(shares[0].Values))
	for i, s := range shares {
		for e, v := range s.Values {
			out[e] = f.Add(out[e], f.Mul(lam[i], v))
		}
	}
	return out, nil
}
