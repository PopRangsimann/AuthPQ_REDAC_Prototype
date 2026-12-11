package workload

import (
	"errors"
	"math"
	"math/rand/v2"
	"sort"
)

// Zipf draws k ∈ {0, …, N−1} with P(k) ∝ 1/(k+1)^s. s = 0 is uniform. (math/rand's Zipf
// needs s > 1; the paper sweeps s ∈ {0, 0.4, 0.8, 1.2}.)
type Zipf struct {
	cdf []float64
	r   *rand.Rand
}

// NewZipf returns a sampler over n items with skew s ≥ 0.
func NewZipf(n int, s float64, r *rand.Rand) (*Zipf, error) {
	if n < 1 || s < 0 {
		return nil, errors.New("workload: Zipf needs n ≥ 1 and s ≥ 0")
	}
	cdf := make([]float64, n)
	sum := 0.0
	for k := range n {
		sum += math.Pow(float64(k+1), -s)
		cdf[k] = sum
	}
	for k := range cdf {
		cdf[k] /= sum
	}
	return &Zipf{cdf: cdf, r: r}, nil
}

// Next draws one item.
func (z *Zipf) Next() int {
	u := z.r.Float64()
	return min(sort.SearchFloat64s(z.cdf, u), len(z.cdf)-1)
}

// Prob returns P(k).
func (z *Zipf) Prob(k int) float64 {
	if k == 0 {
		return z.cdf[0]
	}
	return z.cdf[k] - z.cdf[k-1]
}

// ExpectedDistinct is E[number of distinct items in m independent draws] = Σ_k 1 − (1 − P(k))^m.
// It is the analytic expectation of |Ω_r| for m requests (used to check E3, not to set it).
func (z *Zipf) ExpectedDistinct(m int) float64 {
	e := 0.0
	for k := range z.cdf {
		e += 1 - math.Pow(1-z.Prob(k), float64(m))
	}
	return e
}
