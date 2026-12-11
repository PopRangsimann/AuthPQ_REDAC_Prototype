package workload

import (
	"math"
	"math/rand/v2"
	"testing"
)

func TestZipfMatchesDistribution(t *testing.T) {
	for _, s := range []float64{0, 0.4, 0.8, 1.2} {
		const n, draws = 50, 200000
		z, err := NewZipf(n, s, rand.New(rand.NewPCG(1, uint64(s*10))))
		if err != nil {
			t.Fatal(err)
		}
		counts := make([]int, n)
		for range draws {
			counts[z.Next()]++
		}
		for k := range n {
			p := z.Prob(k)
			sd := math.Sqrt(p * (1 - p) / draws)
			if got := float64(counts[k]) / draws; math.Abs(got-p) > 5*sd {
				t.Fatalf("s=%v k=%d: frequency %.4f, P %.4f", s, k, got, p)
			}
		}
	}
}

func TestZipfUniformAtZero(t *testing.T) {
	z, _ := NewZipf(10, 0, rand.New(rand.NewPCG(1, 2)))
	for k := range 10 {
		if math.Abs(z.Prob(k)-0.1) > 1e-12 {
			t.Fatal("s = 0 is not uniform")
		}
	}
}
