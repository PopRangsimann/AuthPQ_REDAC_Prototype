package workload

import (
	"bytes"
	"math"
	"testing"
	"time"
)

var testParams = Params{NBatches: 100, NTxPerBatch: 64, PayloadBytes: 256, NPolicies: 3, NRequesters: 10, Skew: 0.8, Rate: 500}

func TestScheduleDeterministic(t *testing.T) {
	a, err := Schedule(testParams, 7, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Schedule(testParams, 7, 10*time.Second)
	c, _ := Schedule(testParams, 8, 10*time.Second)
	if len(a) != len(b) || a[len(a)/2] != b[len(b)/2] {
		t.Fatal("same seed, different schedule")
	}
	if len(a) == len(c) && a[0] == c[0] {
		t.Fatal("different seeds, same schedule")
	}
}

// TestPoissonRate: the number of arrivals in d is Poisson(λd); it must lie within 5 standard
// deviations of λd (a test bound, not a measurement).
func TestPoissonRate(t *testing.T) {
	const d = 20 * time.Second
	a, _ := Schedule(testParams, 1, d)
	mean := testParams.Rate * d.Seconds()
	if math.Abs(float64(len(a))-mean) > 5*math.Sqrt(mean) {
		t.Fatalf("%d arrivals; expected about %.0f", len(a), mean)
	}
	for i := 1; i < len(a); i++ {
		if a[i].At < a[i-1].At || a[i].I != i {
			t.Fatal("schedule not ordered")
		}
	}
}

// TestTargetsIndependentOfRate: changing λ changes when requests arrive, not what they target.
func TestTargetsIndependentOfRate(t *testing.T) {
	p2 := testParams
	p2.Rate *= 4
	a, _ := Schedule(testParams, 3, 10*time.Second)
	b, _ := Schedule(p2, 3, 10*time.Second)
	for i := range min(len(a), len(b)) {
		if a[i].B != b[i].B || a[i].Pos != b[i].Pos || a[i].Requester != b[i].Requester {
			t.Fatalf("arrival %d targets differ between rates", i)
		}
	}
}

func TestPayloadDeterministic(t *testing.T) {
	x := Payload(testParams, 1, PayloadNew, 5)
	if len(x) != testParams.PayloadBytes || !bytes.Equal(x, Payload(testParams, 1, PayloadNew, 5)) ||
		bytes.Equal(x, Payload(testParams, 1, PayloadOriginal, 5)) {
		t.Fatal("payloads not deterministic or not distinct")
	}
}
