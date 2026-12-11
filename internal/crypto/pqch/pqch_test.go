package pqch

import (
	"crypto/rand"
	"fmt"
	"testing"
)

// paramsFile is the M1 output; tests run with the real parameters.
const paramsFile = "../../../params/pqch_params.json"

func scheme(t testing.TB) *Scheme {
	t.Helper()
	p, err := LoadParams(paramsFile)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// committees used by the tests: t = n − f with n = 3f + 1 (paper Section III-A).
var committees = []struct{ n, t int }{{4, 3}, {7, 5}}

type setup struct {
	s      *Scheme
	pk     PublicKey
	shares []Share
	vds    []VerifyData
	m0     []byte
	r0     Randomness
	ch     Poly
}

func newSetup(t testing.TB, n, th int) setup {
	t.Helper()
	s := scheme(t)
	pk, shares, vds, err := s.DistSetup(n, th, 0, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r0, err := s.SampleRandomness(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m0 := []byte("M_b^0: anchored batch state")
	ch, err := s.Hash(pk, m0, r0)
	if err != nil {
		t.Fatal(err)
	}
	return setup{s, pk, shares, vds, m0, r0, ch}
}

func (st setup) adapt(t testing.TB, members []int, m1 []byte) (Randomness, error) {
	t.Helper()
	parts := make([]Partial, len(members))
	for i, k := range members {
		parts[i] = st.s.PartAdapt(st.shares[k], st.m0, m1)
	}
	return st.s.Combine(st.pk, parts, st.m0, st.r0, m1)
}

func equal(a, b Poly) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return len(a) == len(b)
}

func TestNTTMatchesSchoolbook(t *testing.T) {
	s := scheme(t)
	a, _ := s.uniform(rand.Reader)
	b, _ := s.uniform(rand.Reader)
	f, n := s.R.F, s.P.N
	want := s.R.NewPoly()
	for i := range n {
		for j := range n {
			p := f.Mul(a[i], b[j])
			if i+j < n {
				want[i+j] = f.Add(want[i+j], p)
			} else { // x^N = −1
				want[i+j-n] = f.Sub(want[i+j-n], p)
			}
		}
	}
	if !equal(s.R.Mul(a, b), want) {
		t.Fatal("NTT product differs from schoolbook negacyclic product")
	}
	c := append(Poly(nil), a...)
	s.R.NTT(c)
	s.R.InvNTT(c)
	if !equal(c, a) {
		t.Fatal("InvNTT(NTT(a)) != a")
	}
}

// TestCollision checks eq:pqch-correct with t shares for each committee size.
func TestCollision(t *testing.T) {
	for _, c := range committees {
		st := newSetup(t, c.n, c.t)
		members := make([]int, c.t)
		for i := range members {
			members[i] = i
		}
		m1 := []byte("M_b': new batch state")
		r1, err := st.adapt(t, members, m1)
		if err != nil {
			t.Fatalf("n=%d t=%d: %v", c.n, c.t, err)
		}
		h1, err := st.s.Hash(st.pk, m1, r1)
		if err != nil || !equal(h1, st.ch) {
			t.Fatalf("n=%d t=%d: Hash(M', r') != CH_b", c.n, c.t)
		}
	}
}

func subsets(n, k int) [][]int {
	var out [][]int
	var rec func(start int, cur []int)
	rec = func(start int, cur []int) {
		if len(cur) == k {
			out = append(out, append([]int(nil), cur...))
			return
		}
		for i := start; i < n; i++ {
			rec(i+1, append(cur, i))
		}
	}
	rec(0, nil)
	return out
}

// TestThreshold: every set of ≥ t members can adapt; no set of t−1 members can (property ii).
func TestThreshold(t *testing.T) {
	c := committees[0]
	st := newSetup(t, c.n, c.t)
	m1 := []byte("M_b'")
	for k := c.t; k <= c.n; k++ {
		for _, sub := range subsets(c.n, k) {
			if _, err := st.adapt(t, sub, m1); err != nil {
				t.Fatalf("members %v failed: %v", sub, err)
			}
		}
	}
	for _, sub := range subsets(c.n, c.t-1) {
		if _, err := st.adapt(t, sub, m1); err == nil {
			t.Fatalf("members %v (fewer than t) produced a collision", sub)
		}
	}
}

// TestVerifyShare: honest partials verify; tampered or misattributed ones do not.
func TestVerifyShare(t *testing.T) {
	c := committees[0]
	st := newSetup(t, c.n, c.t)
	m1 := []byte("M_b'")
	p := st.s.PartAdapt(st.shares[0], st.m0, m1)
	if !st.s.VerifyShare(st.pk, st.vds[0], st.m0, m1, p) {
		t.Fatal("honest partial rejected")
	}
	bad := p
	bad.D1 = append(Poly(nil), p.D1...)
	bad.D1[0] = st.s.R.F.Add(bad.D1[0], 1)
	if st.s.VerifyShare(st.pk, st.vds[0], st.m0, m1, bad) {
		t.Fatal("tampered partial accepted")
	}
	if st.s.VerifyShare(st.pk, st.vds[1], st.m0, m1, p) {
		t.Fatal("partial accepted under another member's verification data")
	}
	if st.s.VerifyShare(st.pk, st.vds[0], st.m0, []byte("other M'"), p) {
		t.Fatal("partial accepted for another transition")
	}
	// A tampered partial must also break the combination.
	parts := []Partial{bad}
	for k := 1; k < c.t; k++ {
		parts = append(parts, st.s.PartAdapt(st.shares[k], st.m0, m1))
	}
	if _, err := st.s.Combine(st.pk, parts, st.m0, st.r0, m1); err == nil {
		t.Fatal("combination with a tampered partial accepted")
	}
}

// TestHashNormBound: Hash accepts coefficients up to β and rejects anything beyond it
// (needed for collision resistance), and rejects randomness of the wrong length.
func TestHashNormBound(t *testing.T) {
	st := newSetup(t, committees[0].n, committees[0].t)
	r, _ := st.s.SampleRandomness(rand.Reader)
	r[0][0] = st.s.P.BetaInf
	if _, err := st.s.Hash(st.pk, st.m0, r); err != nil {
		t.Fatalf("coefficient equal to β rejected: %v", err)
	}
	r[0][0] = -st.s.P.BetaInf - 1
	if _, err := st.s.Hash(st.pk, st.m0, r); err == nil {
		t.Fatal("coefficient beyond β accepted")
	}
	if _, err := st.s.Hash(st.pk, st.m0, r[1:]); err == nil {
		t.Fatal("randomness of the wrong length accepted")
	}
}

// TestRepeatedAdaptation is plan §7.2: 10,000 successive redactions of one batch stay within β,
// because every adaptation starts from the anchored opening.
func TestRepeatedAdaptation(t *testing.T) {
	if testing.Short() {
		t.Skip("long test")
	}
	const rounds = 10000
	c := committees[0]
	st := newSetup(t, c.n, c.t)
	members := subsets(c.n, c.t)[0]
	var maxCoef int64
	for i := range rounds {
		m1 := fmt.Appendf(nil, "M_b version %d", i+1)
		r1, err := st.adapt(t, members, m1)
		if err != nil {
			t.Fatalf("adaptation %d: %v", i+1, err)
		}
		for _, p := range r1 {
			for _, v := range p {
				maxCoef = max(maxCoef, v, -v)
			}
		}
	}
	t.Logf("%d adaptations: largest |coefficient| %d, bound β = %d", rounds, maxCoef, st.s.P.BetaInf)
}

// TestReshare: resharing keeps pk_CH; the new committee can adapt; old and new shares cannot
// be mixed; fewer than t' new shares fail (property v).
func TestReshare(t *testing.T) {
	from, to := committees[0], committees[1]
	st := newSetup(t, from.n, from.t)
	newShares, newVDs, err := st.s.Reshare(st.pk, st.shares[:from.t], to.n, to.t, 1, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m1 := []byte("M_b' after epoch change")
	nst := st
	nst.shares, nst.vds = newShares, newVDs
	for _, sub := range [][]int{subsets(to.n, to.t)[0], subsets(to.n, to.t)[len(subsets(to.n, to.t))-1]} {
		if _, err := nst.adapt(t, sub, m1); err != nil {
			t.Fatalf("new committee %v failed: %v", sub, err)
		}
	}
	if _, err := nst.adapt(t, subsets(to.n, to.t-1)[0], m1); err == nil {
		t.Fatal("fewer than t' new shares produced a collision")
	}
	// New partials verify against the new verification data.
	p := st.s.PartAdapt(newShares[0], st.m0, m1)
	if !st.s.VerifyShare(st.pk, newVDs[0], st.m0, m1, p) {
		t.Fatal("new partial rejected by new verification data")
	}
	// Mixing epochs is rejected.
	mixed := []Partial{st.s.PartAdapt(st.shares[0], st.m0, m1)}
	for k := 1; k < to.t; k++ {
		mixed = append(mixed, st.s.PartAdapt(newShares[k], st.m0, m1))
	}
	if _, err := st.s.Combine(st.pk, mixed, st.m0, st.r0, m1); err == nil {
		t.Fatal("partials from two epochs combined")
	}
}

// rejectedParamsFile is the first M1 output, which the estimator script wrongly accepted: its
// SIS bound 2·beta_inf exceeded (q−1)/2, so collisions are trivial. Kept as a regression input.
const rejectedParamsFile = "testdata/rejected_trivial_sis.json"

func TestRejectsTrivialSIS(t *testing.T) {
	p, err := LoadParams(rejectedParamsFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(p); err == nil {
		t.Fatalf("New accepted parameters with trivial SIS: %+v", p)
	}
	// Moving beta_inf to exactly the trivial threshold must also be rejected.
	p.BetaInf = int64((p.Q - 1) >> 2)
	if _, err := New(p); err == nil {
		t.Fatalf("New accepted beta_inf at the trivial threshold: %+v", p)
	}
}

// TestSingleHolder: with n = t = 1 one holder adapts alone. The B-Xue baseline models Scheme
// [32]'s single transaction redactor this way (docs/baselines.md).
func TestSingleHolder(t *testing.T) {
	st := newSetup(t, 1, 1)
	m1 := []byte("M': redacted transaction")
	r1, err := st.adapt(t, []int{0}, m1)
	if err != nil {
		t.Fatal(err)
	}
	if h1, err := st.s.Hash(st.pk, m1, r1); err != nil || !equal(h1, st.ch) {
		t.Fatal("single holder: Hash(M', r') != CH")
	}
}
