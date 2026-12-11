package attacks

import (
	"errors"
	"slices"
	"testing"

	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/protocol/phase1"
	"authpq-redac/internal/protocol/phase4"
	"authpq-redac/internal/protocol/wire"
)

// lockedTransition authorizes requests on positions pos of batch 0 and locks their transition.
func lockedTransition(t *testing.T, f *fixture, pos ...int) (wire.AuthOutput, wire.Transition, []wire.Validated) {
	t.Helper()
	for _, p := range pos {
		f.submit(0, f.tids[0][p], "x")
	}
	res := f.authorize()
	exec := f.c.Members[res.Coordinator-1]
	x, rej, err := phase4.Admit(f.c.L, f.c.L.Epoch(), res.Out, exec.Held, exec.Store)
	if err != nil || len(rej) > 0 {
		t.Fatalf("admit: %v %v", err, rej)
	}
	tr, err := phase4.BuildTransition(f.c.L, res.Out.BAC, 0, x)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := phase4.Lock(exec.L, tr, "executor"); err != nil {
		t.Fatal(err)
	}
	return res.Out, tr, x
}

// Claim 2 — authorization-to-execution binding.

func TestClaim2_BACReusedForAnotherSet(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 8)
	f.submit(0, f.tids[0][0], "a")
	resA := f.authorize()
	f.submit(1, f.tids[0][1], "b")
	f.c.Members[0].Forget([]wire.Digest{resA.Out.Snapshot.Items[0].RID})
	for _, m := range f.c.Members {
		m.Forget([]wire.Digest{resA.Out.Snapshot.Items[0].RID})
	}
	resB := f.authorize()
	reused := resB.Out
	reused.BAC = resA.Out.BAC
	if err := phase4.CheckBinding(f.c.L.Epoch(), reused); !errors.Is(err, phase4.ErrBinding) {
		t.Fatalf("BAC of round A accepted for round B's set: %v", err)
	}
}

func TestClaim2_TamperedTransition(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 8)
	out, tr, _ := lockedTransition(t, f, 1, 4)
	m := f.c.Members[1]
	ep := f.c.L.Epoch()
	if err := phase4.VerifyTransition(f.c.L, ep, out, tr, m.Held, m.Store); err != nil {
		t.Fatalf("honest transition rejected: %v", err)
	}
	outsider, _ := f.submit(1, f.tids[0][6], "outside R^A")
	cases := map[string]func(wire.Transition) wire.Transition{
		"D' substituted": func(x wire.Transition) wire.Transition {
			x.Tuples = slices.Clone(x.Tuples)
			x.Tuples[0].DNew[0] ^= 1
			return x
		},
		"D substituted": func(x wire.Transition) wire.Transition {
			x.Tuples = slices.Clone(x.Tuples)
			x.Tuples[0].D[0] ^= 1
			return x
		},
		"pos substituted": func(x wire.Transition) wire.Transition {
			x.Tuples = slices.Clone(x.Tuples)
			x.Tuples[0].Pos = 2
			return x
		},
		"Δ tampered":   func(x wire.Transition) wire.Transition { x.Delta[0] ^= 1; return x },
		"MR' tampered": func(x wire.Transition) wire.Transition { x.MRNew[0] ^= 1; return x },
		"request outside R^A": func(x wire.Transition) wire.Transition {
			x.Tuples = append(slices.Clone(x.Tuples), wire.ChangeTuple{RID: outsider.VR.RID,
				Pos: outsider.VR.Pos, D: outsider.VE.D, DNew: outsider.VE.SR.R.DNew})
			return x
		},
		"other BID": func(x wire.Transition) wire.Transition { x.BID[0] ^= 1; return x },
	}
	for name, tamper := range cases {
		if err := phase4.VerifyTransition(f.c.L, ep, out, tamper(tr), m.Held, m.Store); err == nil {
			t.Errorf("%s: member accepted the transition", name)
		}
	}
	// The ledger refuses to finalize a tampered transition even with a valid r_b'.
	rNew := shareAndCombine(t, f, out, tr, ep.T)
	for name, tamper := range cases {
		if err := phase4.Finalize(f.c.L, tamper(tr), out.BAC, rNew); err == nil {
			t.Fatalf("%s: ledger finalized a tampered transition", name)
		}
	}
	if err := phase4.Finalize(f.c.L, tr, out.BAC, rNew); err != nil {
		t.Fatalf("honest finalization failed: %v", err)
	}
}

// shareAndCombine has the first k members contribute, submits their shares, and combines.
func shareAndCombine(t *testing.T, f *fixture, out wire.AuthOutput, tr wire.Transition, k int) pqch.Randomness {
	t.Helper()
	for _, m := range f.c.Members[:k] {
		sh, err := m.Contribute(out, tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.L.SubmitShare(tr.B, tr.CT, sh); err != nil {
			t.Fatal(err)
		}
	}
	_, anc, _ := f.c.L.Batch(tr.B)
	r, err := phase4.Combine(f.c.O.Scheme, f.c.L.Epoch(), anc, tr, f.c.L.Shares(tr.B, tr.CT))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Claim 3 — threshold redaction.

func TestClaim3_FewerThanTShares(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 8)
	out, tr, _ := lockedTransition(t, f, 0)
	ep := f.c.L.Epoch()
	for _, m := range f.c.Members[:ep.T-1] {
		sh, err := m.Contribute(out, tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.L.SubmitShare(tr.B, tr.CT, sh); err != nil {
			t.Fatal(err)
		}
	}
	_, anc, _ := f.c.L.Batch(tr.B)
	shares := f.c.L.Shares(tr.B, tr.CT)
	if _, err := phase4.Combine(f.c.O.Scheme, ep, anc, tr, shares); !errors.Is(err, phase4.ErrShares) {
		t.Fatalf("combine with t−1 shares: %v", err)
	}
	// Bypassing the count check: t−1 partials do not give a collision.
	parts := make([]pqch.Partial, len(shares))
	for i, s := range shares {
		parts[i] = s.Partial
	}
	m1 := phase4.NewMessage(tr)
	if _, err := f.c.O.Scheme.Combine(ep.PK, parts, anc.M0[:], anc.R0, m1[:]); err == nil {
		t.Fatal("t−1 partials combined into a valid opening")
	}
}

func TestClaim3_ForgedOrUnsignedShare(t *testing.T) {
	cases := map[string]func(f *fixture, sh wire.Share, ct wire.Digest) wire.Share{
		"forged τ (non-member key)": func(f *fixture, sh wire.Share, ct wire.Digest) wire.Share {
			_, other, _ := sig.KeyGen(f.rnd)
			x, _ := phase4.SignShare(f.c.O.Scheme, other, sh.K, ct, sh.Partial)
			return x
		},
		"unsigned": func(_ *fixture, sh wire.Share, _ wire.Digest) wire.Share { sh.Tau = nil; return sh },
		"wrong δ, correctly signed": func(f *fixture, sh wire.Share, ct wire.Digest) wire.Share {
			sh.Partial.D1 = slices.Clone(sh.Partial.D1)
			sh.Partial.D1[0] = (sh.Partial.D1[0] + 1) % f.c.O.Scheme.P.Q
			x, _ := phase4.SignShare(f.c.O.Scheme, f.c.Members[sh.K-1].SK, sh.K, ct, sh.Partial)
			return x
		},
		"signed for another C^T": func(f *fixture, sh wire.Share, ct wire.Digest) wire.Share {
			other := ct
			other[0] ^= 1
			x, _ := phase4.SignShare(f.c.O.Scheme, f.c.Members[sh.K-1].SK, sh.K, other, sh.Partial)
			return x
		},
	}
	for name, bad := range cases {
		f := newFixture(t, testCfg(4, 3, 0), 1, 8)
		out, tr, _ := lockedTransition(t, f, 0)
		sh, err := f.c.Members[0].Contribute(out, tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.c.Members[0].L.SubmitShare(tr.B, tr.CT, bad(f, sh, tr.CT)); err == nil || len(f.c.L.Shares(tr.B, tr.CT)) != 0 {
			t.Errorf("%s: share accepted (%v)", name, err)
		}
	}
}

func TestClaim3_ShareFromPreviousEpoch(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 8)
	oldShares := make([]pqch.Share, len(f.c.Members))
	pks := make([]sig.PublicKey, len(f.c.Members))
	for i, m := range f.c.Members {
		oldShares[i] = m.Share
		pks[i] = f.c.L.Epoch().Members[i]
	}
	ep1 := f.c.L.Epoch()
	ep2, newShares, err := phase1.Reshare(f.c.O.Scheme, ep1, oldShares[:ep1.T], pks, ep1.T, ep1.E+1, f.rnd)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.c.RegisterEpoch(ep2); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ep2.PK.AHat, ep1.PK.AHat) {
		t.Fatal("resharing changed pk_CH")
	}
	for i, m := range f.c.Members {
		m.Share = newShares[i]
	}
	f.submit(0, f.tids[0][0], "after resharing")
	res := f.authorize()
	exec := f.c.Members[res.Coordinator-1]
	x, _, err := phase4.Admit(f.c.L, ep2, res.Out, exec.Held, exec.Store)
	if err != nil {
		t.Fatal(err)
	}
	tr, _ := phase4.BuildTransition(f.c.L, res.Out.BAC, 0, x)
	if _, err := phase4.Lock(exec.L, tr, "executor"); err != nil {
		t.Fatal(err)
	}
	_, anc, _ := f.c.L.Batch(0)
	stale := phase4.PartAdapt(f.c.O.Scheme, oldShares[0], anc, tr)
	sh, _ := phase4.SignShare(f.c.O.Scheme, f.c.Members[0].SK, 1, tr.CT, stale)
	if err := f.c.Members[0].L.SubmitShare(0, tr.CT, sh); err == nil {
		t.Fatal("share computed with an epoch-1 trapdoor share accepted in epoch 2")
	}
	for _, m := range f.c.Members[1:] { // the new epoch still works
		s, err := m.Contribute(res.Out, tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.L.SubmitShare(0, tr.CT, s); err != nil {
			t.Fatal(err)
		}
	}
	r, err := phase4.Combine(f.c.O.Scheme, ep2, anc, tr, f.c.L.Shares(0, tr.CT))
	if err != nil {
		t.Fatal(err)
	}
	if err := phase4.Finalize(f.c.L, tr, res.Out.BAC, r); err != nil {
		t.Fatal(err)
	}
}
