package attacks

import (
	"errors"
	"math"
	"slices"
	"testing"

	"authpq-redac/internal/cluster"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/protocol/phase2"
	"authpq-redac/internal/protocol/phase3"
	"authpq-redac/internal/protocol/phase4"
	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/roles"
)

// Claim 1 — batch-authorization soundness.

func (f *fixture) authorize() cluster.RoundResult {
	f.t.Helper()
	res, err := f.c.Authorize()
	if err != nil {
		f.t.Fatalf("authorize: %v", err)
	}
	return res
}

func TestClaim1_SetChangedAfterBAC(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 8)
	for i := range 3 {
		f.submit(0, f.tids[0][i], "x")
	}
	res := f.authorize()
	extra, _ := f.submit(1, f.tids[0][5], "not authorized")
	ep := f.c.L.Epoch()

	cases := map[string]func(o wire.AuthOutput) wire.AuthOutput{
		"removed": func(o wire.AuthOutput) wire.AuthOutput {
			o.Snapshot.Items = slices.Clone(o.Snapshot.Items[1:])
			o.Proofs = o.Proofs[1:]
			return o
		},
		"inserted": func(o wire.AuthOutput) wire.AuthOutput {
			o.Snapshot.Items = append(slices.Clone(o.Snapshot.Items), extra.VR)
			o.Proofs = append(slices.Clone(o.Proofs), o.Proofs[0])
			return o
		},
		"replaced": func(o wire.AuthOutput) wire.AuthOutput {
			o.Snapshot.Items = slices.Clone(o.Snapshot.Items)
			o.Snapshot.Items[1] = extra.VR
			return o
		},
	}
	for name, tamper := range cases {
		if err := phase4.CheckBinding(ep, tamper(res.Out)); !errors.Is(err, phase4.ErrBinding) {
			t.Errorf("%s: CheckBinding = %v, want ErrBinding", name, err)
		}
	}
	// A request outside R^A cannot present a valid membership proof.
	if phase3.VerifyMembership(res.Out.BAC, extra.VR, res.Out.Proofs[0]) {
		t.Error("membership proof accepted for a request outside R^A")
	}
	if err := phase4.CheckBinding(ep, res.Out); err != nil {
		t.Fatalf("untampered output rejected: %v", err)
	}
}

func TestClaim1_FewerThanTApprovals(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 4)
	f.submit(0, f.tids[0][0], "x")
	res := f.authorize()
	ep := f.c.L.Epoch()
	bac := res.Out.BAC

	short := bac
	short.Sigs = bac.Sigs[:ep.T-1]
	if err := phase3.VerifyBAC(ep, short); !errors.Is(err, phase3.ErrBAC) {
		t.Errorf("t−1 approvals accepted: %v", err)
	}
	dup := bac
	dup.Sigs = []wire.Approval{bac.Sigs[0], bac.Sigs[0], bac.Sigs[0]}
	if err := phase3.VerifyBAC(ep, dup); !errors.Is(err, phase3.ErrBAC) {
		t.Errorf("repeated approvals from one member counted: %v", err)
	}
	forged := bac
	forged.Sigs = slices.Clone(bac.Sigs)
	forged.Sigs[0].K = uint64(ep.N) // signature of member 1 presented as member n
	if err := phase3.VerifyBAC(ep, forged); !errors.Is(err, phase3.ErrBAC) {
		t.Errorf("mislabelled approval accepted: %v", err)
	}
	other := bac
	other.RA[0] ^= 1 // approvals over a different root
	if err := phase3.VerifyBAC(ep, other); !errors.Is(err, phase3.ErrBAC) {
		t.Errorf("approvals reused for another root: %v", err)
	}
	c, err := phase3.CommitAuthorization(res.Out.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := phase3.BuildBAC(ep, c, bac.Sigs[:ep.T-1]); !errors.Is(err, phase3.ErrBAC) {
		t.Errorf("BuildBAC with t−1 approvals: %v", err)
	}
}

func TestClaim1_ForgedAttestation(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 4)
	v, _ := f.submit(0, f.tids[0][0], "x")
	_, fakeSK, err := sig.KeyGen(f.rnd)
	if err != nil {
		t.Fatal(err)
	}
	m := wire.AttestationMessage(v.VR.RID, v.VR.AVC, v.VR.E)
	forged := v
	forged.VR.Alpha, _ = sig.Sign(fakeSK, m[:])
	forged.VE.Alpha = forged.VR.Alpha
	if err := phase3.CheckCandidate(f.c.L, f.c.VPS.PK, forged, f.c.L.Height()); !errors.Is(err, phase3.ErrAttestation) {
		t.Fatalf("forged attestation: %v", err)
	}
	// A coordinator that proposes it anyway is refused by every member that holds the real VR.
	snap := wire.Snapshot{E: v.VR.E, Round: 0, H: f.c.L.Height(), Items: []wire.VR{forged.VR}}
	for _, m := range f.c.Members {
		if _, _, err := m.Review(snap, nil); err == nil {
			t.Fatalf("member %d accepted a snapshot with a forged attestation", m.K)
		}
	}
}

// injectUnauthorized plays a misbehaving VPS: it issues a valid-looking AVC and attestation for
// a request whose requester does not satisfy the policy (CheckPolicy is skipped).
func (f *fixture) injectUnauthorized(tid string) wire.Validated {
	f.t.Helper()
	sr, content := f.request(len(f.rq)-1, tid, "unauthorized")
	guest, err := f.c.Issuer.Issue(sr.R.AU, []wire.Attr{{Key: "role", Value: "guest"}})
	if err != nil {
		f.t.Fatal(err)
	}
	ts, err := phase2.ResolveState(f.c.L, tid, f.c.L.Height())
	if err != nil {
		f.t.Fatal(err)
	}
	cp, _ := f.c.L.PolicyCommit(ts.Rec.Ctx.PID, ts.Rec.Ctx.PV)
	v, err := phase2.IssueAVC(f.c.VPS.SK, sr, ts, cp, guest, f.c.L.Epoch().E)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := phase2.StagePayload(sr, content, f.c.Stores); err != nil {
		f.t.Fatal(err)
	}
	f.c.Broadcast(v)
	return v
}

func TestClaim1_SpotCheckExcludesAndReproposes(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 1), 1, 8)
	bad := f.injectUnauthorized(f.tids[0][0])
	f.submit(0, f.tids[0][1], "legitimate")
	if _, err := f.c.Authorize(); !errors.Is(err, roles.ErrEvidence) {
		t.Fatalf("round with an unauthorized request: %v, want evidence", err)
	}
	res, err := f.c.Round() // next coordinator re-proposes without it
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Executed) != 1 || res.Executed[0] == bad.VR.RID {
		t.Fatalf("re-proposed round executed %v", res.Executed)
	}
	for _, m := range f.c.Members {
		if _, ok := m.Held(bad.VR.RID); ok {
			t.Fatalf("member %d still holds the excluded request", m.K)
		}
	}
}

func TestClaim1_ApproveBeforeDeltaS(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 4)
	f.submit(0, f.tids[0][0], "x")
	m := f.c.Members[0]
	snap, _, _ := phase3.ProposeSnapshot(f.c.L, f.c.VPS.PK, f.c.L.Epoch().E, 0, f.c.L.Height(), m.Pending(), 1)
	c, _, err := m.Review(snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Approve(c); !errors.Is(err, roles.ErrWindow) {
		t.Fatalf("approval before Δ_S: %v", err)
	}
	f.clk.Advance(f.c.O.Cfg.DeltaS.D())
	if _, err := m.Approve(c); err != nil {
		t.Fatalf("approval after Δ_S: %v", err)
	}
	other := c
	other.CA[0] ^= 1
	if _, err := m.Approve(other); !errors.Is(err, roles.ErrNotReviewed) {
		t.Fatalf("approval of an unreviewed commitment: %v", err)
	}
}

// TestSpotCheckStatistics compares the measured blocking rate of an unauthorized request with
// the bound 1 − (1 − p)^{n_h}, in the worst case where the f compromised members never
// spot-check (plan §7.5).
func TestSpotCheckStatistics(t *testing.T) {
	if testing.Short() {
		t.Skip("statistical test")
	}
	const n, th, p, trials = 4, 3, 0.3, 400
	f := newFixture(t, testCfg(n, th, p), 1, trials)
	nf := (n - 1) / 3
	for i := range nf { // compromised members skip spot checks
		f.c.Members[i].Honest = func(op string) bool { return op != "spotcheck" }
	}
	nh := n - nf
	blocked := 0
	for i := range trials {
		bad := f.injectUnauthorized(f.tids[0][i])
		snap := wire.Snapshot{E: bad.VR.E, Round: uint64(i), H: f.c.L.Height(), Items: []wire.VR{bad.VR}}
		for _, m := range f.c.Members {
			if _, ev, _ := m.Review(snap, nil); ev != nil {
				blocked++
				break
			}
		}
	}
	bound := 1 - math.Pow(1-p, float64(nh))
	rate := float64(blocked) / trials
	sd := math.Sqrt(bound * (1 - bound) / trials)
	t.Logf("blocked %d/%d = %.3f; bound 1−(1−p)^{n_h} = %.3f (n_h = %d), σ = %.3f", blocked, trials, rate, bound, nh, sd)
	const zTolerance = 4 // reject only if 4 standard deviations away
	if math.Abs(rate-bound) > zTolerance*sd {
		t.Fatalf("blocking rate %.3f differs from %.3f by more than %d σ", rate, bound, zTolerance)
	}
}
