package attacks

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"authpq-redac/internal/cluster"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/protocol/phase3"
	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/roles"
)

// The overdue (anti-censorship) rule of Phase 3 Step 1.

// TestCensorshipRule checks the rule itself on hand-built views.
func TestCensorshipRule(t *testing.T) {
	cfg := testCfg(4, 3, 0)
	cfg.BMax = 3
	now := time.Unix(1_700_000_000, 0)
	inTime, late := now.Add(-cfg.DeltaNet.D()), now
	req := func(id byte, tid string, age time.Duration) wire.Validated {
		var v wire.Validated
		v.VR.RID = wire.Digest{id}
		v.VE.SR.R.TID, v.VE.SR.R.TS = tid, now.Add(-age).UnixNano()
		return v
	}
	old := cfg.TMax.D() + time.Second // overdue
	x, y, z, w := req(1, "x", old), req(2, "y", old), req(3, "z", old), req(4, "w", old)
	fresh := req(5, "fresh", 0)
	x2 := req(6, "x", old-time.Millisecond) // overdue, second on x
	x0 := req(7, "x", old+time.Second)      // overdue, first on x
	type fw = phase3.Forwarded
	for _, c := range []struct {
		name   string
		items  []wire.Validated
		fwd    []fw
		not    wire.Digest // the one ineligible request
		refuse bool
	}{
		{"omits a forwarded overdue request", []wire.Validated{fresh}, []fw{{V: x, At: inTime}}, wire.Digest{}, true},
		{"includes it", []wire.Validated{x, fresh}, []fw{{V: x, At: inTime}}, wire.Digest{}, false},
		{"forwarded less than δ_net before", []wire.Validated{fresh}, []fw{{V: x, At: late}}, wire.Digest{}, false},
		{"omitted request is ineligible", []wire.Validated{fresh}, []fw{{V: x, At: inTime}}, x.VR.RID, false},
		{"omitted request is not overdue", []wire.Validated{fresh}, []fw{{V: req(8, "v", cfg.TMax.D()), At: inTime}}, wire.Digest{}, false},
		{"smaller than o_r", []wire.Validated{x}, []fw{{V: x, At: inTime}, {V: y, At: inTime}}, wire.Digest{}, true},
		{"o_r counts requests forwarded in time only", []wire.Validated{x}, []fw{{V: x, At: inTime}, {V: y, At: late}}, wire.Digest{}, false},
		{"o_r counts eligible requests only", []wire.Validated{x}, []fw{{V: x, At: inTime}, {V: y, At: inTime}}, y.VR.RID, false},
		{"o_r counts one request per TID", []wire.Validated{x}, []fw{{V: x, At: inTime}, {V: x2, At: inTime}}, wire.Digest{}, false},
		{"full batch of overdue requests under overload", []wire.Validated{x, y, z},
			[]fw{{V: x, At: inTime}, {V: y, At: inTime}, {V: z, At: inTime}, {V: w, At: inTime}}, wire.Digest{}, false},
		{"an earlier request on the TID, not forwarded, is included", []wire.Validated{x0, fresh}, []fw{{V: x, At: inTime}}, wire.Digest{}, false},
		{"a later request on the TID is included instead", []wire.Validated{x2, fresh}, []fw{{V: x, At: inTime}}, wire.Digest{}, true},
		{"the first on the TID is ineligible, the second omitted", []wire.Validated{fresh}, []fw{{V: x, At: inTime}, {V: x2, At: inTime}}, x.VR.RID, true},
	} {
		v := phase3.CensorshipView{ProposedAt: now, BlockTS: now, Forwarded: c.fwd,
			Eligible: func(r wire.Validated) bool { return r.VR.RID != c.not }}
		if err := phase3.CheckCensorship(c.items, v, cfg); errors.Is(err, phase3.ErrCensorship) != c.refuse {
			t.Errorf("%s: %v, want refusal %v", c.name, err, c.refuse)
		}
	}
}

// block makes the ledger produce a block now, so ts(h) follows the clock.
func (f *fixture) block() {
	f.t.Helper()
	pk, _, err := sig.KeyGen(f.rnd)
	if err != nil {
		f.t.Fatal(err)
	}
	f.nKeys++
	if err := f.c.L.RegisterKey(fmt.Sprintf("block-%d", f.nKeys), pk); err != nil {
		f.t.Fatal(err)
	}
	f.sync()
	f.followChain()
}

// followChain moves the manual clock up to the chain's time if it is behind: Besu's block times
// follow real time, which also passes during ledger writes, when the manual clock stands still.
// The overdue rule compares member times (T_i, arrivals) with block times, so these tests need
// the two clocks together, as on synchronized hosts.
func (f *fixture) followChain() {
	if f.net == nil {
		return
	}
	if d := f.net.Admin.Rep.HeadTime().Sub(f.clk.Now()); d > 0 {
		f.clk.Advance(d)
	}
}

// overdueFor makes everything submitted so far overdue, lets every member forward it to round
// r's coordinator, and passes more than δ_net and a block, so the rule applies to round r.
func (f *fixture) overdueFor(r uint64) {
	f.t.Helper()
	f.elapse(f.c.O.Cfg.TMax.D() + time.Second)
	f.block()
	f.c.ForwardOverdue(r)
	f.elapse(f.c.O.Cfg.DeltaNet.D() + time.Second)
	f.block()
}

// drop makes a coordinator censor: its own queue loses the request.
func (f *fixture) drop(k uint64, rid wire.Digest) { f.c.Members[k-1].Forget([]wire.Digest{rid}) }

// TestCensoringCoordinatorRefused runs the protocol with a coordinator that leaves an overdue
// request out: beside a non-overdue one (rule a), and from a batch of overdue ones (rule b). It
// must not obtain t approvals, and the next coordinator includes the request.
func TestCensoringCoordinatorRefused(t *testing.T) {
	for _, rule := range []string{"a", "b"} {
		t.Run(rule, func(t *testing.T) {
			f := newFixture(t, testCfg(4, 3, 0), 2, 4)
			const r = 0
			censor := phase3.CoordinatorForRound(r, f.c.O.Cfg.N)
			victim, _ := f.submit(0, f.tids[0][0], "victim")
			if rule == "b" {
				f.submit(1, f.tids[1][0], "also overdue")
			}
			f.overdueFor(r)
			if rule == "a" {
				f.submit(1, f.tids[1][0], "not overdue")
			}
			f.drop(censor, victim.VR.RID)
			_, err := f.c.Coordinator(censor).Authorize(r)
			if !errors.Is(err, phase3.ErrBAC) || !errors.Is(err, phase3.ErrCensorship) {
				t.Fatalf("censoring coordinator: %v, want no BAC and members' censorship refusals", err)
			}
			res, err := f.c.Coordinator(censor + 1).Authorize(r + 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.c.Execute(&res); err != nil || !slices.Contains(res.Executed, victim.VR.RID) {
				t.Fatalf("next coordinator: %v, executed %v, want the victim among them", err, res.Executed)
			}
		})
	}
}

// TestCensorshipHonestCoordinators: under the same conditions an honest coordinator is never
// refused: a full batch out of more overdue requests, two requests on one transaction, overdue
// requests left out because an earlier round is executing them, and the rest once it ended.
func TestCensorshipHonestCoordinators(t *testing.T) {
	cfg := testCfg(4, 3, 0)
	cfg.BMax = 2
	f := newFixture(t, cfg, 3, 4)
	n := 0
	submit := func(b, pos int) wire.Validated {
		v, _ := f.submit(n%2, f.tids[b][pos], fmt.Sprintf("request %d", n))
		n++
		f.clk.Advance(time.Millisecond) // distinct request times
		return v
	}
	round := func(r uint64, want ...wire.Validated) cluster.RoundResult {
		t.Helper()
		f.overdueFor(r)
		res, err := f.c.Coordinator(phase3.CoordinatorForRound(r, cfg.N)).Authorize(r)
		if err != nil {
			t.Fatalf("round %d: honest coordinator refused: %v", r, err)
		}
		got := map[wire.Digest]bool{}
		for _, it := range res.Out.Snapshot.Items {
			got[it.RID] = true
		}
		if len(got) != len(want) {
			t.Fatalf("round %d: %d requests, want %d", r, len(got), len(want))
		}
		for _, v := range want {
			if !got[v.VR.RID] {
				t.Fatalf("round %d: request on %s missing", r, v.VE.SR.R.TID)
			}
		}
		return res
	}
	a, b := submit(0, 0), submit(1, 0)
	a2 := submit(0, 0) // second on a's transaction: left out of round 0, stale once a is final
	c, d := submit(0, 1), submit(2, 0)

	r0 := round(0, a, b)
	r1 := round(1, a2, c) // a and b are overdue and forwarded, but round 0 is executing them
	for _, r := range []*cluster.RoundResult{&r0, &r1} {
		if err := f.c.Execute(r); err != nil {
			t.Fatal(err)
		}
	}
	f.sync()
	r2 := round(2, d)
	if err := f.c.Execute(&r2); err != nil || len(r2.Executed) != 1 {
		t.Fatalf("round 2: %v, executed %d", err, len(r2.Executed))
	}
}

// TestCensorshipTiming follows one member's decision on a snapshot that leaves out an overdue
// request, as what the coordinator could have known changes: the member refuses only when the
// coordinator had the request, not in flight, δ_net before the reference block.
func TestCensorshipTiming(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 2, 4)
	const r = 0
	m := f.c.Members[phase3.CoordinatorForRound(r, f.c.O.Cfg.N)] // not the coordinator
	omitted, _ := f.submit(0, f.tids[0][0], "omitted")
	f.elapse(f.c.O.Cfg.TMax.D() + time.Second)
	f.block()
	fresh, _ := f.submit(1, f.tids[1][0], "not overdue")
	review := func(what string, h uint64, refuse bool) {
		t.Helper()
		_, _, err := m.Review(wire.Snapshot{E: fresh.VR.E, Round: r, H: h, Items: []wire.VR{fresh.VR}})
		if refuse != errors.Is(err, phase3.ErrCensorship) || (!refuse && err != nil) {
			t.Fatalf("%s: %v, want refusal %v", what, err, refuse)
		}
	}
	h := f.c.L.Height()
	f.c.ForwardOverdue(r)
	f.elapse(f.c.O.Cfg.TMax.D() / 2)
	review("forwarded while the coordinator was preparing its proposal", h, false)
	f.block()
	h = f.c.L.Height()
	review("forwarded δ_net before the reference block", h, true)
	m.Claim([]wire.Digest{omitted.VR.RID})
	review("in flight", h, false)
	m.Release([]wire.Digest{omitted.VR.RID})
	review("released after the reference block", h, false)
	f.elapse(f.c.O.Cfg.DeltaNet.D() + time.Second)
	f.block()
	review("released δ_net before the reference block", f.c.L.Height(), true)
}

// TestOldReferenceHeightRefused: a coordinator cannot escape the overdue rule by proposing at
// an old height, where the request it omits was not yet overdue. The latest height is accepted
// however old it is, and one replaced no more than T_max ago is too.
func TestOldReferenceHeightRefused(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 2, 4)
	f.submit(0, f.tids[0][0], "omitted")
	fresh, _ := f.submit(1, f.tids[1][0], "proposed")
	h := f.c.L.Height()
	review := func(what string, want error) {
		t.Helper()
		snap := wire.Snapshot{E: fresh.VR.E, H: h, Items: []wire.VR{fresh.VR}}
		for i, p := range f.c.Peers[1:] {
			if _, _, err := p.Review(snap); !errors.Is(err, want) {
				t.Fatalf("%s: member %d: %v, want %v", what, i+2, err, want)
			}
		}
	}
	f.elapse(f.c.O.Cfg.TMax.D() + time.Second)
	review("latest height of an idle ledger", nil)
	f.block()
	review("height just replaced", nil)
	f.elapse(f.c.O.Cfg.TMax.D() + time.Second)
	review("height replaced more than T_max ago", phase3.ErrReference)
}

// TestForwardedRequestReachesEveryMember: the VPS delivered a request to one member only. Once
// it is overdue that member forwards it to the coordinator, the other members obtain it from
// the coordinator, and it is authorized (Phase 3 Steps 1 and 2).
func TestForwardedRequestReachesEveryMember(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 1), 1, 4)
	v, _ := f.submit(0, f.tids[0][0], "delivered to one member")
	for _, m := range f.c.Members[:3] {
		m.Forget([]wire.Digest{v.VR.RID})
	}
	f.overdueFor(0)
	res, err := f.c.Round()
	if err != nil || len(res.Executed) != 1 {
		t.Fatalf("round: %v, executed %v", err, res.Executed)
	}
}

// TestSupplyRejectsForgery: a member accepts a request from another member only if the VPS
// attested it, and it cannot replace or bring back what the member already decided on.
func TestSupplyRejectsForgery(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 1, 4)
	v, _ := f.submit(0, f.tids[0][0], "x")
	m := f.c.Members[0]
	m.Forget([]wire.Digest{v.VR.RID})
	forged := v
	forged.VR.RID[0] ^= 1
	if err := f.c.Peers[0].Supply(forged); !errors.Is(err, phase3.ErrAttestation) {
		t.Fatalf("request without a valid attestation: %v", err)
	}
	forged = v
	forged.VE.SR.R.DNew[0] ^= 1
	if err := f.c.Peers[0].Supply(forged); !errors.Is(err, phase3.ErrAVC) {
		t.Fatalf("evidence that does not match the attested AVC: %v", err)
	}
	m.Exclude(v.VR.RID)
	if err := f.c.Peers[0].Supply(v); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Held(v.VR.RID); ok {
		t.Fatal("a request excluded on evidence came back")
	}
}

// silentPeer never answers an offer.
type silentPeer struct{ roles.Peer }

func (silentPeer) Offer([]wire.Digest) ([]wire.Digest, error) { return nil, errors.New("no answer") }

// TestCensorshipByNotAnswering: a coordinator that does not acknowledge the forwarded requests
// is held to them all the same.
func TestCensorshipByNotAnswering(t *testing.T) {
	const r = 0
	cfg := testCfg(4, 3, 0)
	censor := phase3.CoordinatorForRound(r, cfg.N)
	f := newFixtureWith(t, cfg, 2, 4, func(ps []roles.Peer) []roles.Peer {
		ps[censor-1] = silentPeer{ps[censor-1]}
		return ps
	})
	victim, _ := f.submit(0, f.tids[0][0], "victim")
	f.overdueFor(r)
	f.c.ForwardOverdue(r) // sent again; counts from the first time
	f.submit(1, f.tids[1][0], "not overdue")
	f.drop(censor, victim.VR.RID)
	if _, err := f.c.Coordinator(censor).Authorize(r); !errors.Is(err, phase3.ErrCensorship) {
		t.Fatalf("silent censoring coordinator: %v", err)
	}
}
