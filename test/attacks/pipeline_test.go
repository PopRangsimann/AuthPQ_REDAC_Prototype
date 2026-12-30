package attacks

import (
	"testing"

	"authpq-redac/internal/protocol/wire"
)

// TestOverlappingRounds: rounds overlap (a coordinator starts round r + 1 once round r has its
// BAC). Round r + 1 must not propose round r's requests while round r executes; requests that
// arrive in between are proposed by round r + 1; both rounds finalize their own requests, and a
// request deferred by its round (batch locked by the other round) is proposed again later.
func TestOverlappingRounds(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 0), 2, 8)
	a, _ := f.submit(0, f.tids[0][0], "round r")
	r1 := f.authorize()

	b, _ := f.submit(1, f.tids[1][0], "round r+1, other batch")
	c, _ := f.submit(0, f.tids[0][1], "round r+1, same batch as round r")
	r2 := f.authorize() // before round r executes
	in := func(res []wire.VR, rid wire.Digest) bool {
		for _, it := range res {
			if it.RID == rid {
				return true
			}
		}
		return false
	}
	if in(r2.Out.Snapshot.Items, a.VR.RID) {
		t.Fatal("round r+1 proposed a request of round r, which is still in flight")
	}
	if !in(r2.Out.Snapshot.Items, b.VR.RID) || !in(r2.Out.Snapshot.Items, c.VR.RID) {
		t.Fatalf("round r+1 did not propose the requests that arrived after round r's BAC: %v", r2.Out.Snapshot.Items)
	}

	if err := f.c.Execute(&r1); err != nil {
		t.Fatal(err)
	}
	if err := f.c.Execute(&r2); err != nil {
		t.Fatal(err)
	}
	done := map[wire.Digest]bool{}
	for _, rid := range append(r1.Executed, r2.Executed...) {
		if done[rid] {
			t.Fatalf("request %x finalized twice", rid[:4])
		}
		done[rid] = true
	}
	for _, rid := range []wire.Digest{a.VR.RID, b.VR.RID, c.VR.RID} {
		if !done[rid] {
			t.Fatalf("request %x not finalized (deferred %v)", rid[:4], r2.Deferred)
		}
	}
	for _, m := range f.c.Members {
		if p := m.Pending(); len(p) != 0 {
			t.Fatalf("member %d still holds %d requests after both rounds", m.K, len(p))
		}
	}
}
