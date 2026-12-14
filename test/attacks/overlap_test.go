package attacks

import (
	"errors"
	"sync"
	"testing"

	"authpq-redac/internal/cluster"
	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/roles"
)

// TestOverlappingRounds checks finding 47: once round r's BAC exists and its requests are
// claimed, round r + 1 is authorized while r still executes. The later round must neither
// repeat r's requests nor touch r's batches; both rounds then execute at the same time and
// finalize everything they authorized; and the requests left out for a busy batch are
// proposed once that batch's transition is final.
func TestOverlappingRounds(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 1), 3, 8)
	f.submit(0, f.tids[0][1], "first, batch 0")
	f.submit(1, f.tids[1][2], "first, batch 1")
	r1, err := f.c.Authorize()
	if err != nil {
		t.Fatal(err)
	}
	if len(r1.Out.Snapshot.Items) != 2 {
		t.Fatalf("round 1 snapshot has %d requests; want 2", len(r1.Out.Snapshot.Items))
	}
	f.c.Coordinator(r1.Coordinator).Claim(&r1)

	// A member asked to approve r1's requests again refuses.
	for _, m := range f.c.Members {
		if _, _, err := m.Review(r1.Out.Snapshot, nil); !errors.Is(err, roles.ErrInFlight) {
			t.Fatalf("member %d reviewed a snapshot of in-flight requests: %v", m.K, err)
		}
	}

	waiting, _ := f.submit(0, f.tids[0][3], "second, batch 0 (busy)")
	free, _ := f.submit(1, f.tids[2][4], "second, batch 2 (free)")
	r2, err := f.c.Authorize()
	if err != nil {
		t.Fatal(err)
	}
	if got := r2.Out.Snapshot.Items; len(got) != 1 || got[0].RID != free.VR.RID {
		t.Fatalf("round 2 snapshot %v; want only the request on the free batch", rids(got))
	}
	f.c.Coordinator(r2.Coordinator).Claim(&r2)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, r := range []*cluster.RoundResult{&r1, &r2} {
		wg.Go(func() { errs[i] = f.c.Execute(r) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	if len(r1.Executed) != 2 || len(r2.Executed) != 1 || len(r1.Rejected)+len(r2.Rejected) != 0 {
		t.Fatalf("executed %d and %d, rejected %v %v", len(r1.Executed), len(r2.Executed), r1.Rejected, r2.Rejected)
	}

	// Batch 0's transition is final: the request held back is proposed now.
	f.sync()
	r3, err := f.c.Round()
	if err != nil {
		t.Fatal(err)
	}
	if len(r3.Executed) != 1 || r3.Executed[0] != waiting.VR.RID {
		t.Fatalf("round 3 executed %v; want the request held back for batch 0", r3.Executed)
	}
}

func rids(items []wire.VR) []wire.Digest {
	out := make([]wire.Digest, len(items))
	for i, it := range items {
		out[i] = it.RID
	}
	return out
}
