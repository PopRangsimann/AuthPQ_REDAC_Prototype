package attacks

import (
	"bytes"
	"slices"
	"testing"

	"authpq-redac/internal/protocol/wire"
)

// TestEndToEnd runs all four phases: requests on two batches, one round, then checks the new
// batch states, the PQCH opening, the execution bindings and the payload replacement on every
// node; then a second round on the same batch (adaptation from the anchored opening again).
func TestEndToEnd(t *testing.T) {
	f := newFixture(t, testCfg(4, 3, 1), 2, 8)
	type want struct {
		tid string
		c   []byte
	}
	var ws []want
	for _, tid := range []string{f.tids[0][1], f.tids[0][5], f.tids[0][6], f.tids[1][3]} {
		_, c := f.submit(0, tid, "redacted "+tid)
		ws = append(ws, want{tid, c.M})
	}
	st0, _, _ := f.c.L.Batch(0)

	res, err := f.c.Round()
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Executed) != len(ws) || len(res.Rejected) != 0 {
		t.Fatalf("executed %d, rejected %v", len(res.Executed), res.Rejected)
	}
	if res.Batches != 2 || res.Adaptations != 2 {
		t.Fatalf("|Ω_r| = %d, adaptations = %d; want 2 and 2 (eq:adapt-count)", res.Batches, res.Adaptations)
	}
	st1, anc, _ := f.c.L.Batch(0)
	if st1.V != st0.V+1 || st1.MR == st0.MR || !st1.CH.Equal(st0.CH) {
		t.Fatalf("batch 0: version %d→%d, root changed %v, CH kept %v", st0.V, st1.V, st1.MR != st0.MR, st1.CH.Equal(st0.CH))
	}
	m1 := wire.StateMessage(0, st1.MR, st1.V)
	if ch, err := f.c.O.Scheme.Hash(f.c.Ep.PK, m1[:], st1.R); err != nil || !ch.Equal(st0.CH) {
		t.Fatalf("new opening does not hash to CH_b: %v", err)
	}
	if h0, _ := f.c.O.Scheme.Hash(f.c.Ep.PK, anc.M0[:], anc.R0); !h0.Equal(st0.CH) {
		t.Fatal("anchored opening does not hash to CH_b")
	}
	f.sync()
	for _, w := range ws {
		for i, s := range f.c.Stores {
			got, ok := s.Get(w.tid)
			if !ok || !bytes.Equal(got.M, w.c) {
				t.Fatalf("store %d: %s not replaced", i, w.tid)
			}
		}
		rec, _ := f.c.L.Tx(w.tid)
		got, _ := f.c.Stores[0].Get(w.tid)
		if rec.D != got.Commit() {
			t.Fatalf("%s: ledger D does not open with the stored payload", w.tid)
		}
	}
	if errs := f.c.PayloadErrors(); len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(res.Bindings) != len(ws) {
		t.Fatal("missing execution bindings")
	}
	for _, m := range f.c.Members {
		if len(m.Pending()) != 0 {
			t.Fatal("finalized requests still pending at a member")
		}
	}

	// Second round on batch 0, including a leaf changed in round 1.
	f.submit(1, f.tids[0][1], "second redaction")
	f.submit(1, f.tids[0][2], "first redaction of pos 2")
	res2, err := f.c.Round()
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Executed) != 2 || res2.Adaptations != 1 {
		t.Fatalf("round 2: executed %d, adaptations %d", len(res2.Executed), res2.Adaptations)
	}
	st2, _, _ := f.c.L.Batch(0)
	m2 := wire.StateMessage(0, st2.MR, st2.V)
	if ch, err := f.c.O.Scheme.Hash(f.c.Ep.PK, m2[:], st2.R); err != nil || !ch.Equal(st0.CH) || st2.V != 2 {
		t.Fatalf("round 2 opening invalid (v=%d): %v", st2.V, err)
	}
	if f.lb != nil { // over TCP: every member call crossed the network
		stats := f.lb.Stats()
		for _, m := range []string{"member.receive", "member.review", "member.approve", "member.contribute", "store.stage"} {
			if stats[m].Calls == 0 || stats[m].BytesSent == 0 {
				t.Fatalf("%s: no calls over TCP", m)
			}
			t.Logf("%-18s calls %3d  sent %8d B  received %8d B", m, stats[m].Calls, stats[m].BytesSent, stats[m].BytesRecv)
		}
	}
	if f.net != nil { // on the Besu network: what each contract method cost (functional run, not a measurement)
		stats := f.net.Stats()
		names := make([]string, 0, len(stats))
		for m := range stats {
			names = append(names, m)
		}
		slices.Sort(names)
		for _, m := range names {
			s := stats[m]
			t.Logf("%-15s txs %3d  gas/tx %9d  calldata/tx %7d B", m, s.Txs, s.Gas/s.Txs, s.Calldata/s.Txs)
		}
	}
}
