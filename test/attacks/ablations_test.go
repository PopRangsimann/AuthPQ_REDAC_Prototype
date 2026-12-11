package attacks

import (
	"fmt"
	"testing"

	"authpq-redac/internal/config"
	"authpq-redac/internal/ledger/memory"
)

// TestAblationNoCoalesce (A-NoCoalesce, plan §3): with one transition per request, a round's
// requests on the same batch each get their own lock, shares and finalization, in turn.
func TestAblationNoCoalesce(t *testing.T) {
	cfg := testCfg(4, 3, 0)
	cfg.Transitions = config.TransitionsPerRequest
	wrap, calls := counting(0)
	f := newFixtureWith(t, cfg, 2, 8, wrap)
	for _, tid := range []string{f.tids[0][1], f.tids[0][4], f.tids[0][6], f.tids[1][2]} {
		f.submit(0, tid, "redacted "+tid)
	}
	res, err := f.c.Round()
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Executed) != 4 || res.Batches != 2 || res.Adaptations != 4 {
		t.Fatalf("executed %d, batches %d, adaptations %d; want 4, 2, 4", len(res.Executed), res.Batches, res.Adaptations)
	}
	f.sync()
	for b, want := range map[uint64]uint64{0: 3, 1: 1} {
		st, _, err := f.c.L.Batch(b)
		if err != nil || st.V != want {
			t.Fatalf("batch %d: version %d (%v); want %d, one per request", b, st.V, err, want)
		}
	}
	if got := total(calls()); got != cfg.T*4 {
		t.Fatalf("%d share requests; want t × 4 = %d", got, cfg.T*4)
	}
}

// TestAblationNoBatch (A-NoBatch, plan §3): with B_min = B_max = 1 every round authorizes
// exactly one request, so each request gets its own snapshot, BAC and transition.
func TestAblationNoBatch(t *testing.T) {
	cfg := testCfg(4, 3, 0)
	cfg.BMin, cfg.BMax = 1, 1
	f := newFixture(t, cfg, 1, 8)
	const requests = 3
	for i := range requests {
		f.submit(0, f.tids[0][i], "redacted")
	}
	for r := range requests {
		res, err := f.c.Round()
		if err != nil {
			t.Fatalf("round %d: %v", r, err)
		}
		if m := len(res.Out.Snapshot.Items); m != 1 || len(res.Executed) != 1 || res.Adaptations != 1 {
			t.Fatalf("round %d: m = %d, executed %d, adaptations %d; want 1 each", r, m, len(res.Executed), res.Adaptations)
		}
	}
	f.sync()
	if st, _, _ := f.c.L.Batch(0); st.V != requests {
		t.Fatalf("batch version %d; want %d", st.V, requests)
	}
}

// TestTransitionsRequired: a configuration that does not say how transitions are grouped is
// refused, so coalescing cannot be switched off by omission.
func TestTransitionsRequired(t *testing.T) {
	cfg := testCfg(4, 3, 0)
	cfg.Transitions = ""
	if cfg.Validate() == nil {
		t.Fatal("configuration without transitions accepted")
	}
}

// TestAblationCosts runs the same requests through the full protocol and both ablations and
// logs the work each does: rounds (one BAC each), transitions (one PQCH adaptation each),
// share requests and ledger writes; on Besu also gas and calldata. A functional comparison of
// operation counts for checking the design, not a measurement (plan ground rule 7).
func TestAblationCosts(t *testing.T) {
	variants := []struct {
		name string
		set  func(*config.Protocol)
	}{
		{"AuthPQ-REDAC", func(*config.Protocol) {}},
		{"A-NoBatch", func(c *config.Protocol) { c.BMin, c.BMax = 1, 1 }},
		{"A-NoCoalesce", func(c *config.Protocol) { c.Transitions = config.TransitionsPerRequest }},
	}
	const perBatch = 4 // requests on each of the 2 batches, on distinct positions
	for _, v := range variants {
		cfg := testCfg(4, 3, 0)
		v.set(&cfg)
		wrap, calls := counting(0)
		f := newFixtureWith(t, cfg, 2, 8, wrap)
		txs0, gas0, cd0 := f.ledgerWork()
		n := 0
		for b := range 2 {
			for i := range perBatch {
				f.submit(0, f.tids[b][2*i], "redacted")
				n++
			}
		}
		rounds, executed, adaptations := 0, 0, 0
		for executed < n {
			res, err := f.c.Round()
			if err != nil {
				t.Fatalf("%s round %d: %v", v.name, rounds, err)
			}
			rounds++
			executed += len(res.Executed)
			adaptations += res.Adaptations
		}
		f.sync()
		txs, gas, cd := f.ledgerWork()
		line := fmt.Sprintf("%-13s redactions %d | rounds (BACs) %d | transitions %d | share requests %d | ledger writes %d",
			v.name, n, rounds, adaptations, total(calls()), txs-txs0)
		if f.net != nil {
			line += fmt.Sprintf(" | gas/redaction %d | calldata/redaction %d B", (gas-gas0)/uint64(n), (cd-cd0)/uint64(n))
		}
		t.Log(line)
	}
}

// ledgerWork is the ledger writes so far (in memory) or the transactions, gas and calldata
// sent by the cluster's accounts (on Besu).
func (f *fixture) ledgerWork() (txs, gas, calldata uint64) {
	if f.net == nil {
		return f.c.L.(*memory.Ledger).Stats().Txs, 0, 0
	}
	for _, s := range f.net.Stats() {
		txs, gas, calldata = txs+s.Txs, gas+s.Gas, calldata+s.Calldata
	}
	return txs, gas, calldata
}
