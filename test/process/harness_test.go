package process

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"authpq-redac/internal/harness"
	"authpq-redac/internal/metrics"
	"authpq-redac/internal/workload"
)

// TestHarnessRun drives the separate programs with a short open-loop workload through the
// harness and checks its raw output. Functional values, not a measurement: a light load, so
// every request in the window must be finalized.
func TestHarnessRun(t *testing.T) {
	d := startDeployment(t, polFile)
	w := workload.Params{NBatches: 4, NTxPerBatch: 8, PayloadBytes: 64, NPolicies: 1, NRequesters: 2,
		Skew: 0.8, Rate: 2}
	out := t.TempDir()
	r := harness.Run{Env: d.e, KeyDir: d.keys, W: w, Seed: 1, Warmup: 3 * time.Second,
		Window: 12 * time.Second, Drain: 90 * time.Second, Out: out}
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	sum, err := r.Execute(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("summary: %+v", sum)
	if sum.Scheduled == 0 || sum.Finalized != sum.Scheduled || sum.Refused != 0 || sum.Throughput <= 0 ||
		sum.LatencyP50 <= 0 || sum.LatencyP99 < sum.LatencyP50 {
		t.Fatalf("summary %+v: every window request should be finalized at this load", sum)
	}

	f, err := os.Open(filepath.Join(out, "requests.csv"))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(f).ReadAll()
	f.Close()
	sched, _ := workload.Schedule(w, r.Seed, r.Warmup+r.Window)
	if err != nil || len(rows) != len(sched)+1 {
		t.Fatalf("requests.csv: %d rows for %d requests (%v)", len(rows)-1, len(sched), err)
	}

	b, err := os.ReadFile(filepath.Join(out, "metrics.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]struct {
		Nodes map[string]metrics.Snapshot `json:"nodes"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	nodes := 1 + len(d.e.Topo.Members) + len(d.e.Topo.Sidecars)
	if len(m["start"].Nodes) != nodes || len(m["end"].Nodes) != nodes {
		t.Fatalf("metrics from %d and %d nodes; want %d", len(m["start"].Nodes), len(m["end"].Nodes), nodes)
	}
	var adapts uint64
	for name, end := range m["end"].Nodes {
		adapts += end.Sub(m["start"].Nodes[name]).Ops[metrics.OpPartAdapt]
	}
	if adapts == 0 {
		t.Fatal("no PQCH share computed in the window")
	}
}
