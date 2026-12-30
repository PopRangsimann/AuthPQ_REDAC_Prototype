package process

import (
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

// TestHarnessBound drives the separate programs well above their capacity with the in-flight
// bound of E2/E3 (finding 42): at no time may more than k·B_max requests be sent and not yet
// finalized, sending must end with the window, and every request sent in the window must still
// be finalized in the drain.
func TestHarnessBound(t *testing.T) {
	d := startDeployment(t, polFile)
	const k = 1
	w := workload.Params{NBatches: 4, NTxPerBatch: 8, PayloadBytes: 64, NPolicies: 1, NRequesters: 2,
		Skew: 0.8, Rate: 40, OutstandingBatches: k}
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
	if sum.Scheduled == 0 || sum.Finalized != sum.Scheduled || sum.Refused != 0 {
		logUnfinished(t, out)
		t.Fatalf("summary %+v: every request sent in the window should be finalized", sum)
	}
	f, err := os.Open(filepath.Join(out, "requests.csv"))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(f).ReadAll()
	f.Close()
	if err != nil || len(rows) < 2 {
		t.Fatalf("requests.csv: %v", err)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	bound := k * d.e.Cfg.BMax
	type edge struct {
		at    int64
		delta int
	}
	var edges []edge
	sent := 0
	for _, row := range rows[1:] {
		s, fin := row[col["sent_ns"]], row[col["finalized_ns"]]
		if s == "" {
			continue // the supply ended with the window
		}
		sent++
		var at, end int64
		fmt.Sscan(s, &at)
		if time.Duration(at) >= r.Warmup+r.Window {
			t.Fatalf("request sent at %v, after the window", time.Duration(at))
		}
		edges = append(edges, edge{at, +1})
		if fin != "" {
			fmt.Sscan(fin, &end)
			edges = append(edges, edge{end, -1})
		}
	}
	slices.SortFunc(edges, func(a, b edge) int { // a release before a send at the same instant
		if a.at != b.at {
			return cmp.Compare(a.at, b.at)
		}
		return cmp.Compare(a.delta, b.delta)
	})
	inFlight, peak := 0, 0
	for _, e := range edges {
		inFlight += e.delta
		peak = max(peak, inFlight)
	}
	if peak > bound {
		t.Fatalf("%d requests in flight at once; the bound is %d", peak, bound)
	}
	if peak < bound {
		t.Fatalf("peak %d in flight below the bound %d: the run did not reach it, the test shows nothing", peak, bound)
	}
	if offered := int(w.Rate * (r.Warmup + r.Window).Seconds()); sent >= offered {
		t.Fatalf("%d sent of ≈ %d offered: the bound held nothing back", sent, offered)
	}
	t.Logf("peak in flight %d (bound %d), %d sent", peak, bound, sent)
}

// logUnfinished logs the rows of requests.csv that were not finalized, for a failed run.
func logUnfinished(t *testing.T, out string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(out, "requests.csv"))
	if err != nil {
		t.Logf("requests.csv: %v", err)
		return
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	t.Logf("requests.csv header: %s", lines[0])
	for _, l := range lines[1:] {
		if !strings.Contains(l, ",finalized,") {
			t.Logf("not finalized: %s", l)
		}
	}
}
