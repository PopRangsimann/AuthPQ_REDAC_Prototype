package orchestrate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"authpq-redac/internal/config"
	"authpq-redac/internal/deploy"
)

func testExperiment(seed uint64) config.Experiment {
	return config.Experiment{Seed: seed, Repeats: 3, Points: make([]map[string]any, 4),
		Schemes: []string{config.SchemeAuthPQ, config.SchemeNoBatch, config.SchemeNoCoalesce}}
}

func TestPlan(t *testing.T) {
	x := testExperiment(7)
	a, b := Plan(x), Plan(x)
	if !slices.Equal(a, b) {
		t.Fatal("the run order is not reproducible from the seed")
	}
	if len(a) != len(x.Points)*len(x.Schemes)*x.Repeats {
		t.Fatalf("%d runs", len(a))
	}
	seen := map[[3]any]bool{}
	sorted := true
	for i, r := range a {
		key := [3]any{r.Point, r.Scheme, r.Repeat}
		if seen[key] || r.Order != i {
			t.Fatalf("run %+v duplicated or misnumbered", r)
		}
		seen[key] = true
		if r.Seed != x.Seed+uint64(r.Repeat) {
			t.Fatalf("run %+v: seed must be Seed + repeat, the same for every scheme", r)
		}
		if i > 0 && (a[i-1].Point > r.Point || (a[i-1].Point == r.Point && a[i-1].Repeat > r.Repeat)) {
			sorted = false
		}
	}
	if sorted {
		t.Fatal("the run order is not randomized")
	}
	if slices.Equal(a, Plan(testExperiment(8))) {
		t.Fatal("the run order does not depend on the seed")
	}
}

func TestWithMembers(t *testing.T) {
	topo, err := deploy.LoadTopology("../../config/topology/local.json")
	if err != nil {
		t.Fatal(err)
	}
	small, err := topo.WithMembers(3)
	if err != nil || len(small.Members) != 3 || small.Members[2] != topo.Members[2] {
		t.Fatalf("truncate: %v %v", small.Members, err)
	}
	big, err := topo.WithMembers(32)
	if err != nil || len(big.Members) != 32 {
		t.Fatalf("extend: %d %v", len(big.Members), err)
	}
	addrs := map[string]bool{big.VPS.Listen: true}
	for _, e := range append(big.Members, big.Sidecars...) {
		if addrs[e.Listen] {
			t.Fatalf("address %s used twice", e.Listen)
		}
		addrs[e.Listen] = true
	}
	for k := range big.Members { // member k follows validator ((k − 1) mod v) + 1, as listed
		if big.Members[k].RPC != topo.Sidecars[k%len(topo.Sidecars)].RPC {
			t.Fatalf("member %d follows %s", k+1, big.Members[k].RPC)
		}
	}
	if big.Sources["members"] == topo.Sources["members"] || len(topo.Members) != 4 {
		t.Fatal("the extension must be recorded in the source and must not change the original")
	}
	clash := topo
	clash.Members = slices.Clone(topo.Members[:1])
	clash.Sidecars = []deploy.Endpoint{{Listen: "127.0.0.1:7102", RPC: topo.Sidecars[0].RPC}}
	if _, err := clash.WithMembers(2); err == nil {
		t.Fatal("an extension onto another node's address was accepted")
	}
}

func TestCompleted(t *testing.T) {
	root := t.TempDir()
	rd := filepath.Join(root, "p00", "authpq", "r00")
	if done, err := completed(rd); done || err != nil {
		t.Fatalf("missing directory: %v %v", done, err)
	}
	write := func(rec RunRecord) {
		if err := os.MkdirAll(rd, dirPerm); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(rec)
		if err := os.WriteFile(filepath.Join(rd, "run.json"), b, filePerm); err != nil {
			t.Fatal(err)
		}
	}
	write(RunRecord{})
	if done, err := completed(rd); !done || err != nil {
		t.Fatalf("successful run not kept: %v %v", done, err)
	}
	write(RunRecord{Err: "boom"})
	if done, err := completed(rd); done || err != nil {
		t.Fatalf("failed run: %v %v", done, err)
	}
	if _, err := os.Stat(rd + ".failed-1"); err != nil {
		t.Fatal("a failed run's files must be kept under a new name")
	}
	if err := os.MkdirAll(rd, dirPerm); err != nil { // interrupted: no run.json
		t.Fatal(err)
	}
	if done, err := completed(rd); done || err != nil {
		t.Fatalf("interrupted run: %v %v", done, err)
	}
	if _, err := os.Stat(rd + ".failed-2"); err != nil {
		t.Fatal("an interrupted run's files must be kept under a new name")
	}
}
