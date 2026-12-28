package process

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"authpq-redac/internal/config"
	"authpq-redac/internal/orchestrate"
	"authpq-redac/internal/workload"
)

// TestSweep runs a two-run sweep with the runner's code: each run on a fresh chain, with its
// own dealer and processes. Functional values, not a measurement. It then runs the sweep
// again and checks that the completed runs are kept, not repeated.
func TestSweep(t *testing.T) {
	if os.Getenv(besuEnv) == "" {
		t.Skipf("%s not set: start the Besu network (sh deploy/besu/up.sh)", besuEnv)
	}
	p, err := config.LoadProtocol(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	src := map[string]string{}
	for _, k := range []string{"name", "env", "seed", "repeats", "warmup", "window", "drain", "schemes",
		"points", "n_batches", "n_tx_per_batch", "payload_bytes", "n_policies", "n_requesters", "skew", "rate"} {
		src[k] = "functional test value, not a measurement"
	}
	x := config.Experiment{Name: "sweep-test", Env: config.EnvPilot, Seed: 1, Repeats: 1,
		Warmup: config.Duration(2 * time.Second), Window: config.Duration(6 * time.Second),
		Drain: config.Duration(90 * time.Second), Protocol: p,
		Workload: workload.Params{NBatches: 4, NTxPerBatch: 8, PayloadBytes: 64, NPolicies: 2, NRequesters: 2, Skew: 0.8, Rate: 1},
		Schemes:  []string{config.SchemeAuthPQ, config.SchemeNoCoalesce},
		Points:   []map[string]any{{"rate": 1}}, Sources: src}
	dir := t.TempDir()
	xf := filepath.Join(dir, "experiment.json")
	b, _ := json.Marshal(x)
	if err := os.WriteFile(xf, b, 0o644); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s := orchestrate.Sweep{Root: root, Experiment: xf, Params: paramsFile, Topology: topoFile,
		Network: root + "/deploy/besu/qbft-config.json", Results: filepath.Join(dir, "results"), Reset: resetCmd(), Log: &log}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	err = s.Run(ctx)
	t.Log(log.String())
	if err != nil {
		t.Fatal(err)
	}
	ed := filepath.Join(dir, "results", config.EnvPilot, "raw", x.Name)
	for _, task := range orchestrate.Plan(x) {
		rd := filepath.Join(ed, task.Dir())
		for _, f := range []string{"run.json", "requests.csv", "metrics.json", "summary.json", "rounds.jsonl",
			"config/protocol.json", "config/topology.json", "config/policies.json", "config/workload.json",
			"config/deployment.json", "logs/vps.log", "logs/member-1.log", "logs/sidecar-1.log"} {
			// A node's log may be empty (it prints only errors and round reports).
			if st, err := os.Stat(filepath.Join(rd, f)); err != nil || (st.Size() == 0 && !strings.HasPrefix(f, "logs/")) {
				t.Errorf("%s/%s missing or empty (%v)", task.Dir(), f, err)
			}
		}
		var rec orchestrate.RunRecord
		b, _ := os.ReadFile(filepath.Join(rd, "run.json"))
		if json.Unmarshal(b, &rec) != nil || rec.Summary == nil || rec.Summary.Finalized != rec.Summary.Scheduled ||
			rec.Summary.Scheduled == 0 || rec.Chain == nil || rec.Chain.Blocks == 0 {
			t.Errorf("%s: %s", task.Dir(), b)
		}
		rounds, _ := os.ReadFile(filepath.Join(rd, "rounds.jsonl"))
		if !strings.Contains(string(rounds), `"member":"member-`) {
			t.Errorf("%s: no round reports", task.Dir())
		}
		cfg, _ := os.ReadFile(filepath.Join(rd, "config", "protocol.json"))
		if task.Scheme == config.SchemeNoCoalesce && !strings.Contains(string(cfg), "by scheme a-nocoalesce") {
			t.Errorf("%s: the scheme's override is not recorded in the resolved configuration", task.Dir())
		}
		if _, err := os.Stat(filepath.Join(rd, "keys")); err == nil {
			t.Errorf("%s: key files must not be kept with the results", task.Dir())
		}
	}
	if m, _ := filepath.Glob(filepath.Join(ed, "env-*.json")); len(m) != 1 {
		t.Errorf("%d environment logs", len(m))
	}

	log.Reset()
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(log.String(), "done earlier, kept"); n != len(orchestrate.Plan(x)) {
		t.Fatalf("resume kept %d of %d runs:\n%s", n, len(orchestrate.Plan(x)), log.String())
	}
}

// TestSweepBaselines runs each baseline (docs/baselines.md) once through the runner's code, as
// separate programs on a fresh chain: every request is finalized, and each entry node's
// request reports are collected without errors. Functional values, not a measurement.
func TestSweepBaselines(t *testing.T) {
	if os.Getenv(besuEnv) == "" {
		t.Skipf("%s not set: start the Besu network (sh deploy/besu/up.sh)", besuEnv)
	}
	p, err := config.LoadProtocol(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	src := map[string]string{}
	for _, k := range []string{"name", "env", "seed", "repeats", "warmup", "window", "drain", "schemes",
		"points", "n_batches", "n_tx_per_batch", "payload_bytes", "n_policies", "n_requesters", "skew", "rate"} {
		src[k] = "functional test value, not a measurement"
	}
	// A 10 s warmup: on a chain just started, a validator can be several seconds behind (QBFT
	// round changes in the first blocks), and a node following it refuses a request or an
	// approval for a transaction it has not seen yet ("unknown entry"); with 2 s this reached
	// into the window in one run of four. The pilots use 20 s (plan §9.1, finding 40).
	x := config.Experiment{Name: "sweep-baselines", Env: config.EnvPilot, Seed: 1, Repeats: 1,
		Warmup: config.Duration(10 * time.Second), Window: config.Duration(6 * time.Second),
		Drain: config.Duration(90 * time.Second), Protocol: p,
		Workload: workload.Params{NBatches: 4, NTxPerBatch: 8, PayloadBytes: 64, NPolicies: 2, NRequesters: 2, Skew: 0.8, Rate: 1},
		Schemes:  []string{config.SchemeBLi, config.SchemeBLiu, config.SchemeBXue},
		Points:   []map[string]any{{"rate": 1}}, Sources: src}
	dir := t.TempDir()
	xf := filepath.Join(dir, "experiment.json")
	b, _ := json.Marshal(x)
	if err := os.WriteFile(xf, b, 0o644); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s := orchestrate.Sweep{Root: root, Experiment: xf, Params: paramsFile, Topology: topoFile,
		Network: root + "/deploy/besu/qbft-config.json", Results: filepath.Join(dir, "results"), Reset: resetCmd(), Log: &log}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	err = s.Run(ctx)
	t.Log(log.String())
	if err != nil {
		t.Fatal(err)
	}
	ed := filepath.Join(dir, "results", config.EnvPilot, "raw", x.Name)
	for _, task := range orchestrate.Plan(x) {
		rd := filepath.Join(ed, task.Dir())
		var rec orchestrate.RunRecord
		b, _ := os.ReadFile(filepath.Join(rd, "run.json"))
		if json.Unmarshal(b, &rec) != nil || rec.Summary == nil || rec.Summary.Finalized != rec.Summary.Scheduled ||
			rec.Summary.Scheduled == 0 {
			t.Errorf("%s: %s", task.Dir(), b)
			continue
		}
		lines, err := os.ReadFile(filepath.Join(rd, "baseline.jsonl"))
		if err != nil {
			t.Errorf("%s: %v", task.Dir(), err)
			continue
		}
		n := 0
		for _, l := range strings.Split(strings.TrimSpace(string(lines)), "\n") {
			var r struct {
				Report struct {
					Scheme string    `json:"scheme"`
					Start  time.Time `json:"start"`
					Err    string    `json:"error"`
				} `json:"report"`
			}
			if json.Unmarshal([]byte(l), &r) != nil || r.Report.Scheme != task.Scheme {
				t.Errorf("%s: report %s", task.Dir(), l)
			}
			// Requests in the warmup may meet a validator still behind after the chain's first
			// round changes (finding 36); those in the window must all succeed.
			if r.Report.Err != "" && !r.Report.Start.Before(rec.Summary.WindowStart) {
				t.Errorf("%s: report in the window %s", task.Dir(), l)
			}
			n++
		}
		if n < rec.Summary.Finalized {
			t.Errorf("%s: %d reports for %d finalized requests", task.Dir(), n, rec.Summary.Finalized)
		}
		t.Logf("%s: %d of %d finalized, %d reports", task.Dir(), rec.Summary.Finalized, rec.Summary.Scheduled, n)
	}
}

// resetCmd starts a fresh chain: deploy/besu/up.sh locally, or the shell command in
// AUTHPQ_RESET (infra/remote/gate.sh sets the EC2 chain's reset script).
func resetCmd() []string {
	if c := os.Getenv("AUTHPQ_RESET"); c != "" {
		return []string{"sh", "-c", c}
	}
	return []string{"sh", "deploy/besu/up.sh"}
}
