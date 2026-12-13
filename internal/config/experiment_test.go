package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testExperiment = `{
  "name": "T", "env": "pilot", "seed": 1, "repeats": 2, "warmup": "1s", "window": "5s", "drain": "10s",
  "protocol": {"n": 4, "t": 3, "p": 0.1, "delta_s": "1s", "delta_net": "100ms", "w_r": "1m",
    "delta_clk": "1s", "b_min": 1, "b_max": 64, "t_max": "2s", "w_lambda": "10s",
    "lock_timeout": "30s", "transitions": "per_batch", "scheme": "authpq",
    "sources": {"n": "s", "t": "s", "p": "s", "delta_s": "s", "delta_net": "s", "w_r": "s",
      "delta_clk": "s", "b_min": "s", "b_max": "s", "t_max": "s", "w_lambda": "s",
      "lock_timeout": "s", "transitions": "s", "scheme": "s"}},
  "workload": {"n_batches": 10, "n_tx_per_batch": 8, "payload_bytes": 64, "n_policies": 1,
    "n_requesters": 2, "skew": 0, "rate": 10},
  "schemes": ["authpq", "a-nocoalesce"],
  "points": [{"rate": 50}, {"n": 7, "t": 5, "t_max": "3s"}],
  "sources": {"name": "s", "env": "s", "seed": "s", "repeats": "s", "warmup": "s", "window": "s",
    "drain": "s", "schemes": "s", "points": "s", "n_batches": "s", "n_tx_per_batch": "s",
    "payload_bytes": "s", "n_policies": "s", "n_requesters": "s", "skew": "s", "rate": "s"}
}`

func writeExperiment(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExperimentResolve(t *testing.T) {
	x, err := LoadExperiment(writeExperiment(t, testExperiment))
	if err != nil {
		t.Fatal(err)
	}
	p, w, err := x.Resolve(0, SchemeAuthPQ)
	if err != nil || w.Rate != 50 || p.N != 4 || p.Transitions != TransitionsPerBatch {
		t.Fatalf("point 0: %+v %+v %v", p, w, err)
	}
	p, w, err = x.Resolve(1, SchemeNoCoalesce)
	if err != nil || p.N != 7 || p.T != 5 || p.TMax.D().Seconds() != 3 || w.Rate != 10 ||
		p.Transitions != TransitionsPerRequest {
		t.Fatalf("point 1: %+v %+v %v", p, w, err)
	}
}

func TestExperimentRejects(t *testing.T) {
	cases := map[string][2]string{
		"unknown override":      {`{"rate": 50}`, `{"rte": 50}`},
		"threshold below n − f": {`{"n": 7, "t": 5, "t_max": "3s"}`, `{"n": 7, "t": 4}`},
		"unimplemented scheme":  {`"a-nocoalesce"]`, `"b-foo"]`},
		"missing source":        {`"rate": "s"}`, `"rte": "s"}`},
		"unknown env":           {`"env": "pilot"`, `"env": "laptop"`},
	}
	for name, c := range cases {
		body := strings.Replace(testExperiment, c[0], c[1], 1)
		if body == testExperiment {
			t.Fatalf("%s: replacement did not apply", name)
		}
		if _, err := LoadExperiment(writeExperiment(t, body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
