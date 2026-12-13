package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"

	"authpq-redac/internal/workload"
)

// Experiment is one experiment's configuration (plan §6): a base protocol configuration and
// workload, the sweep points that override them, the schemes to run, and how often. Every
// value must have a source (Sources), as for Protocol.
type Experiment struct {
	Name    string   `json:"name"`    // E1, E2a, E2b, E3, or a pilot's name
	Env     string   `json:"env"`     // EnvPilot or EnvEC2 (ground rule 7: only ec2 is reported)
	Seed    uint64   `json:"seed"`    // base seed; run k of a point uses Seed + k
	Repeats int      `json:"repeats"` // R runs per (point, scheme)
	Warmup  Duration `json:"warmup"`  // discarded at the start of each run
	Window  Duration `json:"window"`  // measured after the warm-up
	Drain   Duration `json:"drain"`   // bound on waiting for requests still in flight after the window

	Protocol Protocol        `json:"protocol"`
	Workload workload.Params `json:"workload"`
	Schemes  []string        `json:"schemes"`
	// Points are the sweep: each overrides fields of Protocol or Workload by their JSON names,
	// e.g. {"rate": 500} or {"n": 7, "t": 5}.
	Points  []map[string]any  `json:"points"`
	Sources map[string]string `json:"sources"`
}

// Environments (plan ground rule 7).
const (
	EnvPilot = "pilot"
	EnvEC2   = "ec2"
)

// Scheme identifiers (plan §3).
const (
	SchemeAuthPQ     = "authpq"
	SchemeNoBatch    = "a-nobatch"
	SchemeNoCoalesce = "a-nocoalesce"
	SchemeBLi        = "b-li"
	SchemeBLiu       = "b-liu"
	SchemeBXue       = "b-xue"
)

// SchemeOverrides define the ablations as settings of the full protocol (plan §3): A-NoBatch
// authorizes one request per round, A-NoCoalesce runs one transition per request.
// The baselines (docs/baselines.md) set the protocol the nodes run; B-Xue's single redactor
// holds the whole key (t = 1). Their nodes do not read the AuthPQ-REDAC batching fields.
var SchemeOverrides = map[string]map[string]any{
	SchemeAuthPQ:     {},
	SchemeNoBatch:    {"b_min": 1, "b_max": 1},
	SchemeNoCoalesce: {"transitions": TransitionsPerRequest},
	SchemeBLi:        {"scheme": SchemeBLi},
	SchemeBLiu:       {"scheme": SchemeBLiu},
	SchemeBXue:       {"scheme": SchemeBXue, "t": 1},
}

// Implemented reports whether scheme can be run.
func Implemented(scheme string) bool { _, ok := SchemeOverrides[scheme]; return ok }

var experimentFields = []string{"name", "env", "seed", "repeats", "warmup", "window", "drain",
	"schemes", "points", "n_batches", "n_tx_per_batch", "payload_bytes", "n_policies",
	"n_requesters", "skew", "rate"}

// LoadExperiment reads and checks an experiment file, including every point and scheme.
func LoadExperiment(path string) (Experiment, error) {
	var x Experiment
	raw, err := os.ReadFile(path)
	if err != nil {
		return x, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&x); err != nil {
		return x, fmt.Errorf("config: %s: %w", path, err)
	}
	return x, x.Validate()
}

// Validate checks the experiment and resolves every (point, scheme).
func (x Experiment) Validate() error {
	for _, k := range experimentFields {
		if x.Sources[k] == "" {
			return fmt.Errorf("config: experiment: no source given for %q", k)
		}
	}
	if x.Workload.OutstandingBatches > 0 && x.Sources["outstanding_batches"] == "" {
		return errors.New(`config: experiment: no source given for "outstanding_batches"`)
	}
	switch {
	case x.Env != EnvPilot && x.Env != EnvEC2:
		return fmt.Errorf("config: env must be %q or %q", EnvPilot, EnvEC2)
	case x.Repeats < 1 || x.Window <= 0 || x.Warmup < 0 || x.Drain <= 0:
		return errors.New("config: need repeats ≥ 1, window > 0, warmup ≥ 0, drain > 0")
	case len(x.Points) == 0 || len(x.Schemes) == 0:
		return errors.New("config: no points or no schemes")
	}
	for _, s := range x.Schemes {
		if !Implemented(s) {
			return fmt.Errorf("config: scheme %q is not implemented", s)
		}
	}
	for i := range x.Points {
		for _, s := range x.Schemes {
			if _, _, err := x.Resolve(i, s); err != nil {
				return fmt.Errorf("config: point %d, scheme %s: %w", i, s, err)
			}
		}
	}
	return nil
}

// Resolve returns the protocol configuration and workload of point i for scheme s: the base
// values, then the point's overrides, then the scheme's. A key that names no field is an error.
func (x Experiment) Resolve(i int, s string) (Protocol, workload.Params, error) {
	so, ok := SchemeOverrides[s]
	if !ok {
		return Protocol{}, workload.Params{}, fmt.Errorf("unknown scheme %q", s)
	}
	pm, err := toMap(x.Protocol)
	if err != nil {
		return Protocol{}, workload.Params{}, err
	}
	wm, err := toMap(x.Workload)
	if err != nil {
		return Protocol{}, workload.Params{}, err
	}
	srcs, _ := pm["sources"].(map[string]any)
	for j, ov := range []map[string]any{x.Points[i], so} {
		by := fmt.Sprintf("sweep point %d", i)
		if j == 1 {
			by = "scheme " + s
		}
		for _, k := range slices.Sorted(maps.Keys(ov)) {
			switch {
			case k == "sources":
				return Protocol{}, workload.Params{}, errors.New(`"sources" cannot be overridden`)
			case has(pm, k):
				pm[k] = ov[k]
				if srcs != nil { // the resolved file says which value was overridden, and by what
					srcs[k] = fmt.Sprintf("%v [set to %v by %s]", srcs[k], ov[k], by)
				}
			case has(wm, k):
				wm[k] = ov[k]
			default:
				return Protocol{}, workload.Params{}, fmt.Errorf("override %q names no protocol or workload field", k)
			}
		}
	}
	var p Protocol
	var w workload.Params
	if err := fromMap(pm, &p); err != nil {
		return p, w, err
	}
	if err := fromMap(wm, &w); err != nil {
		return p, w, err
	}
	if err := p.Validate(); err != nil {
		return p, w, err
	}
	return p, w, w.Validate()
}

func has(m map[string]any, k string) bool { _, ok := m[k]; return ok }

func toMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

func fromMap(m map[string]any, v any) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}
