package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// Duration is a time.Duration written as a Go duration string ("250ms") in JSON.
type Duration time.Duration

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Protocol holds every protocol parameter of plan §8 that the protocol code reads.
// There are no defaults: every field must be set in the configuration file, and the file
// must give a source for each value (Sources), so no value is an unexplained constant.
type Protocol struct {
	N int `json:"n"` // committee size
	T int `json:"t"` // threshold, t = n − f with n ≥ 3f + 1 (paper Section III-A)

	SpotCheckRate float64  `json:"p"`         // p: fraction of requests each member re-checks
	DeltaS        Duration `json:"delta_s"`   // Δ_S: spot-check window
	DeltaNet      Duration `json:"delta_net"` // δ_net: message-delay bound among members
	WR            Duration `json:"w_r"`       // W_R: request freshness window
	DeltaClk      Duration `json:"delta_clk"` // δ_clk: clock-skew bound

	BMin    int      `json:"b_min"`    // B_min
	BMax    int      `json:"b_max"`    // B_max
	TMax    Duration `json:"t_max"`    // T_max: maximum queueing delay before a request is overdue
	WLambda Duration `json:"w_lambda"` // W_λ: arrival-rate estimation window

	LockTimeout Duration `json:"lock_timeout"` // Phase 4 Step 4

	// Transitions is how the executor groups a round's requests into ledger transitions:
	// TransitionsPerBatch (the paper: one transition per touched batch, coalescing its
	// requests) or TransitionsPerRequest (the A-NoCoalesce ablation, plan §3). There is no
	// default, so a configuration cannot switch coalescing off by omission.
	Transitions string `json:"transitions"`

	// Scheme is the protocol the nodes run: ProtocolAuthPQ (the paper, including its
	// ablations) or one of the baselines (docs/baselines.md), set per scheme by SchemeOverrides.
	Scheme string `json:"scheme"`
	// Sources maps every field's JSON name to where its value comes from (plan §8).
	Sources map[string]string `json:"sources"`
}

// Baseline reports whether the nodes run a comparison scheme rather than the paper's protocol.
func (p Protocol) Baseline() bool { return p.Scheme != ProtocolAuthPQ }

// PerTx reports whether the scheme's chameleon hash is per transaction (B-Liu, B-Xue).
func (p Protocol) PerTx() bool { return p.Scheme == SchemeBLiu || p.Scheme == SchemeBXue }

// The values of Transitions.
const (
	TransitionsPerBatch   = "per_batch"
	TransitionsPerRequest = "per_request"
)

// ProtocolAuthPQ is Scheme for the paper's protocol and its ablations.
const ProtocolAuthPQ = SchemeAuthPQ

// byzantineFactor is the 3 in n ≥ 3f + 1.
// Source: paper Section III-A (Byzantine committee bound).
const byzantineFactor = 3

// fields lists the JSON names that must have a source.
var fields = []string{"n", "t", "p", "delta_s", "delta_net", "w_r", "delta_clk",
	"b_min", "b_max", "t_max", "w_lambda", "lock_timeout", "transitions", "scheme"}

// Validate checks the structural constraints the paper places on the parameters.
func (p Protocol) Validate() error {
	f := (p.N - 1) / byzantineFactor // largest f with n ≥ 3f + 1
	switch {
	case p.N < 1:
		return errors.New("config: n must be positive")
	case p.T < 1 || p.T > p.N:
		return errors.New("config: t must be in [1, n]")
	case p.Scheme != ProtocolAuthPQ && p.Scheme != SchemeBLi && p.Scheme != SchemeBLiu && p.Scheme != SchemeBXue:
		return fmt.Errorf("config: unknown scheme %q", p.Scheme)
	case p.Scheme == SchemeBXue && p.T != 1:
		return errors.New("config: B-Xue has one redactor holding the whole key: t must be 1 (docs/baselines.md)")
	case p.Scheme != SchemeBXue && p.T < p.N-f:
		return fmt.Errorf("config: t = %d is below n − f = %d", p.T, p.N-f)
	case p.SpotCheckRate < 0 || p.SpotCheckRate > 1:
		return errors.New("config: p must be in [0, 1]")
	case p.BMin < 1 || p.BMax < p.BMin:
		return errors.New("config: need 1 ≤ b_min ≤ b_max")
	case p.DeltaS < 0 || p.DeltaNet < 0 || p.WR <= 0 || p.DeltaClk < 0 || p.TMax <= 0 ||
		p.WLambda <= 0 || p.LockTimeout <= 0:
		return errors.New("config: durations must be non-negative (W_R, T_max, W_λ, lock timeout positive)")
	case p.Transitions != TransitionsPerBatch && p.Transitions != TransitionsPerRequest:
		return fmt.Errorf("config: transitions must be %q or %q", TransitionsPerBatch, TransitionsPerRequest)
	}
	for _, k := range fields {
		if p.Sources[k] == "" {
			return fmt.Errorf("config: no source given for %q (plan §8)", k)
		}
	}
	return nil
}

// LoadProtocol reads and validates a protocol configuration file.
func LoadProtocol(path string) (Protocol, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Protocol{}, err
	}
	var p Protocol
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Protocol{}, fmt.Errorf("config: %s: %w", path, err)
	}
	return p, p.Validate()
}
