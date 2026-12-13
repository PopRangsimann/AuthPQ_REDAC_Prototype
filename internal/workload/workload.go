package workload

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"time"

	"authpq-redac/internal/crypto/hash"
)

// Params describes one workload (plan §4). Every value comes from the experiment config.
type Params struct {
	NBatches     int     `json:"n_batches"`      // batches anchored before the run
	NTxPerBatch  int     `json:"n_tx_per_batch"` // transactions per batch
	PayloadBytes int     `json:"payload_bytes"`  // size of every payload m_i
	NPolicies    int     `json:"n_policies"`     // registered policies; each transaction picks one
	NRequesters  int     `json:"n_requesters"`   // registered requesters
	Skew         float64 `json:"skew"`           // Zipf skew s over batches (0 = uniform)
	Rate         float64 `json:"rate"`           // λ, requests per second (open loop)
	// OutstandingBatches k > 0 bounds the requests in flight (sent, not yet finalized or
	// refused) to k·B_max: sending pauses at the bound and the supply ends with the window.
	// 0 is the open loop. Used where a run must saturate without an ever-growing backlog
	// (E2, E3; plan §9.1, finding 42).
	OutstandingBatches int `json:"outstanding_batches,omitempty"`
}

// Validate checks the parameters are usable.
func (p Params) Validate() error {
	if p.NBatches < 1 || p.NTxPerBatch < 1 || p.PayloadBytes < 1 || p.NPolicies < 1 || p.NRequesters < 1 {
		return errors.New("workload: counts and sizes must be positive")
	}
	if p.Skew < 0 || p.Rate <= 0 || p.OutstandingBatches < 0 {
		return errors.New("workload: need skew ≥ 0, rate > 0 and outstanding_batches ≥ 0")
	}
	return nil
}

// Arrival is one request of the schedule: when it is sent (from the start of the run), what
// it targets, and who sends it.
type Arrival struct {
	I         int           // index in the schedule
	At        time.Duration // scheduled send time; latency is measured from it (open loop)
	B, Pos    int           // target batch (in anchoring order) and position
	Requester int
}

// Stream labels: each aspect of the workload has its own random stream, so changing one
// parameter (e.g. the rate) does not change the others (e.g. which transactions are targeted).
const (
	streamArrivals  = "arrivals"
	streamTargets   = "targets"
	streamRequester = "requesters"
	streamPolicies  = "policies"
	streamPayload   = "payload"
)

// stream returns the random stream for label under seed.
func stream(seed uint64, label string, extra ...uint64) *rand.Rand {
	parts := [][]byte{binary.BigEndian.AppendUint64(nil, seed), []byte(label)}
	for _, x := range extra {
		parts = append(parts, binary.BigEndian.AppendUint64(nil, x))
	}
	return rand.New(rand.NewChaCha8(hash.H(parts...)))
}

// Schedule returns the arrivals in [0, d): a Poisson process with rate p.Rate (exponential
// gaps), targets Zipf over batches with skew p.Skew and uniform over positions, requesters
// uniform. The same seed and parameters give the same schedule for every scheme.
func Schedule(p Params, seed uint64, d time.Duration) ([]Arrival, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	arr, tgt, rq := stream(seed, streamArrivals), stream(seed, streamTargets), stream(seed, streamRequester)
	z, err := NewZipf(p.NBatches, p.Skew, tgt)
	if err != nil {
		return nil, err
	}
	var out []Arrival
	at := time.Duration(0)
	for {
		at += time.Duration(arr.ExpFloat64() / p.Rate * float64(time.Second))
		if at >= d {
			return out, nil
		}
		out = append(out, Arrival{I: len(out), At: at, B: z.Next(), Pos: tgt.IntN(p.NTxPerBatch),
			Requester: rq.IntN(p.NRequesters)})
	}
}

// PolicyOf is the policy (index) of transaction pos of batch b: seeded, uniform.
func PolicyOf(p Params, seed uint64, b, pos int) int {
	return stream(seed, streamPolicies, uint64(b), uint64(pos)).IntN(p.NPolicies)
}

// Payload returns the payload bytes for (kind, index): the original content of a transaction
// (kind 0, index b·N_tx + pos) or the new content of arrival i (kind 1, index i).
func Payload(p Params, seed uint64, kind, index uint64) []byte {
	b := make([]byte, p.PayloadBytes)
	r := stream(seed, streamPayload, kind, index)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// Payload kinds.
const (
	PayloadOriginal uint64 = iota
	PayloadNew
)
