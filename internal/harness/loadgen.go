// Package harness drives a running deployment for one measured run (plan §4–§5): it sets up
// the ledger content and requesters, sends the seeded open-loop schedule, observes each
// request's finalization on the chain, reads every node's metrics at the window's edges, and
// writes the raw records.
package harness

import (
	"context"
	"crypto/rand"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/metrics"
	"authpq-redac/internal/node"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase1"
	"authpq-redac/internal/protocol/phase2"
	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/rpc"
	"authpq-redac/internal/transport"
	"authpq-redac/internal/workload"
)

// Policies is the policy directory of a workload with n policies: each permits "redact" to
// requesters with role=auditor, which every requester of the workload holds.
func Policies(n int) []wire.Policy {
	out := make([]wire.Policy, n)
	for i := range out {
		out[i] = wire.Policy{PID: fmt.Sprintf("P-%d", i), Version: 1, Ops: []string{opRedact},
			Require: []wire.Attr{requesterAttr}}
	}
	return out
}

const opRedact = "redact"

var requesterAttr = wire.Attr{Key: "role", Value: "auditor"}

// Run is one measured run against a running deployment.
type Run struct {
	Env    node.Env
	KeyDir string // the dealer's output (admin and issuer keys)
	W      workload.Params
	Seed   uint64
	Warmup time.Duration
	Window time.Duration
	Drain  time.Duration // bound on waiting for requests still in flight after the window
	Out    string        // directory for this run's raw files
}

// Outcome of one request.
const (
	OutcomeFinalized = "finalized"
	OutcomeRefused   = "refused" // the VPS refused it (Phase 2)
	OutcomePending   = "pending" // not finalized when the drain ended
)

// record is one request's timeline, relative to the run's start T0.
type record struct {
	a            workload.Arrival
	tid          string
	content      payload.Content
	rid          wire.Digest   // the current attempt's RID
	v            uint64        // batch version the VPS validated the current attempt against
	validatedOK  bool          // the current attempt was validated
	resubmitting bool          // a new attempt is being built
	resubmits    int           // attempts after the first (stale requests sent again)
	done         bool          // finalized
	open         bool          // sent and not yet finalized or refused (the in-flight bound)
	sentOK       bool          // the first attempt was sent
	sent         time.Duration // first attempt
	validated    time.Duration // first successful validation
	final        time.Duration
	err          string
}

// Summary is a run's headline numbers, computed from the raw records (the plots recompute
// everything from the CSV).
type Summary struct {
	Scheduled     int           `json:"scheduled"`      // requests in the measurement window
	Finalized     int           `json:"finalized"`      // of those, finalized
	Refused       int           `json:"refused"`        // of those, refused by the VPS
	Resubmitted   int           `json:"resubmitted"`    // of those, sent again after going stale
	Throughput    float64       `json:"throughput"`     // finalizations observed in the window, per second
	LatencyP50    time.Duration `json:"latency_p50_ns"` // finalization − scheduled send, window requests
	LatencyP95    time.Duration `json:"latency_p95_ns"`
	LatencyP99    time.Duration `json:"latency_p99_ns"`
	SendLagP99    time.Duration `json:"send_lag_p99_ns"` // actual − scheduled send: the load generator's own delay
	SendLagMax    time.Duration `json:"send_lag_max_ns"`
	SetupDuration time.Duration `json:"setup_ns"`
	WindowStart   time.Time     `json:"window_start"` // wall-clock edges of the measurement window
	WindowEnd     time.Time     `json:"window_end"`
}

// Execute runs the setup, the schedule and the drain, and writes requests.csv, metrics.json
// and summary.json to r.Out.
func (r Run) Execute(ctx context.Context) (Summary, error) {
	var sum Summary
	if err := os.MkdirAll(r.Out, dirPerm); err != nil {
		return sum, err
	}
	setupStart := time.Now()
	c, err := node.OpenClient(ctx, r.Env, r.KeyDir)
	if err != nil {
		return sum, err
	}
	rqs, tids, err := r.setup(c)
	if err != nil {
		return sum, fmt.Errorf("harness: setup: %w", err)
	}
	if r.Env.Cfg.PerTx() {
		if err := c.PrepareSidecars(ctx); err != nil {
			return sum, fmt.Errorf("harness: setup: sidecars: %w", err)
		}
	}
	// Member-to-member message delay, before the load starts (plan §8: δ_net).
	if err := writeJSON(filepath.Join(r.Out, "netprobe.json"), r.probe()); err != nil {
		return sum, err
	}
	// The baselines have no freshness gate: a redaction applies to the transaction's content
	// when it runs (docs/baselines.md), so no request is returned as stale or resubmitted.
	fresh := !r.Env.Cfg.Baseline()
	sum.SetupDuration = time.Since(setupStart)

	sched, err := workload.Schedule(r.W, r.Seed, r.Warmup+r.Window)
	if err != nil {
		return sum, err
	}
	recs := make([]record, len(sched))
	for i, a := range sched {
		recs[i] = record{a: a, tid: tids[a.B][a.Pos]}
	}
	var mu sync.Mutex
	byRID := map[wire.Digest]int{}   // every attempt's RID → its request
	byTID := map[string][]int{}      // requests sent on each TID
	lastFinal := map[string]uint64{} // TID → newest batch version a finalization of it produced
	t0 := time.Now()
	var attempts sync.WaitGroup
	closed := false
	// The in-flight bound (0: open loop). settle releases a request's place, with mu held.
	bound := r.W.OutstandingBatches * r.Env.Cfg.BMax
	inFlight := 0
	freed := sync.NewCond(&mu)
	settle := func(x *record) {
		if x.open {
			x.open = false
			inFlight--
			freed.Broadcast()
		}
	}

	// submit sends attempt sr of request i to the VPS. A request is stale once another
	// request's finalization changed its TID after the VPS validated it (the freshness gate
	// will return it); the requester then resubmits it (see resubmit). Called with mu held.
	var submit func(i int, sr wire.SignedRequest)
	resubmit := func(i int) { // called with mu held
		x := &recs[i]
		if x.done || x.resubmitting || x.err != "" {
			return
		}
		x.resubmitting = true
		attempts.Go(func() {
			rq := rqs[x.a.Requester]
			sr, err := phase2.BuildRequest(rq.id, rq.sk, x.tid, opRedact, x.content, c.L.Epoch().E, time.Now(), rand.Reader)
			mu.Lock()
			defer mu.Unlock()
			x.resubmitting = false
			if err != nil {
				x.err = err.Error()
				settle(x)
				return
			}
			x.resubmits++
			submit(i, sr)
		})
	}
	submit = func(i int, sr wire.SignedRequest) {
		x := &recs[i]
		rid := phase2.DeriveRID(sr)
		x.rid, x.validatedOK = rid, false
		byRID[rid] = i
		attempts.Go(func() {
			resp, err := c.Submit(i, uint64(x.a.B), sr, x.content, rqs[x.a.Requester].cred)
			mu.Lock()
			defer mu.Unlock()
			if x.rid != rid || x.done {
				return
			}
			if err != nil {
				x.err = err.Error()
				settle(x)
				return
			}
			if x.validated == 0 {
				x.validated = time.Since(t0)
			}
			x.v, x.validatedOK = resp.V.VR.V, true
			if fresh && lastFinal[x.tid] > x.v { // its TID changed while it was being validated
				resubmit(i)
			}
		})
	}
	c.L.Subscribe(func(f ledger.Finalized) {
		now := time.Since(t0)
		mu.Lock()
		defer mu.Unlock()
		if closed {
			return
		}
		for k, tu := range f.Tuples {
			tid := f.TIDs[k]
			if i, ok := byRID[tu.RID]; ok && !recs[i].done {
				recs[i].done, recs[i].final = true, now
				settle(&recs[i])
			}
			lastFinal[tid] = max(lastFinal[tid], f.VNew)
			for _, j := range byTID[tid] {
				if x := &recs[j]; fresh && !x.done && x.validatedOK && x.v < f.VNew && x.rid != tu.RID {
					resubmit(j)
				}
			}
		}
	})

	// Sign ahead: workers build every first attempt with ts = T0 + At, in schedule order, so
	// the sender only waits for the clock (open loop; plan §5).
	type built struct {
		sr      wire.SignedRequest
		content payload.Content
		err     error
	}
	ready := make([]chan built, len(sched))
	for i := range ready {
		ready[i] = make(chan built, 1)
	}
	var next atomic.Int64
	for range runtime.GOMAXPROCS(0) {
		go func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= len(sched) {
					return
				}
				a := sched[i]
				var b built
				b.content, b.err = phase2.NewContent(workload.Payload(r.W, r.Seed, workload.PayloadNew, uint64(i)), rand.Reader)
				if b.err == nil {
					rq := rqs[a.Requester]
					b.sr, b.err = phase2.BuildRequest(rq.id, rq.sk, recs[i].tid, opRedact, b.content,
						c.L.Epoch().E, t0.Add(a.At), rand.Reader)
				}
				ready[i] <- b
			}
		}()
	}

	// Metrics at the window's edges, from every node.
	edges := []time.Duration{r.Warmup, r.Warmup + r.Window}
	snaps := make(chan nodeSnaps, len(edges))
	for _, edge := range edges {
		go func() {
			time.Sleep(time.Until(t0.Add(edge)))
			snaps <- r.snapshot(edge)
		}()
	}

	supplyEnd := r.Warmup + r.Window
	if bound > 0 { // wake a sender waiting at the bound when the supply ends
		go func() {
			time.Sleep(time.Until(t0.Add(supplyEnd)))
			mu.Lock()
			freed.Broadcast()
			mu.Unlock()
		}()
	}
	for i, a := range sched {
		time.Sleep(time.Until(t0.Add(a.At)))
		b := <-ready[i]
		mu.Lock()
		if bound > 0 {
			for inFlight >= bound && time.Since(t0) < supplyEnd {
				freed.Wait()
			}
			if time.Since(t0) >= supplyEnd { // the bounded supply ends with the window
				mu.Unlock()
				break
			}
			if b.err == nil && time.Since(t0) > a.At { // held at the bound: signed again, now
				rq := rqs[a.Requester]
				b.sr, b.err = phase2.BuildRequest(rq.id, rq.sk, recs[i].tid, opRedact, b.content,
					c.L.Epoch().E, time.Now(), rand.Reader)
			}
		}
		x := &recs[i]
		x.sent, x.sentOK = time.Since(t0), true
		if b.err != nil {
			x.err = b.err.Error()
		} else {
			x.content = b.content
			byTID[x.tid] = append(byTID[x.tid], i)
			x.open = true
			inFlight++
			submit(i, b.sr)
		}
		mu.Unlock()
	}
	start, end := <-snaps, <-snaps
	if start.edge > end.edge {
		start, end = end, start
	}

	// Drain: wait until every window request is finalized or refused, or the drain bound.
	deadline := time.Now().Add(r.Drain)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		mu.Lock()
		missing := 0
		for i := range recs {
			if x := recs[i]; x.err == "" && !x.done && r.counted(&x) {
				missing++
			}
		}
		mu.Unlock()
		if missing == 0 {
			break
		}
		select {
		case <-time.After(time.Until(deadline)):
		case <-afterBlock(ctx, c):
		}
	}
	// A run whose time bound passed before the drain ended observed nothing after that moment
	// (its client is closed): it is an error, not a run in which nothing was finalized.
	if err := ctx.Err(); err != nil {
		attempts.Wait()
		return sum, fmt.Errorf("harness: the run's time bound passed before the drain ended (setup took %v): %w",
			sum.SetupDuration.Round(time.Second), err)
	}
	// Attempts still waiting on the VPS finish within its call timeout; then the records are
	// final.
	attempts.Wait()
	mu.Lock()
	closed = true // later finalizations no longer change the records
	recs = slices.Clone(recs)
	mu.Unlock()

	sum = summarize(recs, r, sum.SetupDuration)
	sum.WindowStart, sum.WindowEnd = t0.Add(r.Warmup).UTC(), t0.Add(r.Warmup+r.Window).UTC()
	if err := writeRecords(filepath.Join(r.Out, "requests.csv"), recs, r); err != nil {
		return sum, err
	}
	if err := writeJSON(filepath.Join(r.Out, "metrics.json"), map[string]nodeSnaps{"start": start, "end": end}); err != nil {
		return sum, err
	}
	if err := writeJSON(filepath.Join(r.Out, "summary.json"), sum); err != nil {
		return sum, err
	}
	return sum, errors.Join(c.Close(), start.err(), end.err())
}

// afterBlock returns a channel closed after this client's replica applies its next block.
func afterBlock(ctx context.Context, c *node.Client) <-chan struct{} {
	done := make(chan struct{})
	first := true
	go func() {
		defer close(done)
		_ = c.L.Rep.WaitUntil(ctx, func() bool { r := !first; first = false; return r })
	}()
	return done
}

func inWindow(a workload.Arrival, r Run) bool { return a.At >= r.Warmup && a.At < r.Warmup+r.Window }

// counted reports whether a request belongs to the measurement window: by its scheduled time
// in the open loop, by its send time under the in-flight bound (which holds requests back).
func (r Run) counted(x *record) bool {
	if r.W.OutstandingBatches > 0 {
		return x.sentOK && x.sent >= r.Warmup && x.sent < r.Warmup+r.Window
	}
	return inWindow(x.a, r)
}

// origin is where a request's latency starts: its scheduled time in the open loop, its send
// time under the in-flight bound.
func (r Run) origin(x *record) time.Duration {
	if r.W.OutstandingBatches > 0 {
		return x.sent
	}
	return x.a.At
}

type requester struct {
	id   string
	sk   sig.PrivateKey
	cred wire.Credential
}

// setup registers the requesters and anchors the ledger content, in parallel (not measured).
// It returns the requesters and tids[b][pos] in anchoring order.
func (r Run) setup(c *node.Client) ([]requester, [][]string, error) {
	pols := r.Env.D.Policies
	if len(pols) != r.W.NPolicies {
		return nil, nil, fmt.Errorf("harness: deployment has %d policies, workload %d", len(pols), r.W.NPolicies)
	}
	rqs := make([]requester, r.W.NRequesters)
	errs := make([]error, r.W.NRequesters+r.W.NBatches)
	var wg sync.WaitGroup
	for i := range rqs {
		wg.Go(func() {
			id := fmt.Sprintf("RQ-%d", i)
			sk, cred, err := c.AddRequester(id, []wire.Attr{requesterAttr})
			rqs[i], errs[i] = requester{id, sk, cred}, err
		})
	}
	tids := make([][]string, r.W.NBatches)
	sem := make(chan struct{}, runtime.GOMAXPROCS(0)) // committing a batch is CPU-bound
	for b := range r.W.NBatches {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			txs := make([]phase1.Committed, r.W.NTxPerBatch)
			ids := make([]string, r.W.NTxPerBatch)
			for pos := range txs {
				ids[pos] = fmt.Sprintf("w-%d-%d", b, pos)
				pol := pols[workload.PolicyOf(r.W, r.Seed, b, pos)]
				m := workload.Payload(r.W, r.Seed, workload.PayloadOriginal, uint64(b*r.W.NTxPerBatch+pos))
				tx, err := phase1.CommitTransaction(ids[pos], "DO-1", "record", pol, time.Now().UnixNano(), m, rand.Reader)
				if err != nil {
					errs[r.W.NRequesters+b] = err
					return
				}
				txs[pos] = tx
			}
			_, err := c.AddBatch(txs)
			tids[b], errs[r.W.NRequesters+b] = ids, err
		})
	}
	wg.Wait()
	return rqs, tids, errors.Join(errs...)
}

// nodeSnaps is every node's metrics at one edge of the window.
type nodeSnaps struct {
	edge   time.Duration
	Nodes  map[string]metrics.Snapshot `json:"nodes"`
	Errors map[string]string           `json:"errors,omitempty"`
}

func (n nodeSnaps) err() error {
	if len(n.Errors) == 0 {
		return nil
	}
	return fmt.Errorf("harness: metrics unavailable from %d nodes: %v", len(n.Errors), n.Errors)
}

func (r Run) snapshot(edge time.Duration) nodeSnaps {
	out := nodeSnaps{edge: edge, Nodes: map[string]metrics.Snapshot{}, Errors: map[string]string{}}
	addrs := map[string]string{"vps": r.Env.Topo.VPS.Listen}
	for k, m := range r.Env.Topo.Members {
		addrs[fmt.Sprintf("member-%d", k+1)] = m.Listen
	}
	for i, s := range r.Env.Topo.Sidecars {
		addrs[fmt.Sprintf("sidecar-%d", i+1)] = s.Listen
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for name, addr := range addrs {
		wg.Go(func() {
			cl := transport.NewClient(addr, r.Env.Topo.MaxFrame)
			defer cl.Close()
			s, err := rpc.Metrics(cl, r.Env.Topo.CallTimeout.D())
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				out.Errors[name] = err.Error()
				return
			}
			out.Nodes[name] = s
		})
	}
	wg.Wait()
	return out
}

// netProbe is every member's round trips (ns) to the other members, timed by the member.
type netProbe struct {
	RTTns  map[string][]int64 `json:"rtt_ns"`
	Errors map[string]string  `json:"errors,omitempty"`
}

// probe asks each member in turn to time round trips to the others (one at a time, so the
// probes do not load each other).
func (r Run) probe() netProbe {
	out := netProbe{RTTns: map[string][]int64{}, Errors: map[string]string{}}
	for k, m := range r.Env.Topo.Members {
		name := fmt.Sprintf("member-%d", k+1)
		cl := transport.NewClient(m.Listen, r.Env.Topo.MaxFrame)
		rtts, err := rpc.Probe(cl, r.Env.Topo.CallTimeout.D())
		cl.Close()
		if err != nil {
			out.Errors[name] = err.Error()
			continue
		}
		out.RTTns[name] = rtts
	}
	return out
}

func summarize(recs []record, r Run, setup time.Duration) Summary {
	s := Summary{SetupDuration: setup}
	var lat, lag []time.Duration
	finalizedInWindow := 0
	for _, x := range recs {
		if x.sentOK && r.W.OutstandingBatches == 0 { // the sender's lag behind the open-loop schedule
			lag = append(lag, x.sent-x.a.At)
		}
		if x.done && x.final >= r.Warmup && x.final < r.Warmup+r.Window {
			finalizedInWindow++
		}
		if !r.counted(&x) {
			continue
		}
		s.Scheduled++
		if x.resubmits > 0 {
			s.Resubmitted++
		}
		switch {
		case x.done:
			s.Finalized++
			lat = append(lat, x.final-r.origin(&x))
		case x.err != "":
			s.Refused++
		}
	}
	s.Throughput = float64(finalizedInWindow) / r.Window.Seconds()
	s.LatencyP50, s.LatencyP95, s.LatencyP99 = Percentile(lat, p50), Percentile(lat, p95), Percentile(lat, p99)
	s.SendLagP99, s.SendLagMax = Percentile(lag, p99), Percentile(lag, pMax)
	return s
}

// Percentiles reported. Source: plan §6 E1 (p50, p95, p99); pMax is the maximum.
const (
	p50  = 0.50
	p95  = 0.95
	p99  = 0.99
	pMax = 1.0
)

// Percentile is the nearest-rank percentile q ∈ (0, 1] of xs (0 when xs is empty).
func Percentile(xs []time.Duration, q float64) time.Duration {
	if len(xs) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), xs...)
	slices.Sort(s)
	k := int(q*float64(len(s))+nearestRankRoundUp) - 1
	return s[max(0, min(k, len(s)-1))]
}

// nearestRankRoundUp turns q·n into ⌈q·n⌉ for the nearest-rank method. Source: the
// nearest-rank definition of a percentile (smallest value with at least q of the data at or
// below it); adding just under one before truncating is the ceiling for non-integral q·n.
const nearestRankRoundUp = 1 - 1e-9

func writeRecords(path string, recs []record, r Run) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	_ = w.Write([]string{"i", "scheduled_ns", "sent_ns", "validated_ns", "finalized_ns", "batch", "pos",
		"requester", "in_window", "resubmits", "outcome", "error"})
	ns := func(d time.Duration) string {
		if d == 0 {
			return ""
		}
		return fmt.Sprint(int64(d))
	}
	for _, x := range recs {
		outcome := OutcomePending
		switch {
		case x.done:
			outcome = OutcomeFinalized
		case x.err != "":
			outcome = OutcomeRefused
		}
		_ = w.Write([]string{strconv.Itoa(x.a.I), ns(x.a.At), ns(x.sent), ns(x.validated), ns(x.final),
			strconv.Itoa(x.a.B), strconv.Itoa(x.a.Pos), strconv.Itoa(x.a.Requester),
			strconv.FormatBool(r.counted(&x)), strconv.Itoa(x.resubmits), outcome, x.err})
	}
	w.Flush()
	return errors.Join(w.Error(), f.Close())
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, filePerm)
}

// File modes of the raw results. Source: POSIX permissions; results are not secret.
const (
	dirPerm  = 0o755
	filePerm = 0o644
)
