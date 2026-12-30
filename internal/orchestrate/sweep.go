package orchestrate

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"authpq-redac/internal/baseline"
	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/hash"
	"authpq-redac/internal/deploy"
	"authpq-redac/internal/harness"
	"authpq-redac/internal/node"
	"authpq-redac/internal/protocol/wire"
)

// Sweep runs every (point, scheme, repeat) of an experiment (plan §5).
type Sweep struct {
	Root       string   // module root: builds and the reset command run here
	Experiment string   // experiment file
	Params     string   // PQCH parameters
	Topology   string   // topology; resized to each point's committee size
	Network    string   // the Besu network file (deploy/besu/qbft-config.json): block period
	Results    string   // results root; runs go to <Results>/<env>/raw/<name>/
	Reset      []string // command that starts a fresh chain (empty genesis), run before every run
	ChainLogs  []string // optional command printing the validators' logs; saved as logs/chain.log
	Log        io.Writer
	// Remote, if set, runs the nodes of other hosts there (decision D3); nil runs every node
	// on this host.
	Remote *Remote
	// HostsReady, if set, is a command that exits 0 once every host can take a run (on EC2:
	// reachable, set up, and holding the current network files). After a failed run the sweep
	// waits for it, up to HostWait: a lost host then fails the run it was in, not every run
	// left (finding 52).
	HostsReady []string
	HostWait   time.Duration

	startup, stopWait time.Duration   // from the topology
	hostPoll          time.Duration   // between HostsReady checks
	staged            map[string]bool // remote hosts that hold this sweep's programs
	readyBlocks       int
	period            time.Duration // from the network file
}

// Task is one run: point i, a scheme, repeat k. Order is its position in the run order.
type Task struct {
	Order  int    `json:"order"`
	Point  int    `json:"point"`
	Scheme string `json:"scheme"`
	Repeat int    `json:"repeat"`
	Seed   uint64 `json:"seed"`
}

// Dir is the task's directory under the experiment's directory.
func (t Task) Dir() string {
	return filepath.Join(fmt.Sprintf("p%02d", t.Point), t.Scheme, fmt.Sprintf("r%02d", t.Repeat))
}

// Plan lists every run in a randomized order, so that no scheme or point always runs first
// or last on a machine whose state drifts (plan §5). The order is drawn from the experiment
// seed, so it is recorded and reproducible. Run k of every scheme at a point uses the same
// seed (Seed + k), so the schemes see the same arrivals and targets (common random numbers).
func Plan(x config.Experiment) []Task {
	var ts []Task
	for i := range x.Points {
		for _, s := range x.Schemes {
			for k := range x.Repeats {
				ts = append(ts, Task{Point: i, Scheme: s, Repeat: k, Seed: x.Seed + uint64(k)})
			}
		}
	}
	r := rand.New(rand.NewChaCha8(hash.H(binary.BigEndian.AppendUint64(nil, x.Seed), []byte(orderLabel))))
	r.Shuffle(len(ts), func(a, b int) { ts[a], ts[b] = ts[b], ts[a] })
	for i := range ts {
		ts[i].Order = i
	}
	return ts
}

const orderLabel = "run-order"

// RunRecord is run.json: what ran and how it ended.
type RunRecord struct {
	Task     Task             `json:"task"`
	Override map[string]any   `json:"point"`
	Started  time.Time        `json:"started"`
	Ended    time.Time        `json:"ended"`
	Summary  *harness.Summary `json:"summary,omitempty"`
	Chain    *ChainHealth     `json:"chain,omitempty"` // blocks during the measurement window
	// Elapsed time of the run on the monotonic clock and on the wall clock. The monotonic clock
	// stops while the host sleeps, the wall clock does not: a difference means the host slept
	// (or its clock was stepped), and the run is failed and repeated.
	Monotonic time.Duration `json:"monotonic_ns"`
	Wall      time.Duration `json:"wall_ns"`
	Err       string        `json:"error,omitempty"`
}

// Run executes the sweep. Runs already completed (run.json without error) are kept and
// skipped, so an interrupted sweep resumes; a failed run's directory is kept under a new
// name and the run is repeated. It returns an error naming every run that failed.
func (s Sweep) Run(ctx context.Context) error {
	x, err := config.LoadExperiment(s.Experiment)
	if err != nil {
		return err
	}
	topo, err := deploy.LoadTopology(s.Topology)
	if err != nil {
		return err
	}
	if len(s.Reset) == 0 {
		return errors.New("orchestrate: no chain reset command")
	}
	s.startup, s.stopWait, s.readyBlocks = topo.StartTimeout.D(), topo.StopTimeout.D(), topo.ReadyBlocks
	if s.hostPoll == 0 {
		s.hostPoll = hostPollPeriod
	}
	if s.period, err = BlockPeriod(s.Network); err != nil {
		return err
	}
	if s.Remote != nil { // remote hosts receive files at the paths given here
		if err := absPaths(&s.Results, &s.Params, &s.Root); err != nil {
			return err
		}
	}
	dir := filepath.Join(s.Results, x.Env, "raw", x.Name)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	bin, err := os.MkdirTemp("", "authpq-bin-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(bin)
	if err := Build(s.Root, bin); err != nil {
		return err
	}
	if s.Remote != nil {
		// The programs are copied to a host before its first run (stageCluster): hosts that no
		// run of this sweep uses need not be running.
		s.staged = map[string]bool{}
		defer func() {
			var hosts []string
			for h := range s.staged {
				hosts = append(hosts, h)
			}
			_ = s.Remote.removeAll(hosts, bin)
		}()
	}
	tasks := Plan(x)
	if err := writeJSON(filepath.Join(dir, "plan.json"), tasks); err != nil {
		return err
	}
	if err := copyFile(s.Experiment, filepath.Join(dir, "experiment.json")); err != nil {
		return err
	}
	rpcs := validatorRPCs(topo)
	if err := s.reset(ctx, rpcs); err != nil {
		return err
	}
	envFile := filepath.Join(dir, fmt.Sprintf("env-%s.json", time.Now().UTC().Format(stampFormat)))
	if err := writeJSON(envFile, CollectEnv(ctx, s.Root, []string{s.Experiment, s.Params, s.Topology, s.Network}, rpcs)); err != nil {
		return err
	}

	var failed []string
	for _, t := range tasks {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rd := filepath.Join(dir, t.Dir())
		if done, err := completed(rd); err != nil {
			return err
		} else if done {
			s.logf("[%d/%d] %s: done earlier, kept", t.Order+1, len(tasks), t.Dir())
			continue
		}
		s.logf("[%d/%d] %s (seed %d)", t.Order+1, len(tasks), t.Dir(), t.Seed)
		rec := s.runOne(ctx, x, topo, bin, rd, t)
		if err := writeJSON(filepath.Join(rd, "run.json"), rec); err != nil {
			return err
		}
		if rec.Err != "" {
			s.logf("  FAILED: %s", firstLineOf(rec.Err))
			failed = append(failed, t.Dir())
			if err := s.afterFailure(ctx); err != nil {
				return fmt.Errorf("orchestrate: %w; %d runs failed: %s", err, len(failed), strings.Join(failed, ", "))
			}
			continue
		}
		sum := rec.Summary
		s.logf("  %d/%d finalized, %.3g/s, p50 %v, p95 %v; chain: %d blocks, %d late (max interval %v)",
			sum.Finalized, sum.Scheduled, sum.Throughput, sum.LatencyP50.Round(time.Millisecond),
			sum.LatencyP95.Round(time.Millisecond), rec.Chain.Blocks, rec.Chain.Late, rec.Chain.MaxInterval)
	}
	if len(failed) > 0 {
		return fmt.Errorf("orchestrate: %d of %d runs failed: %s", len(failed), len(tasks), strings.Join(failed, ", "))
	}
	return nil
}

// afterFailure prepares the run after a failed one. A failed run is how a lost host shows (a
// reclaimed spot host, replaced at the same address without this sweep's programs): the sweep
// waits until the hosts are ready, then copies the programs to every host again before the
// next run (stageCluster), since it cannot tell a replaced host from the one it staged.
func (s Sweep) afterFailure(ctx context.Context) error {
	if len(s.HostsReady) > 0 {
		if err := s.waitHostsReady(ctx); err != nil {
			return err
		}
	}
	clear(s.staged)
	return nil
}

// waitHostsReady runs the HostsReady command until it succeeds or HostWait has passed.
func (s Sweep) waitHostsReady(ctx context.Context) error {
	deadline := time.Now().Add(s.HostWait)
	for waited := false; ; waited = true {
		cmd := exec.CommandContext(ctx, s.HostsReady[0], s.HostsReady[1:]...)
		cmd.Dir = s.Root
		out, err := cmd.CombinedOutput()
		if err == nil {
			if waited {
				s.logf("  hosts ready")
			}
			return nil
		}
		if !waited {
			s.logf("  waiting for the hosts: %s", firstLineOf(strings.TrimSpace(string(out))))
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("hosts not ready after %v: %w\n%s", s.HostWait, err, out)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.hostPoll):
		}
	}
}

// hostPollPeriod is the time between HostsReady checks. Source: a replaced host takes
// ≈ 10-20 min (infra/remote/sweep.sh, HOST_WAIT); each check is one SSH command per host.
const hostPollPeriod = 15 * time.Second

// maxClockGap is the largest difference between the wall-clock and monotonic elapsed times of
// a valid run. Source: clock discipline slews at most 500 ppm (ntpd's limit; macOS timed and
// chrony in its default EC2 configuration slew no faster), under 1 s for any run shorter than
// 33 minutes; a host sleep lasts far longer (the shortest on the M2 pilot host, from the pmset
// log, was 222 s).
const maxClockGap = time.Second

// stampFormat names the environment log of each invocation (a resumed sweep has several).
const stampFormat = "20060102T150405Z"

// completed reports whether rd holds a successful run. A failed run's directory is renamed
// so that its files are kept and the run starts from an empty directory.
func completed(rd string) (bool, error) {
	b, err := os.ReadFile(filepath.Join(rd, "run.json"))
	switch {
	case errors.Is(err, os.ErrNotExist):
		if _, err := os.Stat(rd); errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		// A directory without run.json: the sweep stopped during this run.
	case err != nil:
		return false, err
	default:
		var rec RunRecord
		if err := json.Unmarshal(b, &rec); err != nil {
			return false, err
		}
		if rec.Err == "" {
			return true, nil
		}
	}
	for i := 1; ; i++ {
		old := fmt.Sprintf("%s.failed-%d", rd, i)
		if _, err := os.Stat(old); errors.Is(err, os.ErrNotExist) {
			return false, os.Rename(rd, old)
		}
	}
}

func (s Sweep) runOne(ctx context.Context, x config.Experiment, topo deploy.Topology, bin, rd string, t Task) RunRecord {
	start := time.Now()
	rec := RunRecord{Task: t, Override: x.Points[t.Point], Started: start.UTC()}
	sum, err := s.execute(ctx, x, topo, bin, rd, t)
	end := time.Now()
	rec.Ended, rec.Monotonic, rec.Wall = end.UTC(), end.Sub(start), end.Round(0).Sub(start.Round(0))
	if err == nil {
		rec.Summary = &sum
		var h ChainHealth
		if h, err = MeasureChain(ctx, validatorRPCs(topo)[0], s.period, sum.WindowStart, sum.WindowEnd); err == nil {
			rec.Chain = &h
		}
	}
	if d := rec.Wall - rec.Monotonic; err == nil && (d > maxClockGap || d < -maxClockGap) {
		err = fmt.Errorf("orchestrate: wall clock advanced %v and monotonic clock %v: the host slept or its clock was stepped; the run is repeated",
			rec.Wall, rec.Monotonic)
	}
	if err != nil {
		rec.Err = err.Error()
	}
	return rec
}

func (s Sweep) execute(ctx context.Context, x config.Experiment, topo deploy.Topology, bin, rd string, t Task) (harness.Summary, error) {
	var sum harness.Summary
	cfg, w, err := x.Resolve(t.Point, t.Scheme)
	if err != nil {
		return sum, err
	}
	tp, err := topo.WithMembers(cfg.N)
	if err != nil {
		return sum, err
	}
	cfgDir := filepath.Join(rd, "config")
	if err := os.MkdirAll(cfgDir, dirPerm); err != nil {
		return sum, err
	}
	cfgPath, topoPath, polPath := filepath.Join(cfgDir, "protocol.json"), filepath.Join(cfgDir, "topology.json"),
		filepath.Join(cfgDir, "policies.json")
	pf := policyFile{Policies: harness.Policies(w.NPolicies), Sources: map[string]string{
		"policies": fmt.Sprintf("harness.Policies(%d): n_policies of the workload, each permitting redact to role=auditor", w.NPolicies)}}
	for _, err := range []error{writeJSON(cfgPath, cfg), tp.Save(topoPath), writeJSON(polPath, pf),
		writeJSON(filepath.Join(cfgDir, "workload.json"), w)} {
		if err != nil {
			return sum, err
		}
	}

	// Secrets and payload stores stay outside the results directory and are deleted after
	// the run; only the public deployment.json is kept.
	tmp, err := os.MkdirTemp("", "authpq-run-")
	if err != nil {
		return sum, err
	}
	defer os.RemoveAll(tmp)
	if s.Remote != nil { // the run's keys and payload stores on the other hosts too
		defer func() { _ = s.Remote.removeAll(s.Remote.Hosts(tp), tmp) }()
	}
	keys, data := filepath.Join(tmp, "keys"), filepath.Join(tmp, "data")
	if err := os.MkdirAll(data, dirPerm); err != nil {
		return sum, err
	}

	if err := s.reset(ctx, validatorRPCs(tp)); err != nil {
		return sum, err
	}
	c, err := StartCluster(ClusterSpec{Bin: bin, Config: cfgPath, Params: s.Params, Topology: topoPath,
		Policies: polPath, Keys: keys, Data: data, Startup: s.startup, Remote: s.Remote, Staged: s.staged}, s.stopWait)
	if err != nil { // keep every log, so a failed setup (a stalled write, a program that exited) can be diagnosed
		var logErr error
		if c != nil {
			logErr = SaveOutputs(filepath.Join(rd, "logs"), c.All()...)
		}
		return sum, errors.Join(err, logErr, s.saveChainLogs(ctx, rd))
	}
	if err := copyFile(filepath.Join(keys, node.DeploymentFile), filepath.Join(cfgDir, node.DeploymentFile)); err != nil {
		_ = c.Stop(s.stopWait)
		return sum, err
	}
	r := harness.Run{Env: c.Env, KeyDir: keys, W: w, Seed: t.Seed, Warmup: x.Warmup.D(), Window: x.Window.D(),
		Drain: x.Drain.D(), Out: rd}
	rctx, cancel := context.WithTimeout(ctx, s.startup+r.Warmup+r.Window+r.Drain)
	sum, runErr := r.Execute(rctx)
	cancel()
	hostErr := writeHost(filepath.Join(rd, "host.json"), SampleHost()) // before the programs stop
	stopErr := c.Stop(s.stopWait)
	logErr := errors.Join(SaveOutputs(filepath.Join(rd, "logs"), c.All()...), s.saveChainLogs(ctx, rd))
	roundErr := writeRounds(filepath.Join(rd, "rounds.jsonl"), filepath.Join(rd, "baseline.jsonl"), c.Members)
	return sum, errors.Join(runErr, stopErr, logErr, roundErr, hostErr)
}

// saveChainLogs runs the chain-logs command, if any, and saves its output with the run, before
// the next reset discards the validators' logs.
func (s Sweep) saveChainLogs(ctx context.Context, rd string) error {
	if len(s.ChainLogs) == 0 {
		return nil
	}
	cmd := exec.CommandContext(ctx, s.ChainLogs[0], s.ChainLogs[1:]...)
	cmd.Dir = s.Root
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("orchestrate: chain logs: %w", err)
	}
	dir := filepath.Join(rd, "logs") // may not exist yet when the run failed during setup
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "chain.log"), out, filePerm)
}

// policyFile is the dealer's policy directory format (cmd/dealer).
type policyFile struct {
	Policies []wire.Policy     `json:"policies"`
	Sources  map[string]string `json:"_sources"`
}

// writeRounds collects the coordinators' round reports (one JSON line each on a member's
// output) into one file, and baseline entry nodes' request reports into another, each tagged
// with the member that wrote it. Other lines are log lines.
func writeRounds(roundsPath, requestsPath string, members []*Proc) error {
	var rounds, requests []any
	for _, p := range members {
		sc := bufio.NewScanner(strings.NewReader(p.Output()))
		sc.Buffer(nil, maxLine)
		for sc.Scan() {
			var kind struct {
				Kind string `json:"kind"`
			}
			if json.Unmarshal(sc.Bytes(), &kind) != nil {
				continue // a log line
			}
			switch kind.Kind {
			case node.KindRound:
				var r node.RoundReport
				if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
					return err
				}
				rounds = append(rounds, struct {
					Member string           `json:"member"`
					Report node.RoundReport `json:"report"`
				}{p.Name, r})
			case baseline.KindRequest:
				var r baseline.Report
				if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
					return err
				}
				requests = append(requests, struct {
					Member string          `json:"member"`
					Report baseline.Report `json:"report"`
				}{p.Name, r})
			}
		}
		if err := sc.Err(); err != nil {
			return err
		}
	}
	if err := writeLines(roundsPath, rounds); err != nil {
		return err
	}
	if len(requests) == 0 {
		return nil
	}
	return writeLines(requestsPath, requests)
}

func writeLines(path string, lines []any) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	for _, l := range lines {
		if err := enc.Encode(l); err != nil {
			f.Close()
			return err
		}
	}
	return f.Close()
}

// maxLine bounds one line of a member's output. Source: a round report lists counts and
// durations only (hundreds of bytes); 1 MiB leaves room for any error message.
const maxLine = 1 << 20

// reset runs the reset command, then waits until the chain is stable (waitStable): the
// validators have connected and passed the start-up transient.
func (s Sweep) reset(ctx context.Context, rpcs []string) error {
	cmd := exec.CommandContext(ctx, s.Reset[0], s.Reset[1:]...)
	cmd.Dir = s.Root
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("orchestrate: reset: %w\n%s", err, out)
	}
	return waitStable(ctx, rpcs, s.period, s.readyBlocks, s.startup)
}

// validatorRPCs are the validators' endpoints: sidecar i follows validator i (decision D6).
func validatorRPCs(t deploy.Topology) []string {
	var out []string
	for _, sc := range t.Sidecars {
		out = append(out, sc.RPC)
	}
	return out
}

func (s Sweep) logf(format string, a ...any) {
	if s.Log != nil {
		fmt.Fprintf(s.Log, "%s "+format+"\n", append([]any{time.Now().Format(time.TimeOnly)}, a...)...)
	}
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), filePerm)
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, filePerm)
}

func firstLineOf(s string) string { l, _, _ := strings.Cut(s, "\n"); return l }
