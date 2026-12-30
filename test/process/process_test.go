// Package process runs the prototype as separate programs (M5): the dealer, one sidecar per
// validator, one process per committee member and the VPS, talking over TCP and through the
// Besu network. It needs the network running (sh deploy/besu/up.sh) and AUTHPQ_BESU_RPC set;
// it is skipped otherwise.
package process

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"authpq-redac/internal/deploy"
	"authpq-redac/internal/metrics"
	"authpq-redac/internal/node"
	"authpq-redac/internal/orchestrate"
	"authpq-redac/internal/rpc"
	"authpq-redac/internal/transport"
)

const (
	besuEnv    = "AUTHPQ_BESU_RPC"
	topoEnv    = "AUTHPQ_TOPOLOGY" // optional: another topology with every process on this host (EC2 gate)
	root       = "../.."
	cfgFile    = root + "/config/protocol/functional.json"
	paramsFile = root + "/params/pqch_params.json"
	polFile    = root + "/config/policies/functional.json"

	// Functional test values, not measurements.
	nBatches   = 2               // two batches, so one round adapts more than one
	nTx        = 8               // transactions per batch
	runTimeout = 3 * time.Minute // all redactions finalized
	poll       = 100 * time.Millisecond
)

// topoFile is the topology of the test programs: config/topology/local.json, or the file
// named by AUTHPQ_TOPOLOGY (infra/remote/gate.sh points the same local processes at the EC2
// validators).
var topoFile = func() string {
	if f := os.Getenv(topoEnv); f != "" {
		return f
	}
	return root + "/config/topology/local.json"
}()

// deployment is the running programs of one test.
type deployment struct {
	e       node.Env
	keys    string
	members []*orchestrate.Proc
}

// startDeployment builds the programs, runs the dealer with the given policy file, and starts
// the sidecars, members and VPS as separate processes (internal/orchestrate, as the runner
// does); they are stopped when the test ends.
func startDeployment(t *testing.T, policies string) deployment {
	t.Helper()
	if os.Getenv(besuEnv) == "" {
		t.Skipf("%s not set: start the Besu network (sh deploy/besu/up.sh)", besuEnv)
	}
	topo, err := deploy.LoadTopology(topoFile)
	if err != nil {
		t.Fatal(err)
	}
	bin, keys, data := t.TempDir(), t.TempDir(), t.TempDir()
	if err := orchestrate.Build(root, bin); err != nil {
		t.Fatal(err)
	}
	c, err := orchestrate.StartCluster(orchestrate.ClusterSpec{Bin: bin, Config: cfgFile, Params: paramsFile,
		Topology: topoFile, Policies: policies, Keys: keys, Data: data, Startup: topo.StartTimeout.D()},
		topo.StopTimeout.D())
	if err != nil {
		if c != nil { // a program exited during start-up: show what it printed
			for _, p := range c.All() {
				if p != nil {
					t.Logf("---- %s output:\n%s", p.Name, p.Output())
				}
			}
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Stop(topo.StopTimeout.D()); err != nil {
			t.Error(err)
		}
		if t.Failed() { // every program's output, so a failure can be diagnosed from the log
			for _, p := range c.All() {
				t.Logf("---- %s output:\n%s", p.Name, p.Output())
			}
		}
	})
	return deployment{e: c.Env, keys: keys, members: c.Members}
}

func TestSeparateProcesses(t *testing.T) {
	d := startDeployment(t, polFile)
	e, keys, members := d.e, d.keys, d.members
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	// Four redactions on two batches. How they split into rounds depends on arrival times
	// (adaptive batch formation), so the checks hold for any split.
	picks := []node.Pick{{B: 0, Pos: 1}, {B: 0, Pos: 5}, {B: 0, Pos: 6}, {B: 1, Pos: 3}}
	res, err := node.Smoke(ctx, e, keys, node.SmokeInput{Batches: nBatches, Tx: nTx, Picks: picks, Poll: poll})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("all %d redactions finalized %v after the last submission", res.Finalized, res.Wait.Round(time.Millisecond))
	all := picks

	// The coordinators' round logs: every finalized request appears once, with no error, and
	// each round adapts each batch it touches exactly once (eq:adapt-count). A coordinator
	// writes its report after its own replica has seen the finalization, so wait for it.
	var reports []string
	executed, adaptations := 0, 0
	for executed < len(all) {
		if ctx.Err() != nil {
			t.Fatalf("round logs: %d executed; want %d", executed, len(all))
		}
		time.Sleep(100 * time.Millisecond)
		reports, executed, adaptations = nil, 0, 0
		for _, p := range members {
			sc := bufio.NewScanner(strings.NewReader(p.Output()))
			for sc.Scan() {
				var r node.RoundReport
				if json.Unmarshal(sc.Bytes(), &r) != nil {
					continue // a log line, not a round report
				}
				if r.Err != "" {
					t.Fatalf("%s round %d: %s", p.Name, r.Round, r.Err)
				}
				if r.Adaptations != r.Batches {
					t.Fatalf("%s round %d: %d adaptations for %d batches", p.Name, r.Round, r.Adaptations, r.Batches)
				}
				executed += r.Executed
				adaptations += r.Adaptations
				reports = append(reports, p.Name+": "+sc.Text())
			}
		}
	}
	if executed != len(all) {
		t.Fatalf("round logs: %d executed; want %d", executed, len(all))
	}
	for _, r := range reports {
		t.Log(r)
	}

	// Every program's metrics, read over the network, agree with the round reports: each
	// adaptation took exactly t shares, each computed by one member and recorded on chain.
	partAdapts, combines, shareTxs := uint64(0), uint64(0), uint64(0)
	for k, m := range e.Topo.Members {
		snap, err := rpc.Metrics(transport.NewClient(m.Listen, e.Topo.MaxFrame), e.Topo.CallTimeout.D())
		if err != nil {
			t.Fatalf("member %d metrics: %v", k+1, err)
		}
		partAdapts += snap.Ops[metrics.OpPartAdapt]
		combines += snap.Ops[metrics.OpCombine]
		shareTxs += snap.Ledger["submitShare"].Txs
		if snap.CPUUser <= 0 {
			t.Fatalf("member %d: no CPU time recorded", k+1)
		}
	}
	for i, sc := range e.Topo.Sidecars {
		if _, err := rpc.Metrics(transport.NewClient(sc.Listen, e.Topo.MaxFrame), e.Topo.CallTimeout.D()); err != nil {
			t.Fatalf("sidecar %d metrics: %v", i+1, err)
		}
	}
	want := uint64(e.Cfg.T * adaptations)
	if partAdapts != want || shareTxs != want || combines != uint64(adaptations) {
		t.Fatalf("metrics: %d PartAdapt, %d submitShare txs, %d Combine; want %d, %d, %d",
			partAdapts, shareTxs, combines, want, want, adaptations)
	}
	t.Logf("metrics agree: %d PartAdapt, %d submitShare txs, %d Combine for %d adaptations", partAdapts, shareTxs, combines, adaptations)
}

// TestWaitsForSetupBlock checks finding 44: the dealer records the block of its last
// registration, and a process does not start reading or sending before its node has that
// block. The wait is shown with a setup block a few blocks ahead of the chain's head, the
// situation of a node that is behind the dealer's.
func TestWaitsForSetupBlock(t *testing.T) {
	d := startDeployment(t, polFile)
	if d.e.D.SetupBlock <= d.e.D.DeployBlock {
		t.Fatalf("setup block %d not after the deploy block %d", d.e.D.SetupBlock, d.e.D.DeployBlock)
	}
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	c, err := node.OpenClient(ctx, d.e, d.keys)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.L.Rep.Processed(); got < d.e.D.SetupBlock {
		t.Fatalf("client opened at block %d, before the setup block %d", got, d.e.D.SetupBlock)
	}
	const ahead = 3 // blocks beyond the head, as a node that far behind would see it
	e := d.e
	e.D.SetupBlock = c.L.Rep.Processed() + ahead
	start := time.Now()
	c2, err := node.OpenClient(ctx, e, d.keys)
	if err != nil {
		t.Fatal(err)
	}
	if got := c2.L.Rep.Processed(); got < e.D.SetupBlock {
		t.Fatalf("client opened at block %d, before the setup block %d", got, e.D.SetupBlock)
	}
	t.Logf("opened %v after asking, at block %d (setup block %d)", time.Since(start), c2.L.Rep.Processed(), e.D.SetupBlock)
}
