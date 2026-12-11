// Package process runs the prototype as separate programs (M5): the dealer, one sidecar per
// validator, one process per committee member and the VPS, talking over TCP and through the
// Besu network. It needs the network running (sh deploy/besu/up.sh) and AUTHPQ_BESU_RPC set;
// it is skipped otherwise.
package process

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"authpq-redac/internal/metrics"
	"authpq-redac/internal/node"
	"authpq-redac/internal/rpc"
	"authpq-redac/internal/transport"
)

const (
	besuEnv    = "AUTHPQ_BESU_RPC"
	root       = "../.."
	cfgFile    = root + "/config/protocol/functional.json"
	paramsFile = root + "/params/pqch_params.json"
	topoFile   = root + "/config/topology/local.json"
	polFile    = root + "/config/policies/functional.json"

	// Functional test values, not measurements.
	nBatches     = 2               // two batches, so one round adapts more than one
	nTx          = 8               // transactions per batch
	startTimeout = 2 * time.Minute // a process connects to Besu and syncs its replica
	runTimeout   = 3 * time.Minute // all redactions finalized
	poll         = 100 * time.Millisecond
	stopTimeout  = 3 * time.Minute // a member finishes its current round before it exits
)

// proc is one started program; its stdout and stderr are kept for the test log.
type proc struct {
	name string
	cmd  *exec.Cmd
	out  *syncBuf
	done chan error
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func build(t *testing.T, dir string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-o", dir, "./cmd/dealer", "./cmd/member", "./cmd/sidecar", "./cmd/vps")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
}

func start(t *testing.T, bin, name string, args ...string) *proc {
	t.Helper()
	p := &proc{name: name, cmd: exec.Command(bin, args...), out: &syncBuf{}, done: make(chan error, 1)}
	p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	go func() { p.done <- p.cmd.Wait() }()
	return p
}

// stop sends SIGTERM and requires a clean exit: a program exits non-zero on any error it
// recorded (replica divergence, a store or payload-replacement failure).
func (p *proc) stop(t *testing.T) {
	t.Helper()
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-p.done:
		if err != nil {
			t.Errorf("%s exited with %v:\n%s", p.name, err, p.out.String())
		}
	case <-time.After(stopTimeout):
		_ = p.cmd.Process.Kill()
		t.Errorf("%s did not stop:\n%s", p.name, p.out.String())
	}
}

// waitListening waits until addr accepts connections, failing if p exits first.
func waitListening(t *testing.T, p *proc, addr string) {
	t.Helper()
	deadline := time.Now().Add(startTimeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-p.done:
			t.Fatalf("%s exited during start-up (%v):\n%s", p.name, err, p.out.String())
		default:
		}
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s: %s not listening after %v:\n%s", p.name, addr, startTimeout, p.out.String())
}

// deployment is the running programs of one test.
type deployment struct {
	e       node.Env
	keys    string
	members []*proc
}

// startDeployment builds the programs, runs the dealer with the given policy file, and starts
// the sidecars, members and VPS as separate processes; they are stopped when the test ends.
func startDeployment(t *testing.T, policies string) deployment {
	t.Helper()
	if os.Getenv(besuEnv) == "" {
		t.Skipf("%s not set: start the Besu network (sh deploy/besu/up.sh)", besuEnv)
	}
	bin, keys, data := t.TempDir(), t.TempDir(), t.TempDir()
	build(t, bin)
	run := func(name string) string { return filepath.Join(bin, name) }

	dealer := exec.Command(run("dealer"), "-config", cfgFile, "-params", paramsFile, "-topology", topoFile,
		"-policies", policies, "-out", keys)
	if out, err := dealer.CombinedOutput(); err != nil {
		t.Fatalf("dealer: %v\n%s", err, out)
	}
	e, err := node.LoadEnv(cfgFile, paramsFile, topoFile, filepath.Join(keys, node.DeploymentFile))
	if err != nil {
		t.Fatal(err)
	}
	common := []string{"-config", cfgFile, "-params", paramsFile, "-topology", topoFile,
		"-deployment", filepath.Join(keys, node.DeploymentFile)}
	args := func(key string, extra ...string) []string {
		return append(append(append([]string{}, common...), "-key", filepath.Join(keys, key)), extra...)
	}

	// Shutdown order: the VPS first (no new requests), then the members together (each
	// finishes the round it is in), then the sidecars the members' last writes need.
	var sidecars, members []*proc
	var vps *proc
	t.Cleanup(func() {
		if t.Failed() { // every program's output, so a failure can be diagnosed from the log
			for _, p := range append(append([]*proc{vps}, members...), sidecars...) {
				if p != nil {
					t.Logf("---- %s output:\n%s", p.name, p.out.String())
				}
			}
		}
		for _, group := range [][]*proc{{vps}, members, sidecars} {
			var wg sync.WaitGroup
			for _, p := range group {
				if p != nil {
					wg.Go(func() { p.stop(t) })
				}
			}
			wg.Wait()
		}
	})
	for i := range e.Topo.Sidecars {
		p := start(t, run("sidecar"), fmt.Sprintf("sidecar-%d", i+1), args(node.SidecarKeyFile(i+1), "-data", data)...)
		sidecars = append(sidecars, p)
		waitListening(t, p, e.Topo.Sidecars[i].Listen)
	}
	for k := 1; k <= len(e.Topo.Members); k++ {
		p := start(t, run("member"), fmt.Sprintf("member-%d", k), args(node.MemberKeyFile(k), "-data", data)...)
		members = append(members, p)
	}
	for k, p := range members {
		waitListening(t, p, e.Topo.Members[k].Listen)
	}
	vps = start(t, run("vps"), "vps", args(node.VPSKeyFile)...)
	waitListening(t, vps, e.Topo.VPS.Listen)

	return deployment{e: e, keys: keys, members: members}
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
			sc := bufio.NewScanner(strings.NewReader(p.out.String()))
			for sc.Scan() {
				var r node.RoundReport
				if json.Unmarshal(sc.Bytes(), &r) != nil {
					continue // a log line, not a round report
				}
				if r.Err != "" {
					t.Fatalf("%s round %d: %s", p.name, r.Round, r.Err)
				}
				if r.Adaptations != r.Batches {
					t.Fatalf("%s round %d: %d adaptations for %d batches", p.name, r.Round, r.Adaptations, r.Batches)
				}
				executed += r.Executed
				adaptations += r.Adaptations
				reports = append(reports, p.name+": "+sc.Text())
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
