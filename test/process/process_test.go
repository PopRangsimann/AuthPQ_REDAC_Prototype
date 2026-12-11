// Package process runs the prototype as separate programs (M5): the dealer, one sidecar per
// validator, one process per committee member and the VPS, talking over TCP and through the
// Besu network. It needs the network running (sh deploy/besu/up.sh) and AUTHPQ_BESU_RPC set;
// it is skipped otherwise.
package process

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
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

	"authpq-redac/internal/node"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase1"
	"authpq-redac/internal/protocol/phase2"
	"authpq-redac/internal/protocol/wire"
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

func TestSeparateProcesses(t *testing.T) {
	if os.Getenv(besuEnv) == "" {
		t.Skipf("%s not set: start the Besu network (sh deploy/besu/up.sh)", besuEnv)
	}
	bin, keys, data := t.TempDir(), t.TempDir(), t.TempDir()
	build(t, bin)
	run := func(name string) string { return filepath.Join(bin, name) }

	dealer := exec.Command(run("dealer"), "-config", cfgFile, "-params", paramsFile, "-topology", topoFile,
		"-policies", polFile, "-out", keys)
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

	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	c, err := node.OpenClient(ctx, e, keys)
	if err != nil {
		t.Fatal(err)
	}
	pol := e.D.Policies[0]
	sk, cred, err := c.AddRequester("AU-0", pol.Require)
	if err != nil {
		t.Fatal(err)
	}
	var tids [][]string
	for b := range nBatches {
		var txs []phase1.Committed
		var ids []string
		for i := range nTx {
			tid := fmt.Sprintf("p-%d-%d", b, i)
			tx, err := phase1.CommitTransaction(tid, "DO-1", "record", pol, time.Now().UnixNano(),
				[]byte("original content of "+tid), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			txs, ids = append(txs, tx), append(ids, tid)
		}
		if _, err := c.AddBatch(txs); err != nil {
			t.Fatal(err)
		}
		tids = append(tids, ids)
	}

	// Four redactions on two batches. How they split into rounds depends on arrival times
	// (adaptive batch formation), so the checks below hold for any split.
	type sent struct {
		tid string
		c   payload.Content
	}
	var all []sent
	for _, tid := range []string{tids[0][1], tids[0][5], tids[0][6], tids[1][3]} {
		content, err := phase2.NewContent([]byte("redacted "+tid), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sr, err := phase2.BuildRequest("AU-0", sk, tid, pol.Ops[0], content, c.L.Epoch().E, time.Now(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.VPS.Submit(sr, content, cred); err != nil {
			t.Fatalf("submit %s: %v", tid, err)
		}
		all = append(all, sent{tid, content})
	}
	t0 := time.Now()
	for _, s := range all {
		if err := c.WaitApplied(ctx, s.tid, s.c.Commit()); err != nil {
			t.Fatalf("%s not finalized: %v", s.tid, err)
		}
	}
	t.Logf("all %d redactions finalized %v after the last submission", len(all), time.Since(t0).Round(time.Millisecond))

	// Every node's store holds the new payload (Phase 4 Step 4 replacement). Replacement
	// follows each node's own replica, so wait for it.
	for _, s := range all {
		for i, st := range c.Stores {
			for {
				got, ok := st.Get(s.tid)
				if ok && bytes.Equal(got.M, s.c.M) {
					break
				}
				if ctx.Err() != nil {
					t.Fatalf("store %d: %s not replaced", i, s.tid)
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
	}
	for b := range nBatches {
		st, _, err := c.L.Batch(uint64(b))
		if err != nil || st.V < 1 {
			t.Fatalf("batch %d: version %d, %v; want at least one adaptation", b, st.V, err)
		}
		m := wire.StateMessage(uint64(b), st.MR, st.V)
		if ch, err := e.Scheme.Hash(e.Ep.PK, m[:], st.R); err != nil || !ch.Equal(st.CH) {
			t.Fatalf("batch %d: new opening does not hash to CH_b: %v", b, err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	// The coordinators' round logs: every finalized request appears once, with no error, and
	// each round adapts each batch it touches exactly once (eq:adapt-count). A coordinator
	// writes its report after its own replica has seen the finalization, so wait for it.
	var reports []string
	executed := 0
	for executed < len(all) {
		if ctx.Err() != nil {
			t.Fatalf("round logs: %d executed; want %d", executed, len(all))
		}
		time.Sleep(100 * time.Millisecond)
		reports, executed = nil, 0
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
}
