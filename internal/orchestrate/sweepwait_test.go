package orchestrate

import (
	"bytes"
	"context"
	"encoding/json"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rpc"

	"authpq-redac/internal/config"
	"authpq-redac/internal/deploy"
	"authpq-redac/internal/workload"
)

// fakeChain answers the sweep's chain queries (eth_getBlockByNumber, web3_clientVersion): a
// stable chain at block 100 with one block per period.
type fakeChain struct{ period time.Duration }

func (f fakeChain) GetBlockByNumber(n rpc.BlockNumber, _ bool) (*types.Header, error) {
	const head = 100
	num := uint64(head)
	if n >= 0 {
		num = uint64(n)
	}
	return &types.Header{Number: new(big.Int).SetUint64(num), Difficulty: big.NewInt(1),
		Time: 1_000_000 + num*uint64(f.period/time.Second)}, nil
}

type fakeWeb3 struct{}

func (fakeWeb3) ClientVersion() string { return "fake" }

// TestSweepWaitsForHostsAfterFailure covers finding 52 through Sweep.Run: after a failed run
// the sweep waits for its hosts (HostsReady) before the next run, and stops once they stay
// unready, instead of failing every run left within seconds. The runs fail at their chain
// reset, as when a validator host is lost; the sweep's first reset succeeds on a fake chain.
func TestSweepWaitsForHostsAfterFailure(t *testing.T) {
	const root = "../.."
	network := root + "/deploy/besu/qbft-config.json"
	period, err := BlockPeriod(network)
	if err != nil {
		t.Fatal(err)
	}
	srv := rpc.NewServer()
	if err := srv.RegisterName("eth", fakeChain{period}); err != nil {
		t.Fatal(err)
	}
	if err := srv.RegisterName("web3", fakeWeb3{}); err != nil {
		t.Fatal(err)
	}
	ws := httptest.NewServer(srv.WebsocketHandler([]string{"*"}))
	defer ws.Close()
	defer srv.Stop()

	dir := t.TempDir()
	topo, err := deploy.LoadTopology(root + "/config/topology/local.json")
	if err != nil {
		t.Fatal(err)
	}
	for i := range topo.Sidecars {
		topo.Sidecars[i].RPC = "ws" + strings.TrimPrefix(ws.URL, "http")
	}
	topoFile := filepath.Join(dir, "topology.json")
	if err := topo.Save(topoFile); err != nil {
		t.Fatal(err)
	}
	p, err := config.LoadProtocol(root + "/config/protocol/functional.json")
	if err != nil {
		t.Fatal(err)
	}
	src := map[string]string{}
	for _, k := range []string{"name", "env", "seed", "repeats", "warmup", "window", "drain", "schemes",
		"points", "n_batches", "n_tx_per_batch", "payload_bytes", "n_policies", "n_requesters", "skew", "rate"} {
		src[k] = "functional test value, not a measurement"
	}
	x := config.Experiment{Name: "host-wait", Env: config.EnvPilot, Seed: 1, Repeats: 1,
		Warmup: config.Duration(time.Second), Window: config.Duration(time.Second), Drain: config.Duration(time.Second),
		Protocol: p, Workload: workload.Params{NBatches: 4, NTxPerBatch: 8, PayloadBytes: 64, NPolicies: 2, NRequesters: 2,
			Skew: 0.8, Rate: 1},
		Schemes: []string{config.SchemeAuthPQ, config.SchemeNoCoalesce}, Points: []map[string]any{{"rate": 1}}, Sources: src}
	xf := filepath.Join(dir, "experiment.json")
	b, _ := json.Marshal(x)
	if err := os.WriteFile(xf, b, 0o644); err != nil {
		t.Fatal(err)
	}

	resets, checks := filepath.Join(dir, "resets"), filepath.Join(dir, "checks")
	// counted runs script with its call number as $c, counting its calls in file.
	counted := func(file, script string) []string {
		return []string{"sh", "-c", `c=$(cat "$0" 2>/dev/null || echo 0); c=$((c + 1)); echo $c > "$0"; ` + script, file}
	}
	var log bytes.Buffer
	s := Sweep{Root: root, Experiment: xf, Params: root + "/params/pqch_params.json", Topology: topoFile,
		Network: network, Results: filepath.Join(dir, "results"), Log: &log,
		Reset: counted(resets, `[ $c -eq 1 ] || { echo "ssh: connect to host 10.42.1.14 port 22: Connection refused"; exit 255; }`),
		// Not ready at the first check after each failed run, ready at the second.
		HostsReady: counted(checks, `[ $((c % 2)) -eq 0 ] || { echo "validator 10.42.1.14 not ready"; exit 1; }`),
		HostWait:   time.Minute, hostPoll: 10 * time.Millisecond, staged: nil}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	err = s.Run(ctx)
	t.Log(log.String())
	if err == nil || !strings.Contains(err.Error(), "2 of 2 runs failed") {
		t.Fatalf("got %v, want both runs failed", err)
	}
	if n := strings.Count(log.String(), "waiting for the hosts: validator 10.42.1.14 not ready"); n != 2 {
		t.Errorf("%d waits, want one after each failed run", n)
	}
	if b, _ := os.ReadFile(checks); strings.TrimSpace(string(b)) != "4" {
		t.Errorf("hosts checked %s times, want 4 (not ready, then ready, after each run)", b)
	}

	// Hosts that stay unready stop the sweep after its first failed run.
	log.Reset()
	s.HostsReady, s.HostWait = []string{"sh", "-c", "echo validator 10.42.1.14 not ready; exit 1"}, 0
	if err := os.Remove(resets); err != nil {
		t.Fatal(err)
	}
	err = s.Run(ctx)
	t.Log(log.String())
	if err == nil || !strings.Contains(err.Error(), "hosts not ready") || !strings.Contains(err.Error(), "1 runs failed") {
		t.Fatalf("got %v, want the sweep stopped after one failed run", err)
	}
	if n := strings.Count(log.String(), "FAILED"); n != 1 {
		t.Errorf("%d runs failed, want 1: no run may start while the hosts are not ready", n)
	}
}
