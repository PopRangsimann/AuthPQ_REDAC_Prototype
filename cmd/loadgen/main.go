// Command loadgen runs the open-loop load generator (harness.Run) against a deployment that
// is already running, for example from its own EC2 instance (plan §2.3). The runner uses the
// same code in-process; this command is for deployments it does not start.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"authpq-redac/internal/harness"
	"authpq-redac/internal/node"
	"authpq-redac/internal/workload"
)

func main() {
	cfg := flag.String("config", "", "protocol configuration")
	params := flag.String("params", "params/pqch_params.json", "PQCH parameters")
	topo := flag.String("topology", "", "topology")
	keys := flag.String("keys", "", "the dealer's output directory (deployment.json, admin and issuer keys)")
	wl := flag.String("workload", "", "workload parameters (JSON, workload.Params)")
	seed := flag.Uint64("seed", 0, "run seed")
	warmup := flag.Duration("warmup", 0, "warm-up, discarded")
	window := flag.Duration("window", 0, "measurement window")
	drain := flag.Duration("drain", 0, "bound on waiting for requests in flight after the window")
	out := flag.String("out", "", "directory for the run's raw files")
	flag.Parse()
	if *cfg == "" || *topo == "" || *keys == "" || *wl == "" || *out == "" || *window <= 0 || *drain <= 0 {
		fmt.Fprintln(os.Stderr, "loadgen: -config, -topology, -keys, -workload, -out, -window and -drain are required")
		os.Exit(exitUsage)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *cfg, *params, *topo, *keys, *wl, *seed, *warmup, *window, *drain, *out); err != nil {
		fmt.Fprintln(os.Stderr, "loadgen:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cfg, params, topo, keys, wl string, seed uint64, warmup, window, drain time.Duration, out string) error {
	e, err := node.LoadEnv(cfg, params, topo, filepath.Join(keys, node.DeploymentFile))
	if err != nil {
		return err
	}
	b, err := os.ReadFile(wl)
	if err != nil {
		return err
	}
	var w workload.Params
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	if err := w.Validate(); err != nil {
		return err
	}
	sum, err := harness.Run{Env: e, KeyDir: keys, W: w, Seed: seed, Warmup: warmup, Window: window,
		Drain: drain, Out: out}.Execute(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(sum)
}

// exitUsage is the exit status for a missing flag. Source: the Go flag package's status for a
// usage error, as in the node binaries (internal/node/cli.go).
const exitUsage = 2
