// Command runner runs an experiment's sweep (plan §5): for every (point, scheme, repeat), in a
// randomized order drawn from the experiment seed, a fresh chain, the dealer, the nodes as
// separate processes, the open-loop load generator, and the run's raw files under
// <results>/<env>/raw/<experiment>/. An interrupted sweep resumes: completed runs are kept.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"authpq-redac/internal/orchestrate"
)

func main() {
	var s orchestrate.Sweep
	flag.StringVar(&s.Experiment, "experiment", "", "experiment file (config/experiments/*.json)")
	flag.StringVar(&s.Params, "params", "params/pqch_params.json", "PQCH parameters")
	flag.StringVar(&s.Topology, "topology", "config/topology/local.json", "topology")
	flag.StringVar(&s.Network, "network", "deploy/besu/qbft-config.json", "Besu network file (block period)")
	flag.StringVar(&s.Results, "results", "results", "results root")
	flag.StringVar(&s.Root, "root", ".", "module root")
	reset := flag.String("reset", "sh deploy/besu/up.sh", "command that starts a fresh chain")
	chainLogs := flag.String("chain-logs", "sh deploy/besu/logs.sh", "command printing the validators' logs (empty: none)")
	ssh := flag.String("ssh", "", "ssh command and options; set, nodes listening on another host are started there (EC2, decision D3)")
	hostsReady := flag.String("hosts-ready", "", "command exiting 0 once every host can take a run; after a failed run the sweep waits for it (empty: no wait)")
	flag.DurationVar(&s.HostWait, "host-wait", hostWait, "longest wait for -hosts-ready after a failed run")
	flag.Parse()
	if s.Experiment == "" {
		fmt.Fprintln(os.Stderr, "runner: -experiment is required")
		os.Exit(exitUsage)
	}
	s.Reset = strings.Fields(*reset)
	s.ChainLogs = strings.Fields(*chainLogs)
	s.HostsReady = strings.Fields(*hostsReady)
	s.Log = os.Stdout
	if f := strings.Fields(*ssh); len(f) > 0 {
		s.Remote = &orchestrate.Remote{SSH: f}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := stayAwake(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "runner:", err)
		os.Exit(1)
	}
	if err := s.Run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "runner:", err)
		os.Exit(1)
	}
}

// stayAwake keeps a macOS host from idle sleep while the runner runs (a sleep freezes every
// process mid-run; such a run is detected and repeated, but costs time). caffeinate holds
// the assertions until the process given by -w exits: -i against idle sleep, and -s against
// system sleep on AC power, which -i alone does not stop once the host has dropped into the
// sleep/dark-wake cycle (plan §9.1, finding 32). Closing the lid still sleeps the host.
func stayAwake(ctx context.Context) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	return exec.CommandContext(ctx, "caffeinate", "-i", "-s", "-w", strconv.Itoa(os.Getpid())).Start()
}

// hostWait is the default -host-wait. Source: infra/watch.sh replaces a reclaimed spot host
// (apply + first boot + setup) in ≈ 10-20 min; the same bound as infra/remote/sweep.sh's HOST_WAIT.
const hostWait = 45 * time.Minute

// exitUsage is the exit status for a missing flag. Source: the Go flag package's status for a
// usage error, as in the node binaries (internal/node/cli.go).
const exitUsage = 2
