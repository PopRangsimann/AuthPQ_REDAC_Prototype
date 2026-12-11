package node

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"authpq-redac/internal/deploy"
)

// Flags shared by the node binaries.
type Flags struct {
	Config, Params, Topology, Deployment, Key, Data string
}

// ParseFlags reads the common flags; need lists those that must be set.
func ParseFlags(name string, need ...string) Flags {
	var f Flags
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.StringVar(&f.Config, "config", "", "protocol configuration (JSON)")
	fs.StringVar(&f.Params, "params", "", "PQCH parameters (params/pqch_params.json)")
	fs.StringVar(&f.Topology, "topology", "", "topology (config/topology/*.json)")
	fs.StringVar(&f.Deployment, "deployment", "", "dealer output: deployment.json")
	fs.StringVar(&f.Key, "key", "", "this node's key file")
	fs.StringVar(&f.Data, "data", "", "directory for this node's payload store")
	_ = fs.Parse(os.Args[1:])
	set := map[string]string{"config": f.Config, "params": f.Params, "topology": f.Topology,
		"deployment": f.Deployment, "key": f.Key, "data": f.Data}
	for _, n := range need {
		if set[n] == "" {
			fmt.Fprintf(os.Stderr, "%s: -%s is required\n", name, n)
			os.Exit(exitUsage)
		}
	}
	return f
}

// Main runs a node until SIGINT or SIGTERM and exits non-zero on error.
func Main(name string, run func(ctx context.Context, e Env, key deploy.Key, f Flags) error, need ...string) {
	f := ParseFlags(name, need...)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := func() error {
		e, err := LoadEnv(f.Config, f.Params, f.Topology, f.Deployment)
		if err != nil {
			return err
		}
		var key deploy.Key
		if f.Key != "" {
			if key, err = deploy.LoadKey(f.Key); err != nil {
				return err
			}
		}
		return run(ctx, e, key, f)
	}()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(1)
	}
}

// exitUsage is the exit status for a missing flag. Source: the Go flag package, which exits
// with 2 on a usage error (flag.ExitOnError); the same status keeps the binaries consistent.
const exitUsage = 2
