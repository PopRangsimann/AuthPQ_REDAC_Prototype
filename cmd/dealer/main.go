// Command dealer runs the one-time setup: keys for every node, PQCH DistSetup, the contract's
// deployment and the registrations; it writes deployment.json and the key files to -out.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"authpq-redac/internal/node"
	"authpq-redac/internal/protocol/wire"
)

// policyFile is the policy directory: the policies and a source for them.
type policyFile struct {
	Policies []wire.Policy     `json:"policies"`
	Sources  map[string]string `json:"_sources"`
}

func main() {
	cfg := flag.String("config", "", "protocol configuration (JSON)")
	params := flag.String("params", "", "PQCH parameters")
	topo := flag.String("topology", "", "topology")
	pols := flag.String("policies", "", "policy directory (JSON)")
	epoch := flag.Uint64("epoch", 1, "first epoch number")
	out := flag.String("out", "", "output directory (created; existing key files are never overwritten)")
	flag.Parse()
	if err := run(*cfg, *params, *topo, *pols, *epoch, *out); err != nil {
		fmt.Fprintln(os.Stderr, "dealer:", err)
		os.Exit(1)
	}
}

func run(cfg, params, topo, pols string, epoch uint64, out string) error {
	if cfg == "" || params == "" || topo == "" || pols == "" || out == "" {
		return fmt.Errorf("-config, -params, -topology, -policies and -out are required")
	}
	e, err := node.LoadEnv(cfg, params, topo, "")
	if err != nil {
		return err
	}
	b, err := os.ReadFile(pols)
	if err != nil {
		return err
	}
	var pf policyFile
	if err := json.Unmarshal(b, &pf); err != nil {
		return err
	}
	if len(pf.Policies) == 0 || pf.Sources["policies"] == "" {
		return fmt.Errorf("%s: no policies, or no source for them", pols)
	}
	if err := os.MkdirAll(out, dirPerm); err != nil {
		return err
	}
	_, err = node.Deal(context.Background(), node.DealerInput{Cfg: e.Cfg, Scheme: e.Scheme, Topo: e.Topo,
		Policies: pf.Policies, Epoch: epoch, Out: out})
	return err
}

// dirPerm is the mode of the output directory. Source: POSIX permissions; it holds key files,
// so only the owner may list it.
const dirPerm = 0o700
