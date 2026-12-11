// Command smoke is a functional check of a running deployment (node.Smoke): it anchors
// batches, submits redactions through the VPS, and checks finalization on the chain and in
// every node's store. It prints one JSON line and exits non-zero on failure. Not a measurement.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"authpq-redac/internal/node"
)

func main() {
	cfg := flag.String("config", "", "protocol configuration")
	params := flag.String("params", "", "PQCH parameters")
	topo := flag.String("topology", "", "topology")
	dep := flag.String("deployment", "", "deployment.json")
	keys := flag.String("keys", "", "the dealer's output directory (admin and issuer keys)")
	timeout := flag.Duration("timeout", 0, "bound on the whole check")
	batches := flag.Int("batches", 0, "batches to anchor")
	tx := flag.Int("tx", 0, "transactions per batch")
	poll := flag.Duration("poll", 0, "how often to re-read the payload stores")
	flag.Parse()
	if err := run(*cfg, *params, *topo, *dep, *keys, *timeout, *batches, *tx, *poll); err != nil {
		fmt.Fprintln(os.Stderr, "smoke:", err)
		os.Exit(1)
	}
}

func run(cfg, params, topo, dep, keys string, timeout time.Duration, batches, tx int, poll time.Duration) error {
	if cfg == "" || params == "" || topo == "" || dep == "" || keys == "" || timeout <= 0 || batches < 1 || tx < 1 || poll <= 0 {
		return fmt.Errorf("every flag is required (-timeout, -batches, -tx and -poll positive)")
	}
	e, err := node.LoadEnv(cfg, params, topo, dep)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// One redaction at the first and last position of every batch: every batch is touched,
	// and each round that sees both of a batch's requests adapts it once.
	var picks []node.Pick
	for b := range batches {
		picks = append(picks, node.Pick{B: b, Pos: 0}, node.Pick{B: b, Pos: tx - 1})
	}
	res, err := node.Smoke(ctx, e, keys, node.SmokeInput{Batches: batches, Tx: tx, Picks: picks, Poll: poll})
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}
