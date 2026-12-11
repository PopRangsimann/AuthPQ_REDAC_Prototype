// Command member runs committee member k: its member and payload-store service, its ledger
// client, and the rounds it coordinates (one JSON line per round on stdout).
package main

import (
	"context"
	"os"

	"authpq-redac/internal/deploy"
	"authpq-redac/internal/node"
)

func main() {
	node.Main("member", func(ctx context.Context, e node.Env, key deploy.Key, f node.Flags) error {
		return node.RunMember(ctx, e, key, f.Data, os.Stdout)
	}, "config", "params", "topology", "deployment", "key", "data")
}
