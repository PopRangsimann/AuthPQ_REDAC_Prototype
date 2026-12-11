// Command sidecar runs the verification sidecar of one Besu validator: its replica of the
// chain, its payload store, and the attestations the contract requires (decision D6).
package main

import (
	"context"

	"authpq-redac/internal/deploy"
	"authpq-redac/internal/node"
)

func main() {
	node.Main("sidecar", func(ctx context.Context, e node.Env, key deploy.Key, f node.Flags) error {
		return node.RunSidecar(ctx, e, key, f.Data)
	}, "config", "params", "topology", "deployment", "key", "data")
}
