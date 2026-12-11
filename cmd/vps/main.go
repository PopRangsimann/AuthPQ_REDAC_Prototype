// Command vps runs the Validation and Policy Service (Phase 2).
package main

import (
	"context"

	"authpq-redac/internal/deploy"
	"authpq-redac/internal/node"
)

func main() {
	node.Main("vps", func(ctx context.Context, e node.Env, key deploy.Key, _ node.Flags) error {
		return node.RunVPS(ctx, e, key)
	}, "config", "params", "topology", "deployment", "key")
}
