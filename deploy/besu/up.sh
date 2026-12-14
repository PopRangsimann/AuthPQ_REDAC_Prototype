#!/bin/sh
# Start (or restart from an empty chain) the 4-validator network: sh deploy/besu/up.sh
set -eu
NODE1_PUB=$(sed 's/^0x//' deploy/besu/network/node1/key.pub)
export NODE1_PUB
docker compose -f deploy/compose/besu.yml down -v --remove-orphans >/dev/null 2>&1 || true
docker compose -f deploy/compose/besu.yml up -d

# Return only once the chain answers and has produced a block, so a test or run that starts
# right after this script does not meet a closed RPC port. Bound: 60 s, well above the
# ≈ 20 s the network takes to start on the pilot Mac.
# Node 1's HTTP port (deploy/compose/besu.yml); the tests use its websocket port.
RPC=http://127.0.0.1:8545
deadline=$(( $(date +%s) + 60 ))
until curl -sf -X POST -H 'Content-Type: application/json' \
	--data '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}' "$RPC" |
	grep -q '"result":"0x[1-9a-f]'; do
	if [ "$(date +%s)" -ge "$deadline" ]; then
		echo "up.sh: the chain at $RPC produced no block within 60 s" >&2
		exit 1
	fi
	sleep 1
done
