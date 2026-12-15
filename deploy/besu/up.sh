#!/bin/sh
# Start (or restart from an empty chain) the 4-validator network: sh deploy/besu/up.sh
set -eu
NODE1_PUB=$(sed 's/^0x//' deploy/besu/network/node1/key.pub)
export NODE1_PUB
docker compose -f deploy/compose/besu.yml down -v --remove-orphans >/dev/null 2>&1 || true
docker compose -f deploy/compose/besu.yml up -d

# Return only once the chain answers and has produced a block, so a test or run that starts
# right after this script does not meet a closed RPC port. The bound is the topology's
# start_timeout, the same one the runner waits with (config/topology/local.json).
TIMEOUT_S=$(python3 -I -c '
import json, re, sys
d = json.load(open("config/topology/local.json"))["start_timeout"]
unit = {"h": 3600, "m": 60, "s": 1, "ms": 1e-3}
parts = re.findall(r"([0-9.]+)(ms|h|m|s)", d)
if not parts or "".join(a + b for a, b in parts) != d:
    sys.exit("up.sh: cannot read start_timeout " + repr(d))
print(int(sum(float(a) * unit[b] for a, b in parts) + 0.999))')
# Node 1's HTTP port (deploy/compose/besu.yml); the tests use its websocket port.
RPC=http://127.0.0.1:8545
deadline=$(( $(date +%s) + TIMEOUT_S ))
until curl -sf -X POST -H 'Content-Type: application/json' \
	--data '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}' "$RPC" |
	grep -q '"result":"0x[1-9a-f]'; do
	if [ "$(date +%s)" -ge "$deadline" ]; then
		echo "up.sh: the chain at $RPC produced no block within $TIMEOUT_S s (topology start_timeout)" >&2
		exit 1
	fi
	sleep 1
done
