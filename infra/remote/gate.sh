#!/bin/sh
# Gate before any measurement (plan §7: experiments run only if all tests pass, and the test
# log is saved with the results). Runs on the orchestrator: go vet, every test, and the live
# tests that locally need deploy/besu (contract rules, attacks on a real chain, separate
# processes) against a fresh EC2 chain. The test programs run on this host; only the chain is
# remote. Usage (repository root): sh infra/remote/gate.sh
set -u
. infra/remote/hosts.sh
mkdir -p results/ec2
LOG=results/ec2/tests-$(date -u +%Y%m%dT%H%M%SZ).log
set -- $VALIDATORS
V1=$1 V2=$2 V3=$3 V4=$4
{
  echo "=== gate $(date -u +%FT%TZ) commit $(git rev-parse HEAD 2>/dev/null || echo unknown)"
  sh infra/remote/reset-chain.sh || exit 1
  # The chain is up once validator 1 reports a few blocks (the runner waits the same way).
  i=0
  until n=$(curl -fsS -m 5 -X POST -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","method":"eth_blockNumber","id":1}' "http://$V1:8545" 2>/dev/null |
    python3 -I -c 'import json,sys; print(int(json.load(sys.stdin)["result"], 16))' 2>/dev/null) && [ "$n" -ge 3 ]; do
    i=$((i + 1))
    [ $i -le 120 ] || { echo "gate: chain produced no blocks"; exit 1; }
    sleep 2
  done
  echo "chain at block $n"
  # The process tests' topology with the validators' addresses in place of the local ports of
  # deploy/compose/besu.yml (8546, 8556, 8566, 8576 are validators 1-4).
  TOPO=$(mktemp /tmp/authpq-topology-XXXXXX.json)
  sed -e "s#ws://127.0.0.1:8546#ws://$V1:8546#g" -e "s#ws://127.0.0.1:8556#ws://$V2:8546#g" \
    -e "s#ws://127.0.0.1:8566#ws://$V3:8546#g" -e "s#ws://127.0.0.1:8576#ws://$V4:8546#g" \
    config/topology/local.json > "$TOPO"
  go vet ./... || exit 1
  go test -count=1 ./... || exit 1
  AUTHPQ_BESU_RPC="ws://$V1:8546" AUTHPQ_TOPOLOGY="$TOPO" AUTHPQ_RESET="sh infra/remote/reset-chain.sh" \
    go test -count=1 -timeout 90m -v ./internal/ledger/besu ./test/attacks ./test/process || exit 1
  echo "=== gate passed $(date -u +%FT%TZ)"
} > "$LOG" 2>&1
st=$?
tail -n 3 "$LOG"
exit $st
