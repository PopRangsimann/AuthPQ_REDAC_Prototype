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
HOST_WAIT=${HOST_WAIT:-2700}   # s; as infra/remote/sweep.sh
SPOT_NOTICE=${SPOT_NOTICE:-130} # s; Source: AWS stops a reclaimed spot host 2 min after its notice, so one that is about to go is gone by then
MAX_LOST=${MAX_LOST:-3}        # attempts lost to reclaimed hosts before giving up (≈ 30 min each)
# boots: the boot id of every worker host, which changes when a host is replaced.
boots() {
  for h in $VALIDATORS $MEMBER_HOSTS; do
    echo "$h $($SSH "$h" cat /proc/sys/kernel/random/boot_id </dev/null 2>/dev/null || echo unreachable)"
  done
}
wait_hosts() {
  t=0
  until sh infra/remote/hosts-ready.sh; do
    [ $t -lt "$HOST_WAIT" ] || { echo "gate: hosts not ready for ${HOST_WAIT}s"; return 1; }
    sleep 15
    t=$((t + 15))
  done
}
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
  # The live packages share one chain, and the sweep tests restart it (AUTHPQ_RESET): they run
  # one package at a time (-p 1), or a restart breaks the other packages' tests mid-run
  # (finding 48: the second gate attempt of 2026-12-28 failed that way).
  # The process tests' topology with the validators' addresses in place of the local ports of
  # deploy/compose/besu.yml (8546, 8556, 8566, 8576 are validators 1-4).
  TOPO=$(mktemp /tmp/authpq-topology-XXXXXX.json)
  sed -e "s#ws://127.0.0.1:8546#ws://$V1:8546#g" -e "s#ws://127.0.0.1:8556#ws://$V2:8546#g" \
    -e "s#ws://127.0.0.1:8566#ws://$V3:8546#g" -e "s#ws://127.0.0.1:8576#ws://$V4:8546#g" \
    config/topology/local.json > "$TOPO"
  go vet ./... || exit 1
  go test -count=1 ./... || exit 1
  live() {
    AUTHPQ_BESU_RPC="ws://$V1:8546" AUTHPQ_TOPOLOGY="$TOPO" AUTHPQ_RESET="sh infra/remote/reset-chain.sh" \
      go test -p 1 -count=1 -timeout 60m -v ./internal/ledger/besu ./test/attacks ./test/process
  }
  # One retry on a fresh chain: a test that fails twice is a failure, a single failure on a
  # 1 s-block chain shared by every test may be the chain (every attempt stays in this log).
  # An attempt during which AWS took back a spot host says nothing about the code: it is not
  # counted, and the next one starts when infra/watch.sh has replaced the host (finding 57).
  fails=0 lost=0
  while :; do
    before=$(boots)
    live && break
    sleep "$SPOT_NOTICE"
    after=$(boots)
    if [ "$before" != "$after" ] || ! sh infra/remote/hosts-ready.sh; then
      lost=$((lost + 1))
      echo "=== live tests failed while a host was lost ($lost), attempt not counted $(date -u +%FT%TZ)"
      [ $lost -le "$MAX_LOST" ] || { echo "gate: hosts lost in $lost attempts"; exit 1; }
    else
      fails=$((fails + 1))
      echo "=== live tests failed with every host up ($fails) $(date -u +%FT%TZ)"
      [ $fails -lt 2 ] || exit 1
    fi
    wait_hosts || exit 1
    echo "=== fresh chain, next attempt $(date -u +%FT%TZ)"
    sh infra/remote/reset-chain.sh && sleep 20 || exit 1
  done
  echo "=== gate passed $(date -u +%FT%TZ)"
} > "$LOG" 2>&1
st=$?
tail -n 3 "$LOG"
exit $st
