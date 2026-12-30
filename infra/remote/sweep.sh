#!/bin/sh
# Run experiments one after another on the orchestrator (started by infra/run.sh inside tmux,
# so it survives the operator's disconnect). A sweep resumes where it stopped and repeats its
# failed runs, so an experiment that ends with failures (a reclaimed spot host, a stalled
# chain) is run again, up to ATTEMPTS times.
# Usage (repository root): sh infra/remote/sweep.sh config/experiments/ec2_e1.json ...
set -u
. infra/remote/hosts.sh
ATTEMPTS=${ATTEMPTS:-3}
HOST_WAIT=${HOST_WAIT:-2700} # s; Source: infra/watch.sh replaces a reclaimed spot host (apply + first boot + setup) in ≈ 10-20 min
mkdir -p results/ec2
# Before each attempt, wait until every worker host is ready (infra/remote/hosts-ready.sh): a
# reclaimed spot host is being replaced by infra/watch.sh. The runner waits the same way after
# each failed run (-hosts-ready), so a lost host fails one run, not every run left (finding 52).
READY="sh infra/remote/hosts-ready.sh"
wait_hosts() {
  t=0
  until why=$($READY); do
    [ $t -ge "$HOST_WAIT" ] && { echo "=== $(date -u +%FT%TZ) hosts not ready for ${HOST_WAIT}s: $why"; return 1; }
    [ $t -eq 0 ] && echo "=== $(date -u +%FT%TZ) waiting: $why"
    sleep 15
    t=$((t + 15))
  done
}
failed=0
for x in "$@"; do
  a=1
  while :; do
    wait_hosts
    echo "=== $(date -u +%FT%TZ) $x attempt $a"
    go run ./cmd/runner -experiment "$x" -topology config/topology/ec2.json \
      -reset "sh infra/remote/reset-chain.sh" -chain-logs "sh infra/remote/chain-logs.sh" -ssh "$SSH" \
      -hosts-ready "$READY" -host-wait "${HOST_WAIT}s"
    st=$?
    echo "=== $(date -u +%FT%TZ) $x exit $st"
    [ $st -eq 0 ] && break
    [ $a -ge "$ATTEMPTS" ] && { failed=$((failed + 1)); break; }
    a=$((a + 1))
  done
done
echo "=== $(date -u +%FT%TZ) ALL DONE ($failed experiments failed)"
# Exit status: the number of experiments whose last attempt failed (0: all passed).
exit $failed
