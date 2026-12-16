#!/bin/sh
# Run experiments one after another on the orchestrator (started by infra/run.sh inside tmux,
# so it survives the operator's disconnect). A sweep resumes where it stopped and repeats its
# failed runs, so an experiment that ends with failures (a reclaimed spot host, a stalled
# chain) is run again, up to ATTEMPTS times.
# Usage (repository root): sh infra/remote/sweep.sh config/experiments/ec2_e1.json ...
set -u
. infra/remote/hosts.sh
ATTEMPTS=${ATTEMPTS:-3}
mkdir -p results/ec2
for x in "$@"; do
  a=1
  while :; do
    echo "=== $(date -u +%FT%TZ) $x attempt $a"
    go run ./cmd/runner -experiment "$x" -topology config/topology/ec2.json \
      -reset "sh infra/remote/reset-chain.sh" -chain-logs "sh infra/remote/chain-logs.sh" -ssh "$SSH"
    st=$?
    echo "=== $(date -u +%FT%TZ) $x exit $st"
    [ $st -eq 0 ] || [ $a -ge "$ATTEMPTS" ] && break
    a=$((a + 1))
  done
done
echo "=== $(date -u +%FT%TZ) ALL DONE"
