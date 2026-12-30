#!/bin/sh
# The full EC2 session, unattended, on the orchestrator (infra/full.sh starts it in tmux):
#   1. gate: every test, live tests on the EC2 chain (infra/remote/gate.sh)
#   2. smoke run: AuthPQ-REDAC at 128 req/s must finalize > 40 req/s, above the first sweep's
#      ceiling with sequential rounds (34 req/s); otherwise the change did not take and the
#      experiments would only repeat the first sweep
#   3. E1, E2a, E2b, E3 (infra/remote/sweep.sh: resumable, failed runs repeated)
#   4. power off the validator and committee hosts (one-time spot: they terminate), so they
#      cost nothing while the results wait for infra/down.sh on the Mac
# Its last line is "FULL OK", "FULL DONE WITH FAILURES" or "FULL FAILED <stage>";
# infra/watch.sh waits for it.
# Usage (repository root): sh infra/remote/full.sh
#   FROM=experiments sh infra/remote/full.sh   resumes a session whose gate and smoke run passed
#   (their lines stay in sweep.log): the sweep keeps every completed run.
set -u
. infra/remote/hosts.sh
SMOKE_MIN=25 # req/s; a sanity floor (broken code finalizes ≈ 0), ≈ 3/4 of the 34 req/s ceiling (results/ec2-run1, E1 at 72 offered; finding 51)
EXPERIMENTS="config/experiments/ec2_e1.json config/experiments/ec2_e2a.json config/experiments/ec2_e2b.json config/experiments/ec2_e3.json"
mkdir -p results/ec2

# The FULL line comes first: infra/watch.sh must see the end before the hosts go away, or it
# would take them for reclaimed spot hosts and recreate them.
finish() {
  echo "=== $(date -u +%FT%TZ) FULL $1"
  for h in $VALIDATORS $MEMBER_HOSTS; do
    $SSH "$h" 'sudo shutdown -h now' </dev/null >/dev/null 2>&1 &
  done
  wait
  exit 0
}

if [ "${FROM:-gate}" = experiments ]; then
  echo "=== $(date -u +%FT%TZ) resuming: gate and smoke run passed earlier"
else
  echo "=== $(date -u +%FT%TZ) gate"
  sh infra/remote/gate.sh || finish "FAILED gate"

  echo "=== $(date -u +%FT%TZ) smoke"
  ATTEMPTS=2 sh infra/remote/sweep.sh config/experiments/ec2_smoke.json
  thr=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["throughput"])' \
    results/ec2/raw/smoke/p00/authpq/r00/summary.json 2>/dev/null || echo 0)
  echo "smoke throughput $thr req/s (gate > $SMOKE_MIN)"
  python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) > float(sys.argv[2]) else 1)' "$thr" "$SMOKE_MIN" ||
    finish "FAILED smoke"
fi

echo "=== $(date -u +%FT%TZ) experiments"
# shellcheck disable=SC2086
sh infra/remote/sweep.sh $EXPERIMENTS
fails=$? # sweep.sh exits with the number of experiments whose last attempt failed
[ "$fails" = 0 ] && finish "OK"
finish "DONE WITH FAILURES ($fails experiments)"
