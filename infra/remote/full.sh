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
set -u
. infra/remote/hosts.sh
SMOKE_MIN=40 # req/s; Source: above the 34 req/s ceiling of sequential rounds (results/ec2-run1, E1 at 72 offered)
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

echo "=== $(date -u +%FT%TZ) gate"
sh infra/remote/gate.sh || finish "FAILED gate"

echo "=== $(date -u +%FT%TZ) smoke"
ATTEMPTS=2 sh infra/remote/sweep.sh config/experiments/ec2_smoke.json
thr=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["throughput"])' \
  results/ec2/raw/smoke/p00/authpq/r00/summary.json 2>/dev/null || echo 0)
echo "smoke throughput $thr req/s (gate > $SMOKE_MIN)"
python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) > float(sys.argv[2]) else 1)' "$thr" "$SMOKE_MIN" ||
  finish "FAILED smoke"

echo "=== $(date -u +%FT%TZ) experiments"
# shellcheck disable=SC2086
sh infra/remote/sweep.sh $EXPERIMENTS
# sweep.sh prints one "exit N" line per attempt; the experiments passed if each one's last
# attempt exited 0.
fails=$(python3 -I - results/ec2/sweep.log $EXPERIMENTS <<'EOF'
import sys
last = {}
for line in open(sys.argv[1]):
    p = line.split()
    if len(p) >= 5 and p[0] == "===" and p[3] == "exit":
        last[p[2]] = p[4]
print(sum(1 for x in sys.argv[2:] if last.get(x) != "0"))
EOF
)
[ "$fails" = 0 ] && finish "OK"
finish "DONE WITH FAILURES ($fails experiments)"
