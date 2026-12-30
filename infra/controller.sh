#!/bin/sh
# The operator's side of a session, on a small EC2 host instead of a computer of ours
# (infra/cloud.sh starts it as a systemd unit): runs infra/full.sh, copies logs, results and
# the Terraform state to S3 every PERIOD_S, and terminates this host once the cluster is
# destroyed. While the teardown is not finished this host stays, since it holds the cluster's
# state and key. Usage (repository root): sh infra/controller.sh <bucket>/<prefix>
set -u
DEST=s3://$1
PERIOD_S=${PERIOD_S:-120}
VARS=infra/cluster.auto.tfvars # exists from infra/up.sh until infra/down.sh has destroyed everything
LOG=results/ec2/controller.log
mkdir -p results/ec2
say() { echo "$(date -u +%FT%TZ) $*" >> "$LOG"; }
save() {
  # A short copy of the sweep log, which otherwise arrives only at the end.
  [ ! -f "$VARS" ] || sh infra/status.sh 40 > results/ec2/status.txt 2>&1 || true
  aws s3 sync --only-show-errors results/ec2 "$DEST/results" >> "$LOG" 2>&1
  st=$?
  [ ! -f infra/terraform.tfstate ] || aws s3 cp --only-show-errors infra/terraform.tfstate "$DEST/terraform.tfstate" >> "$LOG" 2>&1
  return $st
}
say "commit $(git rev-parse HEAD)"
save || { say "cannot write to $DEST; nothing started"; exit 1; }
sh infra/full.sh >> "$LOG" 2>&1 &
full=$!
while kill -0 "$full" 2>/dev/null; do sleep "$PERIOD_S"; save; done
if wait "$full"; then
  say "session started"
  while pgrep -f 'sh infra/watch.sh' >/dev/null; do sleep "$PERIOD_S"; save; done
  say "watcher ended"
else
  say "start failed; destroying what was created"
fi
# The watcher exits only after a finished teardown; this covers a failed start or a killed
# watcher. Without FORCE nothing is destroyed until the results are copied.
if [ -f "$VARS" ]; then
  if grep -q 'session started' "$LOG"; then sh infra/down.sh >> "$LOG" 2>&1; else FORCE=1 sh infra/down.sh >> "$LOG" 2>&1; fi
fi
if [ -f "$VARS" ]; then
  say "TEARDOWN NOT FINISHED: cluster hosts may still cost money; this host stays"
  save
  exit 1
fi
say "cluster destroyed; terminating this host"
until save; do sleep "$PERIOD_S"; done
sudo shutdown -h now
