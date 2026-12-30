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
# An earlier session keeps its names (key pair, placement group) until its teardown ends, which
# also means its results were copied: wait for that. A failed lookup counts as "still there".
gone() {
  i=$(aws ec2 describe-instances --filters Name=tag:Project,Values=authpq-redac \
    Name=instance-state-name,Values=pending,running,shutting-down,stopping,stopped \
    --query 'Reservations[].Instances[].InstanceId' --output text) || return 1
  k=$(aws ec2 describe-key-pairs --filters Name=key-name,Values=authpq-redac --query 'KeyPairs[].KeyName' --output text) || return 1
  g=$(aws ec2 describe-placement-groups --filters Name=group-name,Values=authpq-redac Name=state,Values=pending,available,deleting \
    --query 'PlacementGroups[].GroupName' --output text) || return 1
  [ -z "$i$k$g" ]
}
until gone 2>> "$LOG"; do
  say "waiting for the earlier session's teardown: ${i:-no hosts} ${k:-} ${g:-}"
  save
  sleep "$PERIOD_S"
done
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
