#!/bin/sh
# Start experiments on the orchestrator in a detached tmux session (they keep running if this
# Mac sleeps or disconnects). Usage: sh infra/run.sh config/experiments/ec2_e3.json ...
. infra/common.sh
[ $# -gt 0 ] || { echo "usage: sh infra/run.sh <experiment.json> ..." >&2; exit 2; }
sh infra/sync.sh
$ADMIN_SSH "$(ip orchestrator)" "cd $REPO && tmux has-session -t sweep 2>/dev/null && { echo 'a sweep is already running (infra/status.sh)'; exit 1; };
  tmux new-session -d -s sweep 'sh infra/remote/sweep.sh $* 2>&1 | tee -a results/ec2/sweep.log'"
echo "started; follow with: sh infra/status.sh"
