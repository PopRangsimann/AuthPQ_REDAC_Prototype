#!/bin/sh
# The whole EC2 session in one command, unattended from start to teardown:
#   cluster up (infra/up.sh), first-boot setup (infra/setup.sh), then on the orchestrator the
#   gate, smoke run and E1-E3 (infra/remote/full.sh, in tmux), and on this Mac infra/watch.sh,
#   which keeps SSH open to this Mac's address, replaces reclaimed spot hosts, and at the end
#   copies the results back and destroys every AWS resource.
# Usage (repository root): sh infra/full.sh      Follow: tail -f results/ec2/watch.log
. infra/common.sh
mkdir -p results/ec2
sh infra/up.sh
sh infra/setup.sh
O=$(ip orchestrator)
$ADMIN_SSH "$O" "cd $REPO && tmux has-session -t sweep 2>/dev/null && { echo 'a sweep is already running (infra/status.sh)'; exit 1; };
  tmux new-session -d -s sweep 'sh infra/remote/full.sh 2>&1 | tee -a results/ec2/sweep.log' &&
  (nohup setsid sh infra/remote/stop-when-done.sh >/dev/null 2>&1 </dev/null &)"
# caffeinate keeps this Mac awake while the watcher runs (a sleeping Mac stops following its
# address and cannot copy the results back).
nohup caffeinate -i sh infra/watch.sh >> results/ec2/watch.log 2>&1 &
echo "started: orchestrator $O; watcher pid $! (results/ec2/watch.log); sweep log: sh infra/status.sh"
