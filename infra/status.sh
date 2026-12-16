#!/bin/sh
# Show whether a sweep is running and the end of its log. Usage: sh infra/status.sh [lines]
. infra/common.sh
$ADMIN_SSH "$(ip orchestrator)" "cd $REPO; tmux has-session -t sweep 2>/dev/null && echo RUNNING || echo 'no sweep running'; tail -n ${1:-25} results/ec2/sweep.log 2>/dev/null"
